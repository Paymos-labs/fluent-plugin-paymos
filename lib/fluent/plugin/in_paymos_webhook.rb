# frozen_string_literal: true

require "fluent/plugin/input"
require "fluent/event"
require "fluent/time"
require_relative "paymos/version"
require_relative "paymos/constants"
require_relative "paymos/redactor"
require_relative "paymos/problem_details"
require_relative "paymos/dedup_store"
require_relative "paymos/verifier"
require_relative "paymos/signing"

module Fluent
  module Plugin
    # Fluentd v1 input plugin for receiving, verifying, deduplicating, and emitting
    # Paymos invoice, withdrawal, and payment channel webhook events.
    class PaymosWebhookInput < Input
      Fluent::Plugin.register_input("paymos_webhook", self)

      helpers :http_server

      desc "The bind address to listen on (defaults to 127.0.0.1 for safe loopback binding)."
      config_param :bind, :string, default: Paymos::Constants::DEFAULT_BIND

      desc "The TCP port to listen on."
      config_param :port, :integer, default: Paymos::Constants::DEFAULT_PORT

      desc "HTTP path where Paymos webhooks are delivered."
      config_param :path, :string, default: Paymos::Constants::DEFAULT_PATH

      desc "Fluentd tag prefix prepended to event_type (<tag_prefix>.<event_type>)."
      config_param :tag_prefix, :string, default: Paymos::Constants::DEFAULT_TAG_PREFIX

      desc "Paymos webhook signing secret (whsec_*). Masked in Fluentd config dumps."
      config_param :webhook_secret, :string, default: nil, secret: true

      desc "List of active and rotating Paymos webhook signing secrets (up to 8)."
      config_param :webhook_secrets, :array, default: [], value_type: :string, secret: true

      desc "Maximum allowed clock skew / replay window in seconds (0..86400)."
      config_param :tolerance_seconds, :integer, default: Paymos::Constants::DEFAULT_TOLERANCE_SECONDS

      desc "Maximum allowed webhook HTTP request body size in bytes (256..10485760)."
      config_param :max_body_bytes, :integer, default: Paymos::Constants::DEFAULT_MAX_BODY_BYTES

      desc "Deduplication TTL in seconds for completed event_ids (0 disables; max 604800)."
      config_param :dedup_ttl_seconds, :integer, default: Paymos::Constants::DEFAULT_DEDUP_TTL_SECONDS

      desc "Maximum tracked event_ids in the deduplication store (0 disables; max 1000000)."
      config_param :dedup_max_entries, :integer, default: Paymos::Constants::DEFAULT_DEDUP_MAX_ENTRIES

      desc "Accept event_type values outside the 18 canonical Paymos event types (strictly tag-sanitized)."
      config_param :allow_unknown_event_types, :bool, default: false

      desc "Include verified raw_payload UTF-8 JSON string in emitted Fluentd records."
      config_param :emit_raw_payload, :bool, default: false

      NON_POST_VERBS = %i[get head put patch delete options connect trace].freeze
      CONTENT_LENGTH_RE = /\A[0-9]{1,64}\z/n
      ASCII_OWS_TRIM_RE = /\A[ \t]+|[ \t]+\z/n
      MEDIA_PARAM_RE = /\A([A-Za-z0-9!#$%&'*+.^_`|~-]+)\s*=\s*(.+)\z/
      UNSAFE_BIND_CHARS_RE = %r{[/\\?#@]}

      attr_reader :verifier, :dedup_store
      attr_writer :clock

      def initialize
        super
        @verifier = nil
        @dedup_store = nil
        @clock = -> { Time.now.to_i }
      end

      def configure(conf)
        super

        validate_network_config!
        validate_tag_prefix!
        validate_limits!

        secrets = begin
          Paymos::Verifier.validate_secrets!(@webhook_secret, @webhook_secrets)
        rescue Paymos::ConfigValidationError => e
          raise Fluent::ConfigError, Paymos::Redactor.redact(e.message)
        end

        @verifier = begin
          Paymos::Verifier.new(
            secrets: secrets,
            tolerance_seconds: @tolerance_seconds,
            allow_unknown_event_types: @allow_unknown_event_types
          )
        rescue Paymos::ConfigValidationError => e
          raise Fluent::ConfigError, Paymos::Redactor.redact(e.message)
        end

        @dedup_store = Paymos::DedupStore.new(
          ttl_seconds: @dedup_ttl_seconds,
          max_entries: @dedup_max_entries
        )

        unless @verifier.secrets_configured?
          log.warn "no Paymos webhook_secret or webhook_secrets configured; endpoint will fail closed with HTTP 401"
        end
      end

      def start
        super

        http_server_create_http_server(
          :in_paymos_webhook_http_server,
          addr: @bind,
          port: @port,
          logger: log,
          default_app: method(:handle_not_found)
        ) do |serv|
          serv.post(@path.dup) { |req| handle_http_request("POST", req) }
          NON_POST_VERBS.each do |verb|
            verb_upper = verb.to_s.upcase
            serv.public_send(verb, @path.dup) { |req| handle_http_request(verb_upper, req) }
          end
        end

        log.info "listening for Paymos webhooks", bind: @bind, port: @port, path: @path
      end

      def handle_not_found(req)
        Paymos::ProblemDetails.response(:not_found, head_only: head_request?(req))
      end

      # Strict request handling order (zero secret-presence oracle):
      #   1) 405 POST-only check (Allow: POST)
      #   2) 415 application/json Content-Type check
      #   3) 413 Content-Length / streaming max_body_bytes guard
      #   4) 401 missing/malformed/duplicate X-Webhook-Signature (snapshotted before body read to prevent trailer smuggling)
      #   5) 401 timestamp_skew outside tolerance_seconds
      #   6) 401 constant-time HMAC-SHA256 verification (dummy HMAC when secret unconfigured)
      #   7) 400 strict UTF-8, linear nesting-depth, dangerous-key, and envelope validation
      #   8) 503 Retry-After: 5 on in_flight / overloaded / emit error, or idempotent 200
      def handle_http_request(method, req)
        method_upper = method.to_s.upcase(:ascii)
        if method_upper != "POST"
          return Paymos::ProblemDetails.response(:method_not_allowed, head_only: method_upper == "HEAD")
        end

        headers = extract_request_headers(req)

        content_type_values = extract_header_values(headers, "content-type")
        unless content_type_values.length == 1 && valid_json_content_type?(content_type_values.first)
          return Paymos::ProblemDetails.response(:unsupported_media_type)
        end

        cl_status = check_content_length_headers(headers)
        return Paymos::ProblemDetails.response(cl_status) unless cl_status == :ok

        # Snapshot X-Webhook-Signature headers BEFORE reading the body so chunked HTTP trailers
        # received during streaming cannot smuggle or duplicate the signature header.
        sig_values = extract_header_values(headers, Paymos::Constants::WEBHOOK_SIGNATURE_HEADER)

        body_status, raw_body = read_bounded_body(req)
        return Paymos::ProblemDetails.response(:payload_too_large) if body_status == :too_large
        return Paymos::ProblemDetails.response(:invalid_request_body) unless body_status == :ok

        return Paymos::ProblemDetails.response(:invalid_signature) unless sig_values.length == 1

        sig_result = @verifier.verify_signature(sig_values.first, raw_body, now: @clock.call)
        return Paymos::ProblemDetails.response(sig_result.error_code) unless sig_result.valid?

        event_result = @verifier.parse_and_validate_event(raw_body)
        return Paymos::ProblemDetails.response(event_result.error_code) unless event_result.valid?

        dispatch_verified_event(event_result.event)
      rescue => exc
        log_redacted_error("unexpected Paymos webhook handler failure", exc)
        Paymos::ProblemDetails.response(:internal_error)
      end

      private

      def dispatch_verified_event(event)
        acquisition = @dedup_store.acquire(event.event_id)
        case acquisition
        when :duplicate
          return Paymos::ProblemDetails.accepted(event_id: event.event_id, duplicate: true)
        when :in_flight
          return Paymos::ProblemDetails.response(:event_in_flight)
        when :overloaded
          return Paymos::ProblemDetails.response(:overloaded)
        end

        tag = "#{@tag_prefix}.#{event.event_type}"
        record = {
          "event_id" => event.event_id,
          "event_type" => event.event_type,
          "version" => event.version,
          "occurred_at" => event.occurred_at,
          "data" => event.data
        }
        record["raw_payload"] = event.raw_payload if @emit_raw_payload

        completed = false
        begin
          router.emit(tag, Fluent::EventTime.new(event.occurred_at), record)
          @dedup_store.complete(event.event_id)
          completed = true
          Paymos::ProblemDetails.accepted(event_id: event.event_id, duplicate: false)
        rescue => exc
          log_redacted_error("failed to emit Paymos webhook event", exc, event_id: event.event_id,
                             event_type: event.event_type)
          Paymos::ProblemDetails.response(:service_unavailable)
        ensure
          @dedup_store.release(event.event_id) unless completed
        end
      end

      def log_redacted_error(summary, exc, event_id: nil, event_type: nil)
        fields = {
          error_class: exc.class.name,
          detail: Paymos::Redactor.redact(exc.message)
        }
        fields[:event_id] = Paymos::Redactor.redact(event_id, max_bytes: 256) if event_id
        fields[:event_type] = event_type if event_type
        log.error(summary, **fields)
      end

      def validate_network_config!
        if !@bind.is_a?(String) || !@bind.valid_encoding? || @bind.strip.empty? || @bind.strip != @bind ||
           @bind.match?(Paymos::Constants::CONTROL_OR_LINE_SEP_RE) || @bind.match?(/\s/) ||
           @bind.match?(UNSAFE_BIND_CHARS_RE)
          raise Fluent::ConfigError, "bind must be a non-empty host or IP address without whitespace or URI delimiters"
        end

        unless @port.is_a?(Integer) && @port >= 1 && @port <= 65_535
          raise Fluent::ConfigError, "port must be an integer between 1 and 65535"
        end

        if !@path.is_a?(String) || !@path.valid_encoding? || !@path.start_with?("/") || @path.include?("?") ||
           @path.include?("#") || @path.include?("..") ||
           @path.match?(Paymos::Constants::CONTROL_OR_LINE_SEP_RE) || @path.match?(/\s/)
          raise Fluent::ConfigError, "path must start with '/' and contain no query string, fragment, whitespace, or '..'"
        end
      end

      def validate_tag_prefix!
        unless @tag_prefix.is_a?(String) && @tag_prefix.valid_encoding? &&
               Paymos::Constants::SAFE_TAG_PREFIX_RE.match?(@tag_prefix)
          raise Fluent::ConfigError, "tag_prefix must contain only alphanumeric, '_', '-', and '.' segments"
        end
      end

      def validate_limits!
        unless @tolerance_seconds.is_a?(Integer) &&
               @tolerance_seconds >= Paymos::Constants::MIN_TOLERANCE_SECONDS &&
               @tolerance_seconds <= Paymos::Constants::MAX_TOLERANCE_SECONDS
          raise Fluent::ConfigError,
                "tolerance_seconds must be between #{Paymos::Constants::MIN_TOLERANCE_SECONDS} and #{Paymos::Constants::MAX_TOLERANCE_SECONDS}"
        end

        unless @max_body_bytes.is_a?(Integer) &&
               @max_body_bytes >= Paymos::Constants::MIN_MAX_BODY_BYTES &&
               @max_body_bytes <= Paymos::Constants::MAX_MAX_BODY_BYTES
          raise Fluent::ConfigError,
                "max_body_bytes must be between #{Paymos::Constants::MIN_MAX_BODY_BYTES} and #{Paymos::Constants::MAX_MAX_BODY_BYTES}"
        end

        unless @dedup_ttl_seconds.is_a?(Integer) &&
               @dedup_ttl_seconds >= Paymos::Constants::MIN_DEDUP_TTL_SECONDS &&
               @dedup_ttl_seconds <= Paymos::Constants::MAX_DEDUP_TTL_SECONDS
          raise Fluent::ConfigError,
                "dedup_ttl_seconds must be between #{Paymos::Constants::MIN_DEDUP_TTL_SECONDS} and #{Paymos::Constants::MAX_DEDUP_TTL_SECONDS}"
        end

        unless @dedup_max_entries.is_a?(Integer) &&
               @dedup_max_entries >= Paymos::Constants::MIN_DEDUP_MAX_ENTRIES &&
               @dedup_max_entries <= Paymos::Constants::MAX_DEDUP_MAX_ENTRIES
          raise Fluent::ConfigError,
                "dedup_max_entries must be between #{Paymos::Constants::MIN_DEDUP_MAX_ENTRIES} and #{Paymos::Constants::MAX_DEDUP_MAX_ENTRIES}"
        end
      end

      # Resolves request headers across Fluentd >= 1.19 (req.headers), Fluentd 1.14-1.18
      # Async HTTP (@request.headers), and WEBrick Compat::Server (req.header).
      def extract_request_headers(req)
        return nil if req.nil?
        return req.headers if req.respond_to?(:headers)

        if req.instance_variable_defined?(:@request)
          raw_req = req.instance_variable_get(:@request)
          return raw_req.headers if raw_req.respond_to?(:headers)
        end

        return req.header if req.respond_to?(:header)

        nil
      end

      def head_request?(req)
        return false if req.nil?

        if req.respond_to?(:request_method)
          return req.request_method.to_s.upcase(:ascii) == "HEAD"
        end

        if req.instance_variable_defined?(:@request)
          raw_req = req.instance_variable_get(:@request)
          if raw_req.respond_to?(:method) &&
             Object.instance_method(:method).bind_call(raw_req, :method).arity.zero?
            return raw_req.method.to_s.upcase(:ascii) == "HEAD"
          end
        end

        if req.respond_to?(:http_method)
          return req.http_method.to_s.upcase(:ascii) == "HEAD"
        end

        false
      rescue StandardError
        false
      end

      def ascii_header_match?(key, target_downcased)
        return false unless key.is_a?(String) || key.is_a?(Symbol)

        str = key.to_s
        return false unless str.valid_encoding? && str.ascii_only?

        str.downcase(:ascii) == target_downcased
      end

      # Extracts all raw header values matching target_name using ASCII-only case folding,
      # without triggering Protocol::HTTP::DuplicateHeaderError and excluding HTTP trailers.
      def extract_header_values(headers, target_name)
        return [] if headers.nil?

        target = target_name.to_s.downcase(:ascii)
        values = []

        if headers.respond_to?(:header)
          headers.header do |k, v|
            values << v if ascii_header_match?(k, target)
          end
        elsif headers.respond_to?(:fields)
          tail = if headers.respond_to?(:tail)
                   headers.tail
                 elsif headers.instance_variable_defined?(:@tail)
                   headers.instance_variable_get(:@tail)
                 end
          raw_fields = tail.is_a?(Integer) && tail >= 0 ? headers.fields.first(tail) : headers.fields
          raw_fields.each do |k, v|
            values << v if ascii_header_match?(k, target)
          end
        elsif headers.is_a?(Hash)
          headers.each do |k, v|
            next unless ascii_header_match?(k, target)

            if v.is_a?(Array)
              v.each { |item| values << item }
            else
              values << v
            end
          end
        elsif headers.respond_to?(:each)
          headers.each do |pair|
            next unless pair.is_a?(Array) && pair.length == 2

            values << pair[1] if ascii_header_match?(pair[0], target)
          end
        end

        values
      end

      def valid_json_content_type?(value)
        return false unless value.is_a?(String)

        utf8 = value.encoding == Encoding::UTF_8 ? value : value.dup.force_encoding(Encoding::UTF_8)
        return false unless utf8.valid_encoding?
        return false if utf8.empty? || utf8.match?(Paymos::Constants::CONTROL_OR_LINE_SEP_RE)

        segments = utf8.split(";", -1)
        media_type = segments.first.to_s.strip.downcase(:ascii)
        return false unless media_type == "application/json"

        segments.drop(1).each do |raw_param|
          param = raw_param.strip
          return false if param.empty?

          match = MEDIA_PARAM_RE.match(param)
          return false unless match

          param_name = match[1].downcase(:ascii)
          param_val = match[2].strip
          if param_val.start_with?('"') && param_val.end_with?('"') && param_val.length >= 2
            param_val = param_val[1..-2]
          end

          return false if param_name == "charset" && param_val.downcase(:ascii) != "utf-8"
        end

        true
      end

      def check_content_length_headers(headers)
        cl_values = extract_header_values(headers, "content-length")
        return :ok if cl_values.empty?

        parsed_lengths = cl_values.map do |raw|
          return :invalid_request_body unless raw.is_a?(String)

          trimmed = raw.b.gsub(ASCII_OWS_TRIM_RE, "")
          return :invalid_request_body unless CONTENT_LENGTH_RE.match?(trimmed)

          trimmed.to_i
        end

        return :invalid_request_body if parsed_lengths.uniq.length > 1
        return :payload_too_large if parsed_lengths.first > @max_body_bytes

        :ok
      end

      # Reads exact raw body bytes bounded to @max_body_bytes.
      # When running inside Fluentd's Async::HTTP HttpServer::Request, streams chunks directly
      # from Protocol::HTTP::Body::Readable so multi-chunk requests are never truncated and
      # oversized bodies abort immediately without unbounded memory growth.
      def read_bounded_body(req)
        if req.instance_variable_defined?(:@request)
          raw_req = req.instance_variable_get(:@request)
          if raw_req.respond_to?(:body)
            return read_stream_bounded(raw_req.body)
          end
        end

        return [:ok, "".b] unless req.respond_to?(:body)

        read_stream_bounded(req.body)
      rescue => exc
        log_redacted_error("failed to read Paymos webhook request body", exc)
        [:io_error, nil]
      end

      def read_stream_bounded(stream)
        return [:ok, "".b] if stream.nil?

        if stream.is_a?(String)
          bin = stream.b
          return bin.bytesize > @max_body_bytes ? [:too_large, nil] : [:ok, bin]
        end

        return [:io_error, nil] unless stream.respond_to?(:read)

        if stream.respond_to?(:length) && stream.length.is_a?(Integer) && stream.length > @max_body_bytes
          close_stream_safely(stream)
          return [:too_large, nil]
        end

        protocol_readable = defined?(Protocol::HTTP::Body::Readable) && stream.is_a?(Protocol::HTTP::Body::Readable)
        zero_arity_read = Object.instance_method(:method).bind_call(stream, :read).arity.zero?
        return read_io_bounded(stream) unless protocol_readable || zero_arity_read

        buf = +"".b
        while (chunk = stream.read)
          chunk_bin = chunk.b
          if buf.bytesize + chunk_bin.bytesize > @max_body_bytes
            close_stream_safely(stream)
            return [:too_large, nil]
          end
          buf << chunk_bin
        end
        [:ok, buf]
      end

      def read_io_bounded(io)
        buf = +"".b
        chunk_size = [16_384, @max_body_bytes + 1].min
        loop do
          remaining = @max_body_bytes - buf.bytesize + 1
          to_read = [chunk_size, remaining].min
          chunk = io.read(to_read)
          break if chunk.nil? || chunk.empty?

          chunk_bin = chunk.b
          if buf.bytesize + chunk_bin.bytesize > @max_body_bytes
            close_stream_safely(io)
            return [:too_large, nil]
          end
          buf << chunk_bin
        end
        [:ok, buf]
      end

      def close_stream_safely(stream)
        stream.close if stream.respond_to?(:close)
      rescue StandardError
        nil
      end
    end
  end
end
