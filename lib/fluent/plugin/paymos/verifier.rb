# frozen_string_literal: true

require "json"
require "openssl"
require_relative "constants"

module Fluent
  module Plugin
    module Paymos
      class ConfigValidationError < StandardError; end

      # Verifies Paymos X-Webhook-Signature headers and validates canonical Paymos event payloads.
      # Fail-closed by design:
      # - Exact parser for t=<unix>,v1=<64-lowercase-hex> (rejects uppercase hex, whitespace, extra '=',
      #   unknown keys, duplicate t=, >16 v1= entries, duplicate headers).
      # - Replay window enforced before secret lookup; when no secrets are configured, runs a dummy
      #   constant-time HMAC-SHA256 comparison across every v1= entry so there is zero secret-presence oracle.
      # - Evaluates ALL (secret, v1) pairs via OpenSSL.fixed_length_secure_compare without early exit.
      # - Strict UTF-8, linear O(n) JSON nesting-depth guard (max 64), dangerous key scan, and schema check.
      class Verifier
        ParsedSignature = Struct.new(:timestamp, :timestamp_raw, :signatures, keyword_init: true)
        SignatureResult = Struct.new(:valid, :error_code, :timestamp, keyword_init: true) do
          def valid?
            valid == true
          end
        end
        ParsedEvent = Struct.new(:event_id, :event_type, :version, :occurred_at, :data, :raw_payload,
                                 keyword_init: true)
        EventResult = Struct.new(:valid, :error_code, :event, keyword_init: true) do
          def valid?
            valid == true
          end
        end

        # Ephemeral per-process dummy key used when no webhook secrets are configured so the
        # constant-time HMAC path still executes identically without exposing a secret-presence oracle.
        DUMMY_HMAC_KEY = OpenSSL::Random.random_bytes(32).freeze
        CANONICAL_TIMESTAMP_RE = /\A(?:0|[1-9]\d{0,18})\z/
        LOWERCASE_HEX_64_RE = /\A[0-9a-f]{64}\z/

        attr_reader :tolerance_seconds, :allow_unknown_event_types

        def initialize(
          secrets: [],
          tolerance_seconds: Constants::DEFAULT_TOLERANCE_SECONDS,
          allow_unknown_event_types: false,
          max_json_depth: Constants::MAX_JSON_DEPTH
        )
          unless tolerance_seconds.is_a?(Integer) &&
                 tolerance_seconds >= Constants::MIN_TOLERANCE_SECONDS &&
                 tolerance_seconds <= Constants::MAX_TOLERANCE_SECONDS
            raise ConfigValidationError,
                  "tolerance_seconds must be an integer between #{Constants::MIN_TOLERANCE_SECONDS} and #{Constants::MAX_TOLERANCE_SECONDS}"
          end

          unless max_json_depth.is_a?(Integer) && max_json_depth.positive? && max_json_depth <= 256
            raise ConfigValidationError, "max_json_depth must be an integer between 1 and 256"
          end

          @secrets = self.class.validate_secrets!(nil, Array(secrets))
          @tolerance_seconds = tolerance_seconds
          @allow_unknown_event_types = !!allow_unknown_event_types
          @max_json_depth = max_json_depth
        end

        def secrets_configured?
          !@secrets.empty?
        end

        def secret_count
          @secrets.length
        end

        def self.validate_secrets!(single_secret, multi_secrets)
          candidates = []
          unless single_secret.nil? || single_secret == ""
            raise ConfigValidationError, "webhook_secret must be a String" unless single_secret.is_a?(String)

            candidates << single_secret
          end

          unless multi_secrets.nil?
            raise ConfigValidationError, "webhook_secrets must be an Array" unless multi_secrets.is_a?(Array)

            multi_secrets.each do |entry|
              unless entry.is_a?(String) && !entry.empty?
                raise ConfigValidationError, "each entry in webhook_secrets must be a non-empty String"
              end

              candidates << entry
            end
          end

          if candidates.length > Constants::MAX_SECRETS
            raise ConfigValidationError, "at most #{Constants::MAX_SECRETS} webhook signing secrets may be configured"
          end

          seen = {}
          validated = []
          candidates.each do |secret|
            validate_single_secret!(secret)
            next if seen.key?(secret)

            seen[secret] = true
            validated << secret.dup.freeze
          end
          validated.freeze
        end

        def self.validate_single_secret!(secret)
          unless secret.is_a?(String) && !secret.empty?
            raise ConfigValidationError, "webhook signing secret must be a non-empty String"
          end

          utf8_secret = secret.encoding == Encoding::UTF_8 ? secret : secret.dup.force_encoding(Encoding::UTF_8)
          unless utf8_secret.valid_encoding?
            raise ConfigValidationError, "webhook signing secret must be valid UTF-8"
          end

          if utf8_secret.strip != utf8_secret || utf8_secret.strip.empty?
            raise ConfigValidationError, "webhook signing secret must not have leading or trailing whitespace"
          end

          if utf8_secret.match?(Constants::CONTROL_OR_LINE_SEP_RE)
            raise ConfigValidationError, "webhook signing secret must not contain control characters"
          end

          lower = utf8_secret.downcase(:ascii)
          if Constants::BARE_SECRET_PREFIXES.include?(lower)
            raise ConfigValidationError, "webhook signing secret must include secret material after its prefix"
          end

          Constants::DISALLOWED_SECRET_PREFIXES.each do |prefix|
            if lower.start_with?(prefix)
              raise ConfigValidationError, "webhook signing secret must not be a Paymos API key or API secret"
            end
          end
        end

        # Strictly parses t=<unix>,v1=<64-lowercase-hex>[,v1=<64-lowercase-hex>].
        # Returns ParsedSignature or nil on any violation.
        def self.parse_signature_header(header)
          return nil unless header.is_a?(String)

          raw = header.b
          return nil if raw.empty? || raw.bytesize > Constants::MAX_SIGNATURE_HEADER_BYTES

          # Reject any whitespace, control character, DEL, or non-ASCII byte.
          raw.each_byte do |byte|
            return nil if byte < 0x21 || byte >= 0x7F
          end

          ascii = raw.dup.force_encoding(Encoding::US_ASCII)
          parts = ascii.split(",", -1)
          return nil if parts.empty? || parts.length > Constants::MAX_V1_SIGNATURES + 1

          timestamp = nil
          timestamp_raw = nil
          signatures = []

          parts.each do |part|
            return nil if part.empty?
            return nil unless part.count("=") == 1

            key, val = part.split("=", 2)
            case key
            when "t"
              return nil unless timestamp.nil?
              return nil unless CANONICAL_TIMESTAMP_RE.match?(val)

              timestamp = val.to_i
              timestamp_raw = val
            when "v1"
              return nil if signatures.length >= Constants::MAX_V1_SIGNATURES
              return nil unless LOWERCASE_HEX_64_RE.match?(val)

              signatures << val
            else
              return nil
            end
          end

          return nil if timestamp.nil? || signatures.empty?

          ParsedSignature.new(timestamp: timestamp, timestamp_raw: timestamp_raw, signatures: signatures.freeze)
        end

        # Verifies X-Webhook-Signature over exact raw request bytes.
        # Ordering:
        #   1) Strict signature header parsing -> :invalid_signature
        #   2) Replay tolerance window check   -> :timestamp_skew
        #   3) Constant-time HMAC across ALL (secret, v1) pairs (or dummy HMAC when unconfigured) -> :invalid_signature
        def verify_signature(signature_header, raw_body, now: nil)
          return SignatureResult.new(valid: false, error_code: :invalid_signature) unless raw_body.is_a?(String)

          parsed = self.class.parse_signature_header(signature_header)
          return SignatureResult.new(valid: false, error_code: :invalid_signature) if parsed.nil?

          current_time = now.nil? ? Time.now.to_i : now
          unless current_time.is_a?(Integer) && current_time >= 0
            return SignatureResult.new(valid: false, error_code: :invalid_signature)
          end

          if (current_time - parsed.timestamp).abs > @tolerance_seconds
            return SignatureResult.new(valid: false, error_code: :timestamp_skew, timestamp: parsed.timestamp)
          end

          signed_payload = +"#{parsed.timestamp_raw}.".b
          signed_payload << raw_body.b

          if @secrets.empty?
            dummy_expected = OpenSSL::HMAC.hexdigest("SHA256", DUMMY_HMAC_KEY, signed_payload)
            parsed.signatures.each do |candidate|
              OpenSSL.fixed_length_secure_compare(dummy_expected, candidate)
            end
            return SignatureResult.new(valid: false, error_code: :invalid_signature, timestamp: parsed.timestamp)
          end

          matched_bits = 0
          @secrets.each do |secret|
            expected = OpenSSL::HMAC.hexdigest("SHA256", secret, signed_payload)
            parsed.signatures.each do |candidate|
              matched_bits |= OpenSSL.fixed_length_secure_compare(expected, candidate) ? 1 : 0
            end
          end

          if matched_bits == 1
            SignatureResult.new(valid: true, error_code: nil, timestamp: parsed.timestamp)
          else
            SignatureResult.new(valid: false, error_code: :invalid_signature, timestamp: parsed.timestamp)
          end
        end

        # Validates UTF-8 encoding, linear JSON nesting depth, prototype/dangerous keys,
        # and the canonical Paymos webhook envelope (event_id, event_type, version, occurred_at, data).
        def parse_and_validate_event(raw_body)
          return EventResult.new(valid: false, error_code: :invalid_json) unless raw_body.is_a?(String)

          utf8_body = raw_body.b.force_encoding(Encoding::UTF_8)
          return EventResult.new(valid: false, error_code: :invalid_utf8) unless utf8_body.valid_encoding?
          return EventResult.new(valid: false, error_code: :invalid_json) if utf8_body.empty?

          depth_status = self.class.check_json_nesting_depth(utf8_body, @max_json_depth)
          return EventResult.new(valid: false, error_code: :invalid_payload) if depth_status == :too_deep
          return EventResult.new(valid: false, error_code: :invalid_json) if depth_status == :unbalanced

          parsed = begin
            JSON.parse(utf8_body, max_nesting: @max_json_depth, allow_nan: false)
          rescue JSON::NestingError
            return EventResult.new(valid: false, error_code: :invalid_payload)
          rescue JSON::ParserError
            return EventResult.new(valid: false, error_code: :invalid_json)
          end

          return EventResult.new(valid: false, error_code: :invalid_payload) unless parsed.is_a?(Hash)
          return EventResult.new(valid: false, error_code: :invalid_payload) if self.class.contains_dangerous_keys?(parsed)

          validate_envelope(parsed, utf8_body)
        end

        # Linear O(n) single-pass JSON nesting-depth guard executed before JSON.parse allocates objects.
        def self.check_json_nesting_depth(utf8_body, max_depth)
          in_string = false
          escaped = false
          depth = 0

          utf8_body.each_byte do |byte|
            if in_string
              if escaped
                escaped = false
              elsif byte == 0x5C # \
                escaped = true
              elsif byte == 0x22 # "
                in_string = false
              end
            else
              case byte
              when 0x22 # "
                in_string = true
              when 0x7B, 0x5B # { or [
                depth += 1
                return :too_deep if depth > max_depth
              when 0x7D, 0x5D # } or ]
                depth -= 1
                return :unbalanced if depth.negative?
              end
            end
          end

          :ok
        end

        # Iterative tree walk rejecting prototype-pollution and NUL-byte keys at any nesting level.
        def self.contains_dangerous_keys?(root)
          stack = [root]
          until stack.empty?
            current = stack.pop
            case current
            when Hash
              current.each do |k, v|
                return true unless k.is_a?(String)
                return true if Constants::DANGEROUS_JSON_KEYS.include?(k)
                return true if k.include?("\x00")

                stack << v if v.is_a?(Hash) || v.is_a?(Array)
              end
            when Array
              current.each do |item|
                stack << item if item.is_a?(Hash) || item.is_a?(Array)
              end
            end
          end
          false
        end

        private

        def validate_envelope(parsed, utf8_body)
          event_id = parsed["event_id"]
          event_type = parsed["event_type"]
          version = parsed["version"]
          occurred_at = parsed["occurred_at"]
          data = parsed["data"]

          unless valid_event_id?(event_id)
            return EventResult.new(valid: false, error_code: :invalid_payload)
          end

          unless valid_event_type_syntax?(event_type)
            return EventResult.new(valid: false, error_code: :invalid_payload)
          end

          if !@allow_unknown_event_types && !Constants::CANONICAL_EVENT_TYPES.include?(event_type)
            return EventResult.new(valid: false, error_code: :unsupported_event_type)
          end

          unless version.is_a?(Integer) && version.positive?
            return EventResult.new(valid: false, error_code: :invalid_payload)
          end

          unless occurred_at.is_a?(Integer) && occurred_at >= 0 && occurred_at <= Constants::MAX_OCCURRED_AT
            return EventResult.new(valid: false, error_code: :invalid_payload)
          end

          unless data.is_a?(Hash)
            return EventResult.new(valid: false, error_code: :invalid_payload)
          end

          EventResult.new(
            valid: true,
            error_code: nil,
            event: ParsedEvent.new(
              event_id: event_id,
              event_type: event_type,
              version: version,
              occurred_at: occurred_at,
              data: data,
              raw_payload: utf8_body
            )
          )
        end

        def valid_event_id?(value)
          value.is_a?(String) &&
            !value.empty? &&
            value.bytesize <= Constants::MAX_EVENT_ID_BYTES &&
            value.strip == value &&
            !value.match?(Constants::CONTROL_OR_LINE_SEP_RE)
        end

        def valid_event_type_syntax?(value)
          value.is_a?(String) &&
            !value.empty? &&
            value.bytesize <= Constants::MAX_EVENT_TYPE_BYTES &&
            Constants::SAFE_EVENT_TYPE_RE.match?(value)
        end
      end
    end
  end
end
