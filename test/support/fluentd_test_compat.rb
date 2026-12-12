# frozen_string_literal: true

# Lightweight Fluentd v1 compatibility shim used ONLY when running tests locally on platforms
# where Fluentd's native C-extension dependencies cannot be compiled (never loaded in CI or
# when REQUIRE_FLUENTD=1). Faithfully mirrors Fluentd 1.14+ ConfigError, EventTime, Input,
# Configurable (including secret: true masking), PluginHelper::HttpServer (backed by TCPServer),
# and Fluent::Test::Driver::Input.

require "json"
require "socket"
require "uri"

# Prevent `require "fluent/plugin/input"` etc. from raising LoadError when fluentd gem is absent.
%w[
  fluent/plugin/input
  fluent/event
  fluent/time
].each do |feature|
  $LOADED_FEATURES << "#{feature}.rb" unless $LOADED_FEATURES.include?("#{feature}.rb")
end

module Fluent
  class ConfigError < StandardError; end

  class EventTime
    attr_reader :sec, :nsec

    def initialize(sec, nsec = 0)
      @sec = sec.to_i
      @nsec = nsec.to_i
    end

    def ==(other)
      other.is_a?(EventTime) ? (@sec == other.sec && @nsec == other.nsec) : @sec == other
    end

    def to_i
      @sec
    end
  end

  module Config
    class MaskedElement
      def initialize(hash, secret_keys)
        @hash = hash
        @secret_keys = secret_keys
      end

      def [](key)
        k = key.to_s
        return "xxxxxx" if @secret_keys.include?(k) && @hash.key?(k)

        @hash[k]
      end

      def to_s
        lines = @hash.map do |k, v|
          rendered = @secret_keys.include?(k.to_s) ? "xxxxxx" : v.inspect
          "  #{k} #{rendered}"
        end
        "<source>\n#{lines.join("\n")}\n</source>"
      end
    end

    def self.parse(str)
      out = {}
      str.to_s.each_line do |raw_line|
        line = raw_line.strip
        next if line.empty? || line.start_with?("#")
        next if line.start_with?("<") && line.end_with?(">")

        key, val = line.split(/\s+/, 2)
        next if key.nil?

        out[key] = parse_scalar(val.to_s.strip)
      end
      out
    end

    def self.parse_scalar(val)
      if val.start_with?('"') && val.end_with?('"') && val.length >= 2
        JSON.parse(val)
      elsif val.start_with?("[") && val.end_with?("]")
        JSON.parse(val)
      else
        val
      end
    rescue JSON::ParserError
      val
    end
  end

  class TestLogger
    attr_reader :logs

    def initialize
      @logs = []
    end

    %i[trace debug info warn error fatal].each do |level|
      define_method(level) do |msg = nil, **kwargs|
        rendered = kwargs.empty? ? msg.to_s : "#{msg} #{kwargs.map { |k, v| "#{k}=#{v}" }.join(' ')}"
        @logs << "[#{level}] #{rendered}"
      end
    end
  end

  module Plugin
    @input_registry = {}

    def self.register_input(name, klass)
      @input_registry[name.to_s] = klass
    end

    def self.new_input(name)
      klass = @input_registry.fetch(name.to_s) { raise ConfigError, "Unknown input plugin '#{name}'" }
      klass.new
    end

    class CompatHttpRequest
      attr_reader :path, :headers, :body, :request_method

      def initialize(path:, headers:, body:, request_method: "GET")
        @path = path
        @headers = headers
        @body = body
        @request_method = request_method
      end
    end

    class CompatHttpServer
      def initialize(addr:, port:, default_app:)
        @addr = addr
        @port = port
        @default_app = default_app
        @routes = Hash.new { |h, k| h[k] = {} }
        @server = nil
        @thread = nil
        @running = false
      end

      %i[get head post put patch delete options connect trace].each do |verb|
        define_method(verb) do |path, &block|
          norm = path.end_with?("/") ? path : "#{path}/"
          @routes[verb][norm] = block
        end
      end

      def start
        @server = TCPServer.new(@addr, @port)
        @running = true
        @thread = Thread.new do
          while @running
            begin
              client = @server.accept
              handle_client(client)
            rescue IOError, Errno::EBADF, Errno::EINVAL
              break unless @running
            rescue StandardError
              nil
            end
          end
        end
      end

      def stop
        @running = false
        @server&.close
        @thread&.join(2)
      rescue StandardError
        nil
      end

      private

      def handle_client(client)
        request_line = client.gets("\r\n")
        return if request_line.nil?

        method, target, = request_line.strip.split(" ", 3)
        path = target.to_s.split("?", 2).first.to_s
        headers = []
        content_length = nil
        while (line = client.gets("\r\n"))
          stripped = line.chomp("\r\n")
          break if stripped.empty?

          name, value = stripped.split(":", 2)
          next if name.nil?

          v = value.to_s.strip
          headers << [name, v]
          content_length = v.to_i if name.downcase == "content-length" && v.match?(/\A\d+\z/)
        end

        body = if content_length && content_length.positive?
                 client.read(content_length) || "".b
               else
                 "".b
               end

        canonical = path.size >= 2 && !path.end_with?("/") ? "#{path}/" : path
        handler = @routes[method.to_s.downcase.to_sym][canonical] || @default_app
        req = CompatHttpRequest.new(path: path, headers: headers, body: body, request_method: method.to_s.upcase)
        status, resp_headers, resp_body = handler.call(req)
        resp_body_str = resp_body.to_s.b

        client.write("HTTP/1.1 #{status} OK\r\n")
        resp_headers.each { |k, v| client.write("#{k}: #{v}\r\n") }
        client.write("Content-Length: #{resp_body_str.bytesize}\r\n")
        client.write("Connection: close\r\n\r\n")
        client.write(resp_body_str) unless method.to_s.upcase == "HEAD"
      ensure
        client.close unless client.closed?
      end
    end

    class Input
      class << self
        def config_params_meta
          @config_params_meta ||= {}
        end

        def helpers(*_names); end

        def desc(_text); end

        def config_param(name, type = :string, **opts)
          config_params_meta[name.to_sym] = opts.merge(type: type)
          attr_accessor(name)
        end
      end

      attr_accessor :log, :router

      def initialize
        @log = Fluent::TestLogger.new
        @router = nil
        @raw_config = {}
        @http_server = nil
        self.class.config_params_meta.each do |name, meta|
          val = meta[:default]
          instance_variable_set(:"@#{name}", val.is_a?(Array) ? val.dup : val)
        end
      end

      def configure(conf)
        parsed = conf.is_a?(Hash) ? conf : Fluent::Config.parse(conf)
        @raw_config = parsed
        self.class.config_params_meta.each do |name, meta|
          key = name.to_s
          next unless parsed.key?(key)

          raw = parsed[key]
          coerced = coerce_param(raw, meta[:type])
          instance_variable_set(:"@#{name}", coerced)
        end
        self
      end

      def config
        secret_keys = self.class.config_params_meta.select { |_, m| m[:secret] }.keys.map(&:to_s)
        Fluent::Config::MaskedElement.new(@raw_config, secret_keys)
      end

      def http_server_create_http_server(_title, addr:, port:, logger:, default_app: nil)
        @http_server = CompatHttpServer.new(addr: addr, port: port, default_app: default_app)
        yield @http_server
        @http_server.start
      end

      def start
        self
      end

      def stop
        @http_server&.stop
        self
      end

      def shutdown
        self
      end

      def close
        self
      end

      def terminate
        self
      end

      def multi_workers_ready?
        false
      end

      private

      def coerce_param(raw, type)
        case type
        when :integer
          raw.is_a?(Integer) ? raw : Integer(raw.to_s, 10)
        when :bool
          return raw if raw == true || raw == false

          raw.to_s.downcase == "true"
        when :array
          raw.is_a?(Array) ? raw : raw.to_s.split(",").map(&:strip)
        else
          raw.nil? ? nil : raw.to_s
        end
      rescue ArgumentError => e
        raise Fluent::ConfigError, e.message
      end
    end
  end

  module Test
    def self.setup; end

    module Driver
      class TestRouter
        def initialize(driver)
          @driver = driver
        end

        def emit(tag, time, record)
          @driver.record_event(tag, time, record)
        end
      end

      class Input
        attr_reader :instance, :events

        def initialize(klass)
          @instance = klass.new
          @events = []
          @instance.router = TestRouter.new(self)
        end

        def configure(conf)
          @instance.configure(conf)
          self
        end

        def record_event(tag, time, record)
          @events << [tag, time, record]
        end

        def emit_count
          @events.length
        end

        def record_count
          @events.length
        end

        def logs
          @instance.log.logs
        end

        def run(start: true, shutdown: true)
          @instance.start if start
          yield if block_given?
        ensure
          if shutdown
            @instance.stop
            @instance.shutdown
            @instance.close
            @instance.terminate
          end
        end
      end
    end
  end
end
