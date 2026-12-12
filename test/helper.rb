# frozen_string_literal: true

$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))

require "test/unit"
require "json"
require "openssl"
require "net/http"
require "socket"
require "stringio"

begin
  require "fluent/test"
  require "fluent/test/driver/input"
  FLUENTD_RUNTIME_AVAILABLE = true
rescue LoadError
  raise if ENV["CI"] || ENV["REQUIRE_FLUENTD"] == "1"

  FLUENTD_RUNTIME_AVAILABLE = false
  require_relative "support/fluentd_test_compat"
end

require "fluent/plugin/in_paymos_webhook"

module PaymosTestHelpers
  def sign_webhook_header(secret:, timestamp:, raw_body:, extra_secrets: [])
    sigs = ([secret] + Array(extra_secrets)).map do |sec|
      OpenSSL::HMAC.hexdigest("SHA256", sec, "#{timestamp}.#{raw_body}")
    end
    "t=#{timestamp},#{sigs.map { |s| "v1=#{s}" }.join(',')}"
  end

  def sample_event_json(
    event_id: "evt_test_001",
    event_type: "invoice.paid",
    version: 1,
    occurred_at: 1_700_000_000,
    data: { "invoice_id" => "inv_001", "status" => "paid", "is_test" => false }
  )
    JSON.generate(
      "event_id" => event_id,
      "event_type" => event_type,
      "version" => version,
      "occurred_at" => occurred_at,
      "data" => data
    )
  end

  def free_loopback_port
    server = TCPServer.new("127.0.0.1", 0)
    port = server.addr[1]
    server.close
    port
  end
end
