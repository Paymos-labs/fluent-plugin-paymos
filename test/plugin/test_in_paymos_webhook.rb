# frozen_string_literal: true

require_relative "../helper"

begin
  require "protocol/http/headers"
  PROTOCOL_HTTP_AVAILABLE = true
rescue LoadError
  PROTOCOL_HTTP_AVAILABLE = false
end

class PaymosWebhookInputTest < Test::Unit::TestCase
  include PaymosTestHelpers

  Constants = Fluent::Plugin::Paymos::Constants

  MockHttpReq = Struct.new(:headers, :body, :path, keyword_init: true)

  # Mirrors Fluent::PluginHelper::HttpServer::Request wrapping a Protocol::HTTP::Request
  # whose body is a chunked Readable stream (arity-0 #read returning chunks then nil).
  class ChunkedReadableBody
    attr_reader :chunks_read, :closed

    def initialize(chunks, length: nil)
      @chunks = chunks.dup
      @length = length
      @chunks_read = 0
      @closed = false
    end

    def length
      @length
    end

    def read
      return nil if @closed || @chunks.empty?

      @chunks_read += 1
      @chunks.shift
    end

    def close(_error = nil)
      @closed = true
    end
  end

  class WrappedProtocolRequest
    attr_reader :headers

    def initialize(headers:, raw_body_stream:)
      @headers = headers
      @request = Struct.new(:body).new(raw_body_stream)
    end

    def body
      @request.body&.read
    end
  end

  def setup
    Fluent::Test.setup
  end

  def create_driver(conf = "")
    Fluent::Test::Driver::Input.new(Fluent::Plugin::PaymosWebhookInput).configure(conf)
  end

  def assert_rfc9457(resp, expected_status, expected_code, extra_headers: {})
    status, headers, body = resp
    assert_equal expected_status, status
    assert_equal "application/problem+json; charset=utf-8", headers["Content-Type"]
    assert_equal "nosniff", headers["X-Content-Type-Options"]
    assert_equal "no-store", headers["Cache-Control"]
    extra_headers.each do |k, v|
      assert_equal v, headers[k], "Expected header #{k}=#{v}"
    end

    parsed = JSON.parse(body)
    assert_equal expected_status, parsed["status"]
    assert_equal expected_code, parsed["code"]
    assert_equal "https://paymos.io/docs/errors/codes##{expected_code}", parsed["type"]
    assert_false parsed.key?("error")
    parsed
  end

  def test_defaults_and_secret_masking
    d = create_driver(<<~CONF)
      webhook_secret whsec_super_secret_single
      webhook_secrets ["whsec_super_secret_rot1", "whsec_super_secret_rot2"]
    CONF

    plugin = d.instance
    assert_equal "127.0.0.1", plugin.bind
    assert_equal 9880, plugin.port
    assert_equal "/webhooks/paymos", plugin.path
    assert_equal "paymos", plugin.tag_prefix
    assert_equal 300, plugin.tolerance_seconds
    assert_equal 1_048_576, plugin.max_body_bytes
    assert_equal 86_400, plugin.dedup_ttl_seconds
    assert_equal 10_000, plugin.dedup_max_entries
    assert_false plugin.allow_unknown_event_types
    assert_false plugin.emit_raw_payload
    assert_false plugin.multi_workers_ready?

    masked = plugin.config.to_s
    assert_not_include masked, "whsec_super_secret_single"
    assert_not_include masked, "whsec_super_secret_rot1"
    assert_not_include masked, "whsec_super_secret_rot2"
  end

  def test_config_validation_rejects_unsafe_settings
    invalid_configs = [
      "bind \"\"",
      "bind 127.0.0.1/evil",
      "bind user@127.0.0.1",
      "bind 127.0.0.1?q=1",
      "bind 127.0.0.1#frag",
      "port 0",
      "port 70000",
      "path webhooks/no-leading-slash",
      "path /webhooks/../escape",
      "path /webhooks/paymos?a=1",
      "tag_prefix paymos.*",
      "tag_prefix .paymos",
      "webhook_secret pk_live_wrong_key_type",
      "webhook_secret rk_test_wrong_key_type",
      "webhook_secret sk_live_wrong_key_type",
      "webhook_secret whsec_",
      "webhook_secrets [\"whsec_1\",\"whsec_2\",\"whsec_3\",\"whsec_4\",\"whsec_5\",\"whsec_6\",\"whsec_7\",\"whsec_8\",\"whsec_9\"]",
      "tolerance_seconds -1",
      "tolerance_seconds 86401",
      "max_body_bytes 100",
      "max_body_bytes 20000000",
      "dedup_ttl_seconds -1",
      "dedup_max_entries -1"
    ]

    invalid_configs.each do |conf|
      assert_raise(Fluent::ConfigError, "Expected ConfigError for: #{conf}") do
        create_driver(conf)
      end
    end
  end

  def test_strict_http_ordering_405_415_413_401_400
    secret = "whsec_order_secret"
    d = create_driver(<<~CONF)
      webhook_secret #{secret}
      max_body_bytes 512
      tolerance_seconds 300
    CONF
    plugin = d.instance
    plugin.clock = -> { 1_700_000_000 }

    # 1. 405 takes precedence over 415/413/401
    %w[GET PUT PATCH DELETE OPTIONS].each do |verb|
      req = MockHttpReq.new(headers: { "Content-Type" => "text/plain", "Content-Length" => "999999" }, body: "")
      assert_rfc9457(plugin.handle_http_request(verb, req), 405, "method_not_allowed",
                     extra_headers: { "Allow" => "POST" })
    end
    status_head, headers_head, body_head = plugin.handle_http_request("HEAD", MockHttpReq.new(headers: {}, body: ""))
    assert_equal 405, status_head
    assert_equal "POST", headers_head["Allow"]
    assert_equal "", body_head

    # 404 default handler
    assert_rfc9457(plugin.handle_not_found(MockHttpReq.new(headers: {}, body: "")), 404, "not_found")

    # 2. 415 takes precedence over 413/401
    [
      {},
      { "Content-Type" => "text/plain" },
      { "Content-Type" => "application/json; charset=iso-8859-1" },
      { "Content-Type" => ["application/json", "application/json"] }
    ].each do |hdrs|
      req = MockHttpReq.new(headers: hdrs.merge("Content-Length" => "999999"), body: "")
      assert_rfc9457(plugin.handle_http_request("POST", req), 415, "unsupported_media_type")
    end

    # 3. 413 takes precedence over 401 (via Content-Length BEFORE reading body)
    unread_stream = ChunkedReadableBody.new(["x" * 600])
    req_cl = WrappedProtocolRequest.new(
      headers: { "Content-Type" => "application/json; charset=utf-8", "Content-Length" => "600" },
      raw_body_stream: unread_stream
    )
    assert_rfc9457(plugin.handle_http_request("POST", req_cl), 413, "payload_too_large")
    assert_equal 0, unread_stream.chunks_read

    # 3b. 413 on streaming chunked body aborts mid-stream without reading subsequent chunks
    chunked_oversized = ChunkedReadableBody.new(["a" * 300, "b" * 300, "c" * 300])
    req_stream = WrappedProtocolRequest.new(
      headers: { "Content-Type" => "application/json" },
      raw_body_stream: chunked_oversized
    )
    assert_rfc9457(plugin.handle_http_request("POST", req_stream), 413, "payload_too_large")
    assert_equal 2, chunked_oversized.chunks_read
    assert_true chunked_oversized.closed

    # 4. 401 missing / duplicate / malformed signature
    body = sample_event_json
    sig = sign_webhook_header(secret: secret, timestamp: 1_700_000_000, raw_body: body)

    req_missing = MockHttpReq.new(headers: { "Content-Type" => "application/json" }, body: body)
    assert_rfc9457(plugin.handle_http_request("POST", req_missing), 401, "invalid_signature")

    req_dup = MockHttpReq.new(
      headers: [["Content-Type", "application/json"], ["X-Webhook-Signature", sig], ["X-Webhook-Signature", sig]],
      body: body
    )
    assert_rfc9457(plugin.handle_http_request("POST", req_dup), 401, "invalid_signature")

    # 5. 401 timestamp_skew
    stale_sig = sign_webhook_header(secret: secret, timestamp: 1_699_999_000, raw_body: body)
    req_stale = MockHttpReq.new(
      headers: { "Content-Type" => "application/json", "X-Webhook-Signature" => stale_sig },
      body: body
    )
    assert_rfc9457(plugin.handle_http_request("POST", req_stale), 401, "timestamp_skew")

    # 6. 401 wrong HMAC
    bad_sig = sign_webhook_header(secret: "whsec_wrong", timestamp: 1_700_000_000, raw_body: body)
    req_bad = MockHttpReq.new(
      headers: { "Content-Type" => "application/json", "X-Webhook-Signature" => bad_sig },
      body: body
    )
    assert_rfc9457(plugin.handle_http_request("POST", req_bad), 401, "invalid_signature")

    # 7. 400 on valid signature with bad payload (invalid UTF-8, invalid JSON, unknown event)
    bad_utf8 = "\xFF\xFE".b
    sig_utf8 = sign_webhook_header(secret: secret, timestamp: 1_700_000_000, raw_body: bad_utf8)
    assert_rfc9457(
      plugin.handle_http_request("POST", MockHttpReq.new(
        headers: { "Content-Type" => "application/json", "X-Webhook-Signature" => sig_utf8 },
        body: bad_utf8
      )),
      400, "invalid_utf8"
    )

    bad_json = "{not-json"
    sig_json = sign_webhook_header(secret: secret, timestamp: 1_700_000_000, raw_body: bad_json)
    assert_rfc9457(
      plugin.handle_http_request("POST", MockHttpReq.new(
        headers: { "Content-Type" => "application/json", "X-Webhook-Signature" => sig_json },
        body: bad_json
      )),
      400, "invalid_json"
    )

    assert_equal 0, d.events.length
  end

  def test_zero_secret_presence_oracle_byte_identical_responses
    d_unconfigured = create_driver("")
    d_configured = create_driver("webhook_secret whsec_real_production_secret")

    d_unconfigured.instance.clock = -> { 1_700_000_000 }
    d_configured.instance.clock = -> { 1_700_000_000 }

    body = sample_event_json
    wrong_sig = sign_webhook_header(secret: "whsec_attacker_guess", timestamp: 1_700_000_000, raw_body: body)
    skew_sig = sign_webhook_header(secret: "whsec_attacker_guess", timestamp: 1_699_999_000, raw_body: body)

    probes = [
      MockHttpReq.new(headers: { "Content-Type" => "application/json" }, body: body),
      MockHttpReq.new(headers: { "Content-Type" => "application/json", "X-Webhook-Signature" => "bad" }, body: body),
      MockHttpReq.new(headers: [["Content-Type", "application/json"], ["X-Webhook-Signature", wrong_sig], ["X-Webhook-Signature", wrong_sig]], body: body),
      MockHttpReq.new(headers: { "Content-Type" => "application/json", "X-Webhook-Signature" => skew_sig }, body: body),
      MockHttpReq.new(headers: { "Content-Type" => "application/json", "X-Webhook-Signature" => wrong_sig }, body: body)
    ]

    probes.each_with_index do |probe, idx|
      resp_unconf = d_unconfigured.instance.handle_http_request("POST", probe)
      resp_conf = d_configured.instance.handle_http_request("POST", probe)
      assert_equal resp_conf, resp_unconf, "Oracle leak detected on probe ##{idx}"
    end
  end

  def test_all_18_canonical_events_and_dual_v1_secret_rotation
    s_old = "whsec_rotation_old"
    s_new = "whsec_rotation_new"
    d = create_driver(<<~CONF)
      tag_prefix paymos_prod
      webhook_secrets ["#{s_new}", "#{s_old}"]
      emit_raw_payload true
    CONF
    plugin = d.instance
    plugin.clock = -> { 1_700_000_000 }

    Constants::CANONICAL_EVENT_TYPES.each_with_index do |event_type, idx|
      event_id = "evt_canon_#{idx}"
      body = sample_event_json(
        event_id: event_id,
        event_type: event_type,
        version: 1,
        occurred_at: 1_700_000_000 + idx,
        data: { "id" => "obj_#{idx}", "is_test" => false }
      )
      # Dual v1= header signed with an unrecognized primary and the rotating secondary secret
      sig = sign_webhook_header(
        secret: "whsec_unrecognized_other",
        extra_secrets: [idx.even? ? s_new : s_old],
        timestamp: 1_700_000_000,
        raw_body: body
      )
      # Deliver across multiple chunks via WrappedProtocolRequest
      chunks = [body[0, 32], body[32, 32], body[64..]].compact
      req = WrappedProtocolRequest.new(
        headers: { "Content-Type" => "application/json; charset=UTF-8", "X-Webhook-Signature" => sig },
        raw_body_stream: ChunkedReadableBody.new(chunks)
      )

      status, headers, resp_body = plugin.handle_http_request("POST", req)
      assert_equal 200, status, "Event #{event_type} failed"
      assert_equal "application/json; charset=utf-8", headers["Content-Type"]
      assert_equal "nosniff", headers["X-Content-Type-Options"]
      assert_equal "no-store", headers["Cache-Control"]
      assert_equal({ "received" => true, "duplicate" => false, "event_id" => event_id }, JSON.parse(resp_body))
    end

    assert_equal 18, d.events.length
    Constants::CANONICAL_EVENT_TYPES.each_with_index do |event_type, idx|
      tag, time, record = d.events[idx]
      assert_equal "paymos_prod.#{event_type}", tag
      assert_equal Fluent::EventTime.new(1_700_000_000 + idx), time
      assert_equal "evt_canon_#{idx}", record["event_id"]
      assert_equal event_type, record["event_type"]
      assert_equal 1, record["version"]
      assert_equal 1_700_000_000 + idx, record["occurred_at"]
      assert_equal({ "id" => "obj_#{idx}", "is_test" => false }, record["data"])
      assert_kind_of String, record["raw_payload"]
    end
  end

  def test_dedup_duplicate_in_flight_overloaded_and_emit_failure_release
    secret = "whsec_dedup_secret"
    d = create_driver(<<~CONF)
      webhook_secret #{secret}
      dedup_ttl_seconds 3600
      dedup_max_entries 1
    CONF
    plugin = d.instance
    plugin.clock = -> { 1_700_000_000 }

    body1 = sample_event_json(event_id: "evt_dedup_1")
    sig1 = sign_webhook_header(secret: secret, timestamp: 1_700_000_000, raw_body: body1)
    req1 = MockHttpReq.new(headers: { "Content-Type" => "application/json", "X-Webhook-Signature" => sig1 }, body: body1)

    # First delivery emits once
    status, _, resp_body = plugin.handle_http_request("POST", req1)
    assert_equal 200, status
    assert_equal({ "received" => true, "duplicate" => false, "event_id" => "evt_dedup_1" }, JSON.parse(resp_body))
    assert_equal 1, d.events.length

    # Duplicate delivery returns idempotent 200 without re-emitting
    status2, _, resp_body2 = plugin.handle_http_request("POST", req1)
    assert_equal 200, status2
    assert_equal({ "received" => true, "duplicate" => true, "event_id" => "evt_dedup_1" }, JSON.parse(resp_body2))
    assert_equal 1, d.events.length

    # Second distinct event while max_entries=1 is saturated -> 503 Retry-After: 5 (overloaded)
    body2 = sample_event_json(event_id: "evt_dedup_2")
    sig2 = sign_webhook_header(secret: secret, timestamp: 1_700_000_000, raw_body: body2)
    req2 = MockHttpReq.new(headers: { "Content-Type" => "application/json", "X-Webhook-Signature" => sig2 }, body: body2)
    assert_rfc9457(plugin.handle_http_request("POST", req2), 503, "overloaded", extra_headers: { "Retry-After" => "5" })

    # In-flight collision -> 503 Retry-After: 5
    plugin.dedup_store.clear
    assert_equal :acquired, plugin.dedup_store.acquire("evt_dedup_2")
    assert_rfc9457(plugin.handle_http_request("POST", req2), 503, "event_in_flight",
                   extra_headers: { "Retry-After" => "5" })
    plugin.dedup_store.release("evt_dedup_2")

    # Router emit failure -> 503 Retry-After: 5, zero exception leak, secret redacted in logs, lock released for retry
    original_router = plugin.router
    failing_router = Object.new
    failing_router.define_singleton_method(:emit) do |_tag, _time, _rec|
      raise RuntimeError, "downstream boom with secret #{secret} and sk_live_canary999"
    end
    plugin.router = failing_router

    resp_fail = plugin.handle_http_request("POST", req2)
    assert_rfc9457(resp_fail, 503, "service_unavailable", extra_headers: { "Retry-After" => "5" })
    assert_not_include resp_fail[2], "downstream boom"
    assert_not_include resp_fail[2], secret
    assert_not_include resp_fail[2], "sk_live_canary999"

    logged = d.logs.join("\n")
    assert_not_include logged, secret
    assert_not_include logged, "sk_live_canary999"
    assert_include logged, "[REDACTED]"

    # Because lock was released on emit failure, Paymos retry succeeds once router recovers!
    plugin.router = original_router
    status_retry, _, resp_retry = plugin.handle_http_request("POST", req2)
    assert_equal 200, status_retry
    assert_equal({ "received" => true, "duplicate" => false, "event_id" => "evt_dedup_2" }, JSON.parse(resp_retry))
    assert_equal 2, d.events.length
  end

  def test_protocol_http_headers_duplicate_and_trailer_protection
    omit "protocol-http not loaded" unless PROTOCOL_HTTP_AVAILABLE

    secret = "whsec_proto_hdrs"
    d = create_driver("webhook_secret #{secret}")
    plugin = d.instance
    plugin.clock = -> { 1_700_000_000 }

    body = sample_event_json(event_id: "evt_proto_1")
    sig = sign_webhook_header(secret: secret, timestamp: 1_700_000_000, raw_body: body)

    # Duplicate X-Webhook-Signature in Protocol::HTTP::Headers -> 401
    dup_sig_headers = Protocol::HTTP::Headers.new([
      ["content-type", "application/json"],
      ["x-webhook-signature", sig],
      ["x-webhook-signature", sig]
    ])
    assert_rfc9457(
      plugin.handle_http_request("POST", MockHttpReq.new(headers: dup_sig_headers, body: body)),
      401, "invalid_signature"
    )

    # Duplicate Content-Type in Protocol::HTTP::Headers -> 415 (must not crash with DuplicateHeaderError)
    dup_ct_headers = Protocol::HTTP::Headers.new([
      ["content-type", "application/json"],
      ["content-type", "application/json"],
      ["x-webhook-signature", sig]
    ])
    assert_rfc9457(
      plugin.handle_http_request("POST", MockHttpReq.new(headers: dup_ct_headers, body: body)),
      415, "unsupported_media_type"
    )

    # Duplicate conflicting Content-Length -> 400 (must not crash with DuplicateHeaderError)
    dup_cl_headers = Protocol::HTTP::Headers.new([
      ["content-type", "application/json"],
      ["content-length", "10"],
      ["content-length", "20"],
      ["x-webhook-signature", sig]
    ])
    assert_rfc9457(
      plugin.handle_http_request("POST", MockHttpReq.new(headers: dup_cl_headers, body: body)),
      400, "invalid_request_body"
    )

    # Valid Protocol::HTTP::Headers succeeds
    ok_headers = Protocol::HTTP::Headers.new([
      ["content-type", "application/json; charset=utf-8"],
      ["x-webhook-signature", sig]
    ])
    status, _, resp_body = plugin.handle_http_request("POST", MockHttpReq.new(headers: ok_headers, body: body))
    assert_equal 200, status
    assert_equal({ "received" => true, "duplicate" => false, "event_id" => "evt_proto_1" }, JSON.parse(resp_body))
  end

  def test_live_loopback_http_server_end_to_end
    port = free_loopback_port
    secret = "whsec_live_http_test"
    d = create_driver(<<~CONF)
      bind 127.0.0.1
      port #{port}
      path /webhooks/paymos
      tag_prefix paymos
      webhook_secret #{secret}
    CONF
    d.instance.clock = -> { 1_700_000_000 }

    d.run do
      http = Net::HTTP.new("127.0.0.1", port)
      http.open_timeout = 3
      http.read_timeout = 3

      # GET -> 405 Allow: POST
      get_res = http.get("/webhooks/paymos")
      assert_equal "405", get_res.code
      assert_equal "POST", get_res["Allow"]
      assert_equal "application/problem+json; charset=utf-8", get_res["Content-Type"]

      # Wrong path -> 404
      nf_res = http.post("/wrong/path", "{}", { "Content-Type" => "application/json" })
      assert_equal "404", nf_res.code
      assert_equal "application/problem+json; charset=utf-8", nf_res["Content-Type"]

      # Raw TCP duplicate X-Webhook-Signature headers -> 401
      body = sample_event_json(event_id: "evt_http_e2e_1", event_type: "invoice.paid")
      sig = sign_webhook_header(secret: secret, timestamp: 1_700_000_000, raw_body: body)

      sock = TCPSocket.new("127.0.0.1", port)
      raw_req = "POST /webhooks/paymos HTTP/1.1\r\n" \
                "Host: 127.0.0.1:#{port}\r\n" \
                "Content-Type: application/json\r\n" \
                "Content-Length: #{body.bytesize}\r\n" \
                "X-Webhook-Signature: #{sig}\r\n" \
                "X-Webhook-Signature: #{sig}\r\n" \
                "Connection: close\r\n\r\n" \
                "#{body}"
      sock.write(raw_req)
      raw_resp = sock.read
      sock.close
      assert_include raw_resp, " 401 "
      assert_include raw_resp, '"code":"invalid_signature"'

      # Valid signed POST -> 200 and emitted to Fluentd router
      ok_res = http.post("/webhooks/paymos", body, {
        "Content-Type" => "application/json; charset=utf-8",
        "X-Webhook-Signature" => sig
      })
      assert_equal "200", ok_res.code
      assert_equal({ "received" => true, "duplicate" => false, "event_id" => "evt_http_e2e_1" }, JSON.parse(ok_res.body))

      # Duplicate POST -> 200 duplicate: true, no second emit
      dup_res = http.post("/webhooks/paymos", body, {
        "Content-Type" => "application/json; charset=utf-8",
        "X-Webhook-Signature" => sig
      })
      assert_equal "200", dup_res.code
      assert_equal({ "received" => true, "duplicate" => true, "event_id" => "evt_http_e2e_1" }, JSON.parse(dup_res.body))
    end

    assert_equal 1, d.events.length
    tag, time, record = d.events.first
    assert_equal "paymos.invoice.paid", tag
    assert_equal Fluent::EventTime.new(1_700_000_000), time
    assert_equal "evt_http_e2e_1", record["event_id"]
    assert_false record.key?("raw_payload")
  end

  def test_stream_io_error_and_internal_exception_redaction_with_zero_http_leak
    secret = "whsec_io_err_secret"
    d = create_driver("webhook_secret #{secret}")
    plugin = d.instance

    # 1. Stream I/O error -> 400 invalid_request_body, no e.message leak, secret redacted in logs
    broken_stream = Object.new
    broken_stream.define_singleton_method(:read) do
      raise IOError, "socket reset reading #{secret} and pk_live_io999"
    end
    req_io = WrappedProtocolRequest.new(
      headers: { "CONTENT-TYPE" => "application/json" },
      raw_body_stream: broken_stream
    )
    resp_io = plugin.handle_http_request("POST", req_io)
    assert_rfc9457(resp_io, 400, "invalid_request_body")
    assert_not_include resp_io[2], "socket reset"
    assert_not_include resp_io[2], secret
    assert_not_include resp_io[2], "pk_live_io999"

    # 2. Unexpected internal error -> 500 internal_error, no e.message leak, secret redacted in logs
    body = sample_event_json(event_id: "evt_internal_err")
    sig = sign_webhook_header(secret: secret, timestamp: 1_700_000_000, raw_body: body)
    plugin.clock = -> { raise RuntimeError, "clock failure rk_live_clock888 #{secret}" }
    req_500 = MockHttpReq.new(
      headers: { "CONTENT-TYPE" => "application/json", "X-WEBHOOK-SIGNATURE" => sig },
      body: body
    )
    resp_500 = plugin.handle_http_request("POST", req_500)
    assert_rfc9457(resp_500, 500, "internal_error")
    assert_not_include resp_500[2], "clock failure"
    assert_not_include resp_500[2], "rk_live_clock888"
    assert_not_include resp_500[2], secret

    logged = d.logs.join("\n")
    assert_not_include logged, secret
    assert_not_include logged, "pk_live_io999"
    assert_not_include logged, "rk_live_clock888"
    assert_include logged, "[REDACTED]"

    # 3. Empty webhook_secret "" (e.g. unset ENV var) fails closed with startup warning
    d_empty = create_driver('webhook_secret ""')
    assert_false d_empty.instance.verifier.secrets_configured?
    assert_include d_empty.logs.join("\n"), "fail closed"
  end

  def test_fluentd_118_and_webrick_header_fallbacks_and_head_not_found
    secret = "whsec_compat_hdrs"
    d = create_driver("webhook_secret #{secret}")
    plugin = d.instance
    plugin.clock = -> { 1_700_000_000 }

    # 1. Fluentd 1.14-1.18 Async HTTP Request: no req.headers method, only @request.headers
    body1 = sample_event_json(event_id: "evt_f118")
    sig1 = sign_webhook_header(secret: secret, timestamp: 1_700_000_000, raw_body: body1)
    f118_raw = Struct.new(:headers, :body, :method).new(
      [["content-type", "application/json"], ["x-webhook-signature", sig1]],
      ChunkedReadableBody.new([body1]),
      "POST"
    )
    f118_req = Object.new
    f118_req.instance_variable_set(:@request, f118_raw)
    status1, _, resp1 = plugin.handle_http_request("POST", f118_req)
    assert_equal 200, status1
    assert_equal "evt_f118", JSON.parse(resp1)["event_id"]

    # 2. WEBrick Compat::Server Request: req.header (singular) returning Hash<String, Array<String>>
    body2 = sample_event_json(event_id: "evt_webrick")
    sig2 = sign_webhook_header(secret: secret, timestamp: 1_700_000_000, raw_body: body2)
    webrick_req = Struct.new(:header, :body, :request_method).new(
      { "content-type" => ["application/json"], "x-webhook-signature" => [sig2] },
      body2,
      "POST"
    )
    status2, _, resp2 = plugin.handle_http_request("POST", webrick_req)
    assert_equal 200, status2
    assert_equal "evt_webrick", JSON.parse(resp2)["event_id"]

    # 3. handle_not_found returns empty body for HEAD (both Async @request.method and WEBrick request_method)
    head_async = Object.new
    head_async.instance_variable_set(:@request, Struct.new(:method).new("HEAD"))
    s_ha, h_ha, b_ha = plugin.handle_not_found(head_async)
    assert_equal 404, s_ha
    assert_equal "application/problem+json; charset=utf-8", h_ha["Content-Type"]
    assert_equal "", b_ha

    head_webrick = Struct.new(:request_method).new("HEAD")
    s_hw, _, b_hw = plugin.handle_not_found(head_webrick)
    assert_equal 404, s_hw
    assert_equal "", b_hw
  end

  def test_start_dups_frozen_path_so_server_cannot_mutate_it
    d = create_driver("webhook_secret whsec_path_dup\npath /webhooks/paymos")
    plugin = d.instance
    plugin.path = "/webhooks/paymos".freeze

    mounted_paths = []
    fake_serv = Object.new
    %i[post get head put patch delete options connect trace].each do |verb|
      fake_serv.define_singleton_method(verb) do |p, &_blk|
        p << "/" unless p.end_with?("/") # simulates in-place mutation in server router
        mounted_paths << [verb, p]
      end
    end
    plugin.define_singleton_method(:http_server_create_http_server) do |_title, **_opts, &blk|
      blk.call(fake_serv)
    end

    plugin.start
    assert_equal "/webhooks/paymos", plugin.path
    assert_equal 9, mounted_paths.length
    assert_true mounted_paths.all? { |_v, p| p == "/webhooks/paymos/" }
  end

  def test_trailer_smuggling_blocked_across_protocol_fields_and_streaming
    secret = "whsec_trailer_guard"
    d = create_driver("webhook_secret #{secret}\nmax_body_bytes 512")
    plugin = d.instance
    plugin.clock = -> { 1_700_000_000 }

    body = sample_event_json(event_id: "evt_trailer_1")
    sig = sign_webhook_header(secret: secret, timestamp: 1_700_000_000, raw_body: body)

    # 1. Protocol::HTTP::Headers with trailer! smuggling x-webhook-signature
    if PROTOCOL_HTTP_AVAILABLE
      hdrs = Protocol::HTTP::Headers.new([["content-type", "application/json"]])
      hdrs.trailer!
      hdrs.fields << ["x-webhook-signature", sig]
      assert_rfc9457(
        plugin.handle_http_request("POST", MockHttpReq.new(headers: hdrs, body: body)),
        401, "invalid_signature"
      )
    end

    # 2. Fields+tail fallback (without #header method) excludes trailer entries after @tail
    tail_hdrs = Object.new
    tail_hdrs.instance_variable_set(:@fields, [["content-type", "application/json"], ["x-webhook-signature", sig]])
    tail_hdrs.instance_variable_set(:@tail, 1)
    tail_hdrs.define_singleton_method(:fields) { @fields }
    assert_rfc9457(
      plugin.handle_http_request("POST", MockHttpReq.new(headers: tail_hdrs, body: body)),
      401, "invalid_signature"
    )

    # 3. Streaming body mutating headers mid-read to inject x-webhook-signature trailer -> still 401
    mutable_headers = [["content-type", "application/json"]]
    smuggling_stream = Object.new
    delivered = false
    smuggling_stream.define_singleton_method(:read) do
      return nil if delivered

      delivered = true
      mutable_headers << ["x-webhook-signature", sig]
      body
    end
    req_smuggle = WrappedProtocolRequest.new(headers: mutable_headers, raw_body_stream: smuggling_stream)
    assert_rfc9457(plugin.handle_http_request("POST", req_smuggle), 401, "invalid_signature")

    # 4. Oversized body without signature still returns 413 BEFORE 401
    oversized_req = MockHttpReq.new(headers: { "Content-Type" => "application/json" }, body: "x" * 600)
    assert_rfc9457(plugin.handle_http_request("POST", oversized_req), 413, "payload_too_large")
  end

  def test_non_standard_exception_like_async_stop_releases_in_flight_lock
    secret = "whsec_async_stop"
    d = create_driver("webhook_secret #{secret}")
    plugin = d.instance
    plugin.clock = -> { 1_700_000_000 }

    body = sample_event_json(event_id: "evt_async_stop_1")
    sig = sign_webhook_header(secret: secret, timestamp: 1_700_000_000, raw_body: body)
    req = MockHttpReq.new(headers: { "Content-Type" => "application/json", "X-Webhook-Signature" => sig }, body: body)

    async_stop_class = Class.new(Exception)
    original_router = plugin.router
    stopping_router = Object.new
    stopping_router.define_singleton_method(:emit) { |_t, _tm, _rec| raise async_stop_class, "fiber stopped" }
    plugin.router = stopping_router

    assert_raise(async_stop_class) do
      plugin.handle_http_request("POST", req)
    end
    assert_equal 0, plugin.dedup_store.in_flight_size

    # Retry succeeds cleanly because ensure released @in_flight
    plugin.router = original_router
    status, _, resp_body = plugin.handle_http_request("POST", req)
    assert_equal 200, status
    assert_equal({ "received" => true, "duplicate" => false, "event_id" => "evt_async_stop_1" }, JSON.parse(resp_body))
  end

  def test_invalid_utf8_content_length_kelvin_header_and_io_close_on_413
    secret = "whsec_edge_hardening"
    d = create_driver("webhook_secret #{secret}\nmax_body_bytes 256")
    plugin = d.instance
    plugin.clock = -> { 1_700_000_000 }

    body = sample_event_json(event_id: "evt_edge_1")
    sig = sign_webhook_header(secret: secret, timestamp: 1_700_000_000, raw_body: body)

    # 1. Invalid UTF-8 in Content-Length returns 400 (not 500)
    bad_cl_req = MockHttpReq.new(
      headers: { "Content-Type" => "application/json", "Content-Length" => "\xFF\xFE".dup.force_encoding(Encoding::UTF_8) },
      body: body
    )
    assert_rfc9457(plugin.handle_http_request("POST", bad_cl_req), 400, "invalid_request_body")

    # 2. Kelvin sign (U+212A) header name and invalid UTF-8 header key do not match or crash
    bad_utf8_key = "\xFF".dup.force_encoding(Encoding::UTF_8)
    kelvin_req = MockHttpReq.new(
      headers: [
        ["Content-Type", "application/json"],
        [bad_utf8_key, "ignored"],
        ["X-Webhoo\u212A-Signature", sig]
      ],
      body: body
    )
    assert_rfc9457(plugin.handle_http_request("POST", kelvin_req), 401, "invalid_signature")

    # 3. Oversized StringIO body returns 413 and closes the IO stream
    oversized_io = StringIO.new("a" * 512)
    req_io = MockHttpReq.new(headers: { "Content-Type" => "application/json" }, body: oversized_io)
    assert_rfc9457(plugin.handle_http_request("POST", req_io), 413, "payload_too_large")
    assert_true oversized_io.closed?

    # 4. Invalid UTF-8 in bind/path rejected by validate_network_config!
    plugin_bad = Fluent::Plugin::PaymosWebhookInput.new
    plugin_bad.bind = "\xFF".dup.force_encoding(Encoding::UTF_8)
    assert_raise(Fluent::ConfigError) { plugin_bad.send(:validate_network_config!) }

    plugin_bad_path = Fluent::Plugin::PaymosWebhookInput.new
    plugin_bad_path.path = "/\xFF".dup.force_encoding(Encoding::UTF_8)
    assert_raise(Fluent::ConfigError) { plugin_bad_path.send(:validate_network_config!) }
  end
end
