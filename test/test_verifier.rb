# frozen_string_literal: true

require_relative "helper"

class VerifierTest < Test::Unit::TestCase
  include PaymosTestHelpers

  Verifier = Fluent::Plugin::Paymos::Verifier
  Constants = Fluent::Plugin::Paymos::Constants

  def test_strict_header_parser_accepts_valid_headers
    hex1 = "a" * 64
    hex2 = "0123456789abcdef" * 4

    parsed = Verifier.parse_signature_header("t=1700000000,v1=#{hex1}")
    assert_not_nil parsed
    assert_equal 1_700_000_000, parsed.timestamp
    assert_equal [hex1], parsed.signatures

    # 16 v1= entries allowed (exact maximum)
    sixteen = (1..16).map { "v1=#{hex2}" }.join(",")
    parsed16 = Verifier.parse_signature_header("t=1700000000,#{sixteen}")
    assert_not_nil parsed16
    assert_equal 16, parsed16.signatures.length
  end

  def test_strict_header_parser_rejects_malformed_variants
    valid_hex = "a" * 64
    upper_hex = "A" * 64
    seventeen = (1..17).map { "v1=#{valid_hex}" }.join(",")

    bad_headers = [
      nil,
      "",
      ["t=1700000000,v1=#{valid_hex}"],
      "t=1700000000,v1=#{upper_hex}", # uppercase hex
      "t=1700000000, v1=#{valid_hex}", # space after comma
      "t=1700000000 ,v1=#{valid_hex}", # space before comma
      "t =1700000000,v1=#{valid_hex}", # space before =
      "t= 1700000000,v1=#{valid_hex}", # space after =
      " t=1700000000,v1=#{valid_hex}", # leading space
      "t=1700000000,v1=#{valid_hex} ", # trailing space
      "t=1700000000,v1=#{valid_hex}=extra", # extra =
      "t=1700000000,v1=#{valid_hex},v2=#{valid_hex}", # unknown key
      "t=1700000000,foo=bar,v1=#{valid_hex}", # unknown key
      "T=1700000000,v1=#{valid_hex}", # uppercase key
      "t=1700000000,V1=#{valid_hex}", # uppercase key
      "t=1700000000,t=1700000000,v1=#{valid_hex}", # duplicate t=
      "t=01700000000,v1=#{valid_hex}", # leading zero
      "t=-1700000000,v1=#{valid_hex}", # negative timestamp
      "t=+1700000000,v1=#{valid_hex}", # plus sign
      "t=1700000000,v1=#{valid_hex},", # trailing comma
      ",t=1700000000,v1=#{valid_hex}", # leading comma
      "t=1700000000,v1=#{'a' * 63}", # 63 chars
      "t=1700000000,v1=#{'a' * 65}", # 65 chars
      "t=1700000000", # missing v1
      "v1=#{valid_hex}", # missing t
      "t=1700000000,#{seventeen}", # >16 v1= entries
      "t=1700000000,v1=#{valid_hex}\r\n", # control chars
      "t=1700000000,v1=#{valid_hex}" + ("a" * 5000), # >4096 bytes
      "\xFF\xFEt=1700000000,v1=#{valid_hex}".dup.force_encoding(Encoding::UTF_8), # invalid UTF-8
      "t=1700000000,v1=#{valid_hex}".encode(Encoding::UTF_16BE) # non-ASCII UTF-16
    ]

    bad_headers.each do |header|
      assert_nil Verifier.parse_signature_header(header), "Expected parser to reject: #{header.inspect}"
    end
  end

  def test_secret_validation_fail_closed
    # Up to 8 secrets allowed and deduplicated
    secrets = (1..8).map { |i| "whsec_secret_#{i}" }
    validated = Verifier.validate_secrets!(nil, secrets)
    assert_equal 8, validated.length

    deduped = Verifier.validate_secrets!("whsec_a", %w[whsec_a whsec_b])
    assert_equal %w[whsec_a whsec_b], deduped

    # >8 secrets rejected
    assert_raise(Fluent::Plugin::Paymos::ConfigValidationError) do
      Verifier.validate_secrets!("whsec_0", secrets)
    end

    # Disallowed API key/secret prefixes and bare prefixes rejected
    %w[
      whsec_
      whsec_live_
      whsec_test_
      pk_live_abc123
      pk_test_abc123
      rk_live_abc123
      rk_test_abc123
      sk_live_abc123
      sk_test_abc123
    ].each do |bad|
      assert_raise(Fluent::Plugin::Paymos::ConfigValidationError, "Expected rejection for #{bad}") do
        Verifier.validate_secrets!(bad, [])
      end
    end

    # Whitespace & control chars rejected
    [" whsec_abc", "whsec_abc ", "   ", "whsec_abc\n123", "whsec_abc\x00def", "whsec_\u2028abc"].each do |bad|
      assert_raise(Fluent::Plugin::Paymos::ConfigValidationError) do
        Verifier.validate_secrets!(bad, [])
      end
    end
  end

  def test_replay_tolerance_boundaries
    secret = "whsec_replay_test"
    body = sample_event_json
    ts = 1_700_000_000
    header = sign_webhook_header(secret: secret, timestamp: ts, raw_body: body)
    verifier = Verifier.new(secrets: [secret], tolerance_seconds: 300)

    assert_true verifier.verify_signature(header, body, now: ts).valid?
    assert_true verifier.verify_signature(header, body, now: ts + 300).valid?
    assert_true verifier.verify_signature(header, body, now: ts - 300).valid?

    late = verifier.verify_signature(header, body, now: ts + 301)
    assert_false late.valid?
    assert_equal :timestamp_skew, late.error_code

    future = verifier.verify_signature(header, body, now: ts - 301)
    assert_false future.valid?
    assert_equal :timestamp_skew, future.error_code
  end

  def with_secure_compare_counter
    compare_calls = 0
    original = OpenSSL.method(:fixed_length_secure_compare)
    sc = OpenSSL.singleton_class
    sc.send(:remove_method, :fixed_length_secure_compare)
    sc.define_method(:fixed_length_secure_compare) do |a, b|
      compare_calls += 1
      original.call(a, b)
    end

    yield(-> { compare_calls })
  ensure
    sc = OpenSSL.singleton_class
    sc.send(:remove_method, :fixed_length_secure_compare) if sc.method_defined?(:fixed_length_secure_compare)
    sc.define_method(:fixed_length_secure_compare, original)
  end

  def test_constant_time_evaluates_all_secret_and_v1_pairs_without_early_exit
    s1 = "whsec_rot_1"
    s2 = "whsec_rot_2"
    s3 = "whsec_rot_3"
    body = sample_event_json
    ts = 1_700_000_000
    # Match on the very first pair (s1, v1[0]) and still verify all 3 * 2 = 6 comparisons execute.
    header = sign_webhook_header(secret: s1, timestamp: ts, raw_body: body, extra_secrets: [s3])
    verifier = Verifier.new(secrets: [s1, s2, s3], tolerance_seconds: 300)

    with_secure_compare_counter do |count|
      res = verifier.verify_signature(header, body, now: ts)
      assert_true res.valid?
      assert_equal 6, count.call
    end
  end

  def test_unconfigured_secret_runs_dummy_hmac_with_zero_oracle
    body = sample_event_json
    ts = 1_700_000_000
    valid_fmt_header = sign_webhook_header(secret: "whsec_other", timestamp: ts, raw_body: body, extra_secrets: ["whsec_other2"])

    unconfigured = Verifier.new(secrets: [], tolerance_seconds: 300)
    configured = Verifier.new(secrets: ["whsec_configured"], tolerance_seconds: 300)

    # Skewed timestamp returns identical :timestamp_skew regardless of secret presence
    assert_equal configured.verify_signature(valid_fmt_header, body, now: ts + 500).error_code,
                 unconfigured.verify_signature(valid_fmt_header, body, now: ts + 500).error_code
    assert_equal :timestamp_skew, unconfigured.verify_signature(valid_fmt_header, body, now: ts + 500).error_code

    # Malformed header returns identical :invalid_signature
    assert_equal :invalid_signature, unconfigured.verify_signature("malformed", body, now: ts).error_code

    # Valid-format header runs dummy fixed_length_secure_compare for every v1 entry and returns :invalid_signature
    with_secure_compare_counter do |count|
      res = unconfigured.verify_signature(valid_fmt_header, body, now: ts)
      assert_false res.valid?
      assert_equal :invalid_signature, res.error_code
      assert_equal 2, count.call
    end
  end

  def test_utf8_depth_dangerous_keys_and_canonical_events
    verifier = Verifier.new(secrets: ["whsec_test"], tolerance_seconds: 300)

    # Invalid UTF-8
    res_utf8 = verifier.parse_and_validate_event("\xFF\xFE".b)
    assert_false res_utf8.valid?
    assert_equal :invalid_utf8, res_utf8.error_code

    # Invalid JSON / empty
    assert_equal :invalid_json, verifier.parse_and_validate_event("").error_code
    assert_equal :invalid_json, verifier.parse_and_validate_event("{bad").error_code

    # Non-object JSON
    %w[[] "hello" 42 true null].each do |raw|
      assert_equal :invalid_payload, verifier.parse_and_validate_event(raw).error_code
    end

    # Linear nesting depth guard: depth 64 passes, depth 65 fails (objects and arrays)
    # root(1) + nested_63(63) = 64
    nested_63 = (1..63).reduce("ok") { |acc, _| { "a" => acc } }
    res_64 = verifier.parse_and_validate_event(sample_event_json(data: nested_63))
    assert_true res_64.valid?

    # root(1) + nested_64(64) = 65
    nested_64 = (1..64).reduce("too_deep") { |acc, _| { "a" => acc } }
    res_65 = verifier.parse_and_validate_event(sample_event_json(data: nested_64))
    assert_false res_65.valid?
    assert_equal :invalid_payload, res_65.error_code

    # Deeply nested arrays exceeding depth 64 rejected
    deep_array_json = '{"event_id":"evt_arr","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"a":' +
                      ("[" * 63) + "1" + ("]" * 63) + "}}"
    res_arr = verifier.parse_and_validate_event(deep_array_json)
    assert_false res_arr.valid?
    assert_equal :invalid_payload, res_arr.error_code

    # Envelope schema edge cases rejected
    [
      sample_event_json(event_id: ""),
      sample_event_json(event_id: " evt_padded "),
      sample_event_json(event_id: "evt_\nbad"),
      sample_event_json(event_id: "e" * 257),
      sample_event_json(version: 0),
      sample_event_json(version: -1),
      sample_event_json(version: "1"),
      sample_event_json(version: true),
      sample_event_json(occurred_at: -1),
      sample_event_json(occurred_at: 4_294_967_296), # exceeds unsigned 32-bit Fluent::EventTime cap
      sample_event_json(occurred_at: "1700000000"),
      sample_event_json(occurred_at: 1_700_000_000.5),
      sample_event_json(data: []),
      sample_event_json(data: nil)
    ].each do |bad_env|
      res = verifier.parse_and_validate_event(bad_env)
      assert_false res.valid?, "Expected envelope rejection for: #{bad_env}"
      assert_equal :invalid_payload, res.error_code
    end

    # Exact 32-bit unsigned max occurred_at (0xFFFFFFFF) is accepted
    assert_true verifier.parse_and_validate_event(sample_event_json(occurred_at: 4_294_967_295)).valid?

    # Braces inside string literals must NOT trip nesting guard
    braces_in_str = sample_event_json(data: { "note" => ("{" * 100) + '\"' + ("[" * 100) })
    assert_true verifier.parse_and_validate_event(braces_in_str).valid?

    # Prototype / dangerous keys rejected anywhere in tree
    [
      sample_event_json(data: { "__proto__" => { "polluted" => true } }),
      sample_event_json(data: { "nested" => [{ "constructor" => "bad" }] }),
      sample_event_json(data: { "nested" => { "prototype" => {} } }),
      sample_event_json(data: { "bad\x00key" => "val" })
    ].each do |payload|
      res = verifier.parse_and_validate_event(payload)
      assert_false res.valid?
      assert_equal :invalid_payload, res.error_code
    end

    # All 18 canonical Paymos event types accepted
    assert_equal 18, Constants::CANONICAL_EVENT_TYPES.size
    Constants::CANONICAL_EVENT_TYPES.each do |et|
      res = verifier.parse_and_validate_event(sample_event_json(event_type: et))
      assert_true res.valid?, "Canonical event #{et} must be accepted"
    end

    # Unknown event type rejected by default
    unknown = sample_event_json(event_type: "merchant.custom_event")
    assert_equal :unsupported_event_type, verifier.parse_and_validate_event(unknown).error_code

    # Unknown event type accepted when allow_unknown_event_types: true, but unsafe tags rejected
    permissive = Verifier.new(secrets: ["whsec_test"], allow_unknown_event_types: true)
    assert_true permissive.parse_and_validate_event(unknown).valid?

    ["invoice.*", "invoice.paid\nfake", "INVOICE.PAID", "invoice..paid", ".invoice.paid", "invoice.paid.", "invoice.paid x", "single"].each do |bad_type|
      res = permissive.parse_and_validate_event(sample_event_json(event_type: bad_type))
      assert_false res.valid?, "Unsafe event_type #{bad_type.inspect} must be rejected"
      assert_equal :invalid_payload, res.error_code
    end
  end
end
