# frozen_string_literal: true

require_relative "helper"

class ProblemDetailsAndRedactorTest < Test::Unit::TestCase
  ProblemDetails = Fluent::Plugin::Paymos::ProblemDetails
  Redactor = Fluent::Plugin::Paymos::Redactor

  def test_all_catalog_responses_are_rfc9457_compliant
    ProblemDetails::CATALOG.each_key do |key|
      status, headers, body = ProblemDetails.response(key)
      assert_equal "application/problem+json; charset=utf-8", headers["Content-Type"]
      assert_equal "nosniff", headers["X-Content-Type-Options"]
      assert_equal "no-store", headers["Cache-Control"]

      parsed = JSON.parse(body)
      assert_equal status, parsed["status"]
      assert_equal "https://paymos.io/docs/errors/codes##{parsed['code']}", parsed["type"]
      assert_kind_of String, parsed["title"]
      assert_kind_of String, parsed["detail"]
      assert_false parsed.key?("error"), "RFC 9457 response must not use legacy error key"
    end

    status_405, headers_405, = ProblemDetails.response(:method_not_allowed)
    assert_equal 405, status_405
    assert_equal "POST", headers_405["Allow"]

    %i[event_in_flight overloaded service_unavailable].each do |key|
      status_503, headers_503, = ProblemDetails.response(key)
      assert_equal 503, status_503
      assert_equal "5", headers_503["Retry-After"]
    end
  end

  def test_redactor_scrubs_secrets_obfuscated_escapes_and_control_chars
    # Literal Paymos keys & secrets
    raw = "leak pk_live_abc123 rk_test_def456 sk_live_ghi789 whsec_secret999 HMAC-SHA256 pk_live_k:sig=="
    out = Redactor.redact(raw)
    %w[pk_live_abc123 rk_test_def456 sk_live_ghi789 whsec_secret999 sig==].each do |needle|
      assert_not_include out, needle
    end
    assert_include out, "[REDACTED]"

    # JSON \uXXXX and \/ obfuscated secrets
    json_obf = 'msg whsec\u005fhidden123 sk\u005flive\u005fa\/b pk\u005ftest\u005fxyz'
    out_json = Redactor.redact(json_obf)
    %w[hidden123 xyz whsec_ sk_live_ pk_test_].each do |needle|
      assert_not_include out_json, needle
    end

    # Percent-encoded %XX and mixed double-encoded secrets
    pct_obf = 'whsec%5Fpctsecret rk%5Flive%5F987 whsec%5Cu005fdouble1 whsec\u00255Fdouble2'
    out_pct = Redactor.redact(pct_obf)
    %w[pctsecret 987 double1 double2 whsec_ rk_live_].each do |needle|
      assert_not_include out_pct, needle
    end

    # Control characters: C0, DEL, C1, U+2028, U+2029 (both raw and escaped)
    ctrl = "line1\r\n\x00\x1b[31m\x7f\u0085\u009f\u2028\u2029\\u000a%0d%0aline2"
    out_ctrl = Redactor.redact(ctrl)
    assert_no_match(/[\u0000-\u001F\u007F-\u009F\u2028\u2029]/, out_ctrl)
    assert_include out_ctrl, "line1"
    assert_include out_ctrl, "line2"

    # Invalid UTF-8 bytes do not raise and truncate safely
    invalid = "prefix \xFF\xFE whsec_badutf8".b
    out_invalid = Redactor.redact(invalid, max_bytes: 32)
    assert_true out_invalid.valid_encoding?
    assert_not_include out_invalid, "whsec_badutf8"
    assert_operator out_invalid.bytesize, :<=, 32
  end

  def test_redactor_hardening_regression_cases
    # 1. Word-attached and non-ASCII-prefixed Paymos secrets without mangling ordinary words like task_manager
    attached = "my_whsec_attach123 \u0130\u0130whsec_unicode456 prefix_sk_live_789 task_manager mask_value"
    out_attached = Redactor.redact(attached)
    %w[attach123 unicode456 sk_live_789 whsec_].each do |needle|
      assert_not_include out_attached, needle
    end
    assert_include out_attached, "task_manager"
    assert_include out_attached, "mask_value"

    # 2. JSON secret string containing escaped quotes must not leak tail
    json_escaped = '{"secret":"head\\"tail_super_leak_xyz","ok":true}'
    out_json_esc = Redactor.redact(json_escaped)
    assert_not_include out_json_esc, "head"
    assert_not_include out_json_esc, "tail_super_leak_xyz"
    assert_include out_json_esc, '"secret":"[REDACTED]"'
    assert_include out_json_esc, '"ok":true'

    # 3. JSON webhook_secrets array with multiple entries and escaped quotes
    json_arr = '{"webhook_secrets":["first_secret_1","second\\"secret_2"],"count":2}'
    out_arr = Redactor.redact(json_arr)
    assert_not_include out_arr, "first_secret_1"
    assert_not_include out_arr, "second"
    assert_not_include out_arr, "secret_2"
    assert_include out_arr, '"webhook_secrets":["[REDACTED]"]'
    assert_include out_arr, '"count":2'

    # 4. Quoted and unquoted KV secrets across authorization, x-webhook-signature, webhook_secrets, secret
    kv = 'secret="val with spaces and \"inner_leak\"" authorization=\'single quoted auth_leak\' ' \
         'x-webhook-signature="t=1700000000,v1=deadbeef0011" webhook_secrets=raw_list_leak'
    out_kv = Redactor.redact(kv)
    %w[inner_leak auth_leak deadbeef0011 raw_list_leak].each do |needle|
      assert_not_include out_kv, needle
    end
    assert_include out_kv, "secret=[REDACTED]"
    assert_include out_kv, "authorization=[REDACTED]"
    assert_include out_kv, "webhook_secrets=[REDACTED]"

    # 5. Unquoted x-webhook-signature=t=...,v1=... scrubs full signature value
    kv_sig = "x-webhook-signature=t=1700000000,v1=abcdef0123456789abcdef0123456789"
    out_kv_sig = Redactor.redact(kv_sig)
    assert_not_include out_kv_sig, "abcdef0123456789"
  end
end
