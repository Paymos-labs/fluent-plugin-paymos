# Changelog

All notable changes to `fluent-plugin-paymos` are documented in this file.

## [1.0.0] - 2026-12-12

### Added
- Fluentd v1 input plugin `paymos_webhook` (`Fluent::Plugin::PaymosWebhookInput`) using Fluentd's native `http_server` plugin helper with zero additional runtime dependencies.
- Strict fail-closed `X-Webhook-Signature` HMAC-SHA256 verifier supporting dual-`v1=` headers, up to 8 rotating signing secrets (`webhook_secret` + `webhook_secrets` with `secret: true` masking), replay window enforcement (`tolerance_seconds`), constant-time `OpenSSL.fixed_length_secure_compare` across all `(secret, v1)` pairs without early exit, and dummy constant-time HMAC when unconfigured (zero secret-presence oracle).
- Strict HTTP validation pipeline (`405` POST-only with `Allow: POST` -> `415` `application/json` `Content-Type` -> `413` streaming `max_body_bytes` -> `401` signature/timestamp -> `400` UTF-8, linear JSON depth guard `max_depth = 64`, dangerous key scan, and canonical Paymos envelope validation for all 18 event types).
- O(1) amortized thread-safe in-memory TTL deduplication (`DedupStore`) backed by `Process::CLOCK_MONOTONIC` and insertion-ordered Ruby `Hash` eviction, returning `503 Retry-After: 5` for `in_flight`/`overloaded`/emit failures and idempotent `200` for completed duplicates.
- RFC 9457 `application/problem+json; charset=utf-8` error responses with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, plus a hardened secret and control-character log redactor.
- Canonical Paymos Merchant API HMAC-SHA256 request signing helper (`Fluent::Plugin::Paymos::Signing`) pinned against all Paymos conformance vectors.
