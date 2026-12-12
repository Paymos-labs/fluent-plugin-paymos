# fluent-plugin-paymos

Production-grade [Fluentd](https://www.fluentd.org/) v1 input plugin (`@type paymos_webhook`) that receives, verifies, deduplicates, and emits structured [Paymos](https://paymos.io) webhook events into your logging, analytics, SIEM, and data-warehouse pipelines.

[Paymos](https://paymos.io) is a custodial crypto payment processor accepting 4 stablecoins (`USDT`, `USDC`, `USD1`, `DAI`) and 1 gold-backed asset (`XAUT`) across 13 mainnet deposit networks (`TRC20`, `ERC20`, `BEP20`, `POLYGON`, `ARBITRUM`, `OPTIMISM`, `BASE`, `TON`, `AVAX`, `SOL`, `NEAR`, `SUI`, `PLASMA`) and 11 withdrawal networks (`NEAR` and `SUI` are deposit-only), with invoicing in 45 ISO-4217 fiat currencies or crypto, a 1.0% standard incoming processing fee, 0% Paymos withdrawal commission, and a single API origin at `https://api.paymos.io`.

## Highlights

- **Zero extra runtime dependencies** — depends only on `fluentd >= 1.19.0, < 2` (Ruby `>= 3.2`) and Ruby standard library (`openssl`, `json`, `digest`), built on Fluentd's native `http_server` plugin helper.
- **Fail-closed HMAC-SHA256 verification** — strictly parses `X-Webhook-Signature` (`t=<unix>,v1=<64-lowercase-hex>`), rejects uppercase hex, whitespace around `,`/`=`, extra `=`, unknown keys, duplicate `t=`, >16 `v1=` entries, and duplicate raw `X-Webhook-Signature` headers.
- **Zero-downtime secret rotation** — supports dual-`v1=` headers and up to 8 configured secrets (`webhook_secret` + `webhook_secrets`, both marked `secret: true` for Fluentd config masking), evaluating every `(secret, v1)` pair via `OpenSSL.fixed_length_secure_compare` without early exit.
- **Zero secret-presence oracle** — enforces strict ordering (`405` POST -> `415` JSON `Content-Type` -> `413` `max_body_bytes` -> `401` signature header -> `401` `timestamp_skew` -> constant-time HMAC), executing a dummy constant-time HMAC when no secret is configured so unauthenticated probes cannot detect missing configuration.
- **O(1) thread-safe TTL deduplication** — backed by `Process::CLOCK_MONOTONIC` and insertion-ordered Ruby `Hash` eviction; returns `503 Retry-After: 5` on concurrent `in_flight`, capacity `overloaded`, or downstream emit failures (releasing the lock so Paymos retries succeed) and idempotent `200` on already-completed deliveries.
- **Deep payload & tag hardening** — enforces streaming `max_body_bytes`, strict UTF-8 validation, linear O(n) JSON nesting-depth guard (`max_depth = 64`), prototype-pollution key rejection (`__proto__`, `constructor`, `prototype`, NUL), canonical envelope validation across all 18 Paymos event types, and strict tag sanitization.
- **RFC 9457 Problem Details & log redaction** — every HTTP error uses `application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store` with static catalog details (zero exception leaks), while log output scrubs `pk_*`, `rk_*`, `sk_*`, `whsec_*`, obfuscated escapes, and control characters.

## Installation

Requires Ruby `>= 3.2` and Fluentd `>= 1.19.0` (`< 2`).

```bash
fluent-gem install fluent-plugin-paymos
```

Or with Bundler:

```ruby
gem "fluent-plugin-paymos", "~> 1.0"
```

## Quick Start

### Single Signing Secret

```apache
<source>
  @type paymos_webhook
  bind 127.0.0.1
  port 9880
  path /webhooks/paymos
  tag_prefix paymos
  webhook_secret "#{ENV['PAYMOS_WEBHOOK_SECRET']}"
  tolerance_seconds 300
  max_body_bytes 1048576
  dedup_ttl_seconds 86400
  dedup_max_entries 10000
</source>

<match paymos.**>
  @type stdout
</match>
```

### Zero-Downtime Secret Rotation

During Paymos webhook secret rotation, Paymos delivers dual `v1=` signatures in `X-Webhook-Signature`. Configure both the active and previous `whsec_*` secrets under `webhook_secrets` (up to 8 secrets total):

```apache
<source>
  @type paymos_webhook
  bind 127.0.0.1
  port 9880
  path /webhooks/paymos
  tag_prefix paymos
  webhook_secrets ["#{ENV['PAYMOS_WEBHOOK_SECRET_NEW']}", "#{ENV['PAYMOS_WEBHOOK_SECRET_PREV']}"]
  tolerance_seconds 300
</source>
```

### Enabling TLS Directly on Fluentd

Because `paymos_webhook` uses Fluentd's native `http_server` helper, you can terminate TLS behind a reverse proxy (recommended, keeping `bind 127.0.0.1`) or directly via `<transport tls>`:

```apache
<source>
  @type paymos_webhook
  bind 0.0.0.0
  port 9880
  path /webhooks/paymos
  webhook_secret "#{ENV['PAYMOS_WEBHOOK_SECRET']}"
  <transport tls>
    cert_path /etc/fluent/certs/webhook.crt
    private_key_path /etc/fluent/certs/webhook.key
  </transport>
</source>
```

## Emitted Fluentd Events

Each verified webhook is emitted with:

- **Tag:** `<tag_prefix>.<event_type>` (for example `paymos.invoice.paid`, `paymos.withdrawal.completed`, `paymos.payment_channel.deposit.confirmed`)
- **Timestamp:** `Fluent::EventTime.new(occurred_at)` (from the verified webhook envelope's Unix timestamp)
- **Record:**

```json
{
  "event_id": "evt_74BPZFhr9qy9Uz2fbRkdJX",
  "event_type": "invoice.paid",
  "version": 1,
  "occurred_at": 1700000000,
  "data": {
    "invoice_id": "inv_74BPZFhr9qy9Uz2fbRkdJX",
    "status": "paid",
    "is_test": false
  }
}
```

When `emit_raw_payload true` is set, the record also includes `"raw_payload"` containing the verified UTF-8 JSON string.

### Supported Canonical Paymos Event Types (18)

| Category | Event Types |
| --- | --- |
| **Invoices (9)** | `invoice.awaiting_payment`, `invoice.confirming`, `invoice.underpaid_waiting`, `invoice.paid`, `invoice.paid_over`, `invoice.underpaid`, `invoice.expired`, `invoice.cancelled`, `invoice.paid_late` |
| **Withdrawals (6)** | `withdrawal.created`, `withdrawal.processing`, `withdrawal.completed`, `withdrawal.failed`, `withdrawal.cancelled`, `withdrawal.completion_rewound` |
| **Payment Channels (3)** | `payment_channel.deposit.confirming`, `payment_channel.deposit.confirmed`, `payment_channel.deposit.reorged` |

Paymos object IDs follow canonical prefixes (`inv_`, `wdr_`, `pc_`, `pcd_`, `evt_`, `prj_`, `price_`), and API credentials use scoped prefixes (`pk_live_*`/`pk_test_*` for Payment keys, `rk_live_*`/`rk_test_*` for Payout keys, `sk_live_*`/`sk_test_*` for API secrets, and `whsec_*` for webhook signing secrets). Startup validation rejects API keys or secrets accidentally placed in `webhook_secret` / `webhook_secrets`.

## Configuration Reference

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `bind` | `string` | `"127.0.0.1"` | Bind address (loopback by default for safe reverse-proxy deployment). |
| `port` | `integer` | `9880` | TCP port (`1..65535`). |
| `path` | `string` | `"/webhooks/paymos"` | Webhook HTTP path (must start with `/`, no query/fragment/`..`). |
| `tag_prefix` | `string` | `"paymos"` | Fluentd tag prefix (`[A-Za-z0-9_.-]`). |
| `webhook_secret` | `string` (`secret: true`) | `nil` | Single Paymos `whsec_*` signing secret (masked in Fluentd dumps). |
| `webhook_secrets` | `array<string>` (`secret: true`) | `[]` | Up to 8 signing secrets for zero-downtime rotation (combined and deduplicated with `webhook_secret`). |
| `tolerance_seconds` | `integer` | `300` | Maximum absolute skew in seconds between current time and `t=` (`0..86400`). |
| `max_body_bytes` | `integer` | `1048576` | Maximum request body size in bytes (`256..10485760`, default 1 MiB). |
| `dedup_ttl_seconds` | `integer` | `86400` | TTL in seconds for completed `event_id` deduplication (`0` disables; max `604800`). |
| `dedup_max_entries` | `integer` | `10000` | Maximum tracked `event_id` entries (`0` disables; max `1000000`). |
| `allow_unknown_event_types` | `bool` | `false` | When `true`, allows non-canonical `event_type` values that pass strict tag-safe syntax validation (`^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$`). |
| `emit_raw_payload` | `bool` | `false` | When `true`, includes `"raw_payload"` in emitted Fluentd records. |

## HTTP Responses & RFC 9457 Error Codes

All error responses return `Content-Type: application/problem+json; charset=utf-8`, `X-Content-Type-Options: nosniff`, and `Cache-Control: no-store`.

| HTTP Status | `code` | Extra Headers | Trigger |
| --- | --- | --- | --- |
| `200` | — | — | Verified event emitted (`"duplicate": false`) or idempotent replay (`"duplicate": true`). |
| `400` | `invalid_request_body` | — | Unreadable body stream or malformed/conflicting `Content-Length`. |
| `400` | `invalid_utf8` | — | Verified raw body is not valid UTF-8. |
| `400` | `invalid_json` | — | Empty or malformed JSON body. |
| `400` | `invalid_payload` | — | Non-object JSON, nesting depth > 64, dangerous key (`__proto__`, `constructor`, `prototype`, NUL), or invalid envelope fields. |
| `400` | `unsupported_event_type` | — | Unknown `event_type` when `allow_unknown_event_types` is `false`. |
| `401` | `invalid_signature` | — | Missing, duplicate, or malformed `X-Webhook-Signature`, unconfigured secret, or HMAC mismatch. |
| `401` | `timestamp_skew` | — | `t=` timestamp outside `tolerance_seconds`. |
| `404` | `not_found` | — | Request path does not match configured `path`. |
| `405` | `method_not_allowed` | `Allow: POST` | Non-`POST` HTTP method on configured `path`. |
| `413` | `payload_too_large` | — | `Content-Length` or streamed body exceeds `max_body_bytes`. |
| `415` | `unsupported_media_type` | — | Missing, duplicate, or non-`application/json` (or non-UTF-8 charset) `Content-Type`. |
| `503` | `event_in_flight` | `Retry-After: 5` | Concurrent delivery of the same `event_id` is still in progress. |
| `503` | `overloaded` | `Retry-After: 5` | Deduplication store reached `dedup_max_entries` with unexpired entries. |
| `503` | `service_unavailable` | `Retry-After: 5` | Downstream Fluentd `router.emit` failed (event lock released for retry). |

## Downstream Reliability Notes

- Paymos retries failed webhook deliveries across 11 attempts (~16 hours) with a 10-second per-attempt timeout. Returning `503` with `Retry-After: 5` on transient emit failures or in-flight collisions lets Paymos safely retry without data loss.
- Keep `event_id` for delivery deduplication, and key downstream business fulfillment or accounting on the Paymos business object ID (`invoice_id`, `withdrawal_id`, or payment channel deposit `id`).
- For `payment_channel.deposit.*` webhooks, treat `confirming` and `reorged` as advisory and credit only on `payment_channel.deposit.confirmed` with `is_final: true`. Treat `invoice.paid_late` as a note-only marker (`data.paid_late_at`).

## Documentation & Resources

- Paymos Home: https://paymos.io
- Paymos Overview: https://paymos.io/docs/overview
- Paymos Webhooks Guide: https://paymos.io/docs/webhooks
- Supported Currencies & Networks: https://paymos.io/docs/supported-currencies
- API & Error Codes: https://paymos.io/docs/errors/codes
- Support: `support@paymos.io`

## License

MIT — Copyright (c) 2026 Paymos Labs. See [LICENSE](LICENSE).
