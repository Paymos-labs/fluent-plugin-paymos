# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Security Model

`fluent-plugin-paymos` is designed to fail closed on untrusted network input:

- **Loopback default:** `bind` defaults to `127.0.0.1` so the listener is not exposed publicly by accident. Place Fluentd behind a TLS-terminating reverse proxy or configure Fluentd `<transport tls>`.
- **Fail-closed signature verification:** Every `POST` request is verified against `X-Webhook-Signature` (`t=<unix>,v1=<64-lowercase-hex>`) over exact raw body bytes using `OpenSSL.fixed_length_secure_compare` across all configured `(secret, v1)` pairs without early exit. When no webhook secret is configured, a dummy constant-time HMAC comparison runs so no secret-presence oracle is exposed.
- **Strict request validation order:** `405` POST-only -> `415` `application/json` `Content-Type` -> `413` `max_body_bytes` (checked on `Content-Length` and enforced while streaming chunks) -> `401` missing/malformed/duplicate signature -> `401` `timestamp_skew` -> constant-time HMAC -> `400` strict UTF-8, linear JSON nesting-depth guard (`max_depth = 64`), dangerous key check (`__proto__`, `constructor`, `prototype`, NUL), and Paymos envelope schema validation.
- **Secret masking & log redaction:** `webhook_secret` and `webhook_secrets` are marked `secret: true` in Fluentd configuration; runtime log redaction scrubs `pk_*`, `rk_*`, `sk_*`, `whsec_*`, `HMAC-SHA256` tokens, webhook signatures, obfuscated JSON/URL escapes, and control characters (`C0`, `DEL`, `C1`, `U+2028`, `U+2029`).
- **RFC 9457 error responses:** All HTTP error responses return static catalog `application/problem+json; charset=utf-8` payloads with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, never exposing exception messages or internal configuration details.

## Reporting a Vulnerability

Please report security issues privately to `security@paymos.io` (or `support@paymos.io`) rather than opening a public GitHub issue. Include reproduction details and the affected version of `fluent-plugin-paymos` and Fluentd.

For Paymos webhook security guidelines, see https://paymos.io/docs/webhooks.
