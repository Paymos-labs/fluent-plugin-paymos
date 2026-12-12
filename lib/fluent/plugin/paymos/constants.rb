# frozen_string_literal: true

require "set"

module Fluent
  module Plugin
    module Paymos
      module Constants
        API_BASE_URL = "https://api.paymos.io"
        WEBHOOK_SIGNATURE_HEADER = "X-Webhook-Signature"
        REQUEST_TIMESTAMP_HEADER = "X-Request-Timestamp"
        PROBLEM_TYPE_BASE = "https://paymos.io/docs/errors/codes#"
        PROBLEM_CONTENT_TYPE = "application/problem+json; charset=utf-8"
        JSON_CONTENT_TYPE = "application/json; charset=utf-8"

        DEFAULT_BIND = "127.0.0.1"
        DEFAULT_PORT = 9880
        DEFAULT_PATH = "/webhooks/paymos"
        DEFAULT_TAG_PREFIX = "paymos"

        DEFAULT_TOLERANCE_SECONDS = 300
        MIN_TOLERANCE_SECONDS = 0
        MAX_TOLERANCE_SECONDS = 86_400

        DEFAULT_MAX_BODY_BYTES = 1_048_576
        MIN_MAX_BODY_BYTES = 256
        MAX_MAX_BODY_BYTES = 10_485_760

        DEFAULT_DEDUP_TTL_SECONDS = 86_400
        MIN_DEDUP_TTL_SECONDS = 0
        MAX_DEDUP_TTL_SECONDS = 604_800

        DEFAULT_DEDUP_MAX_ENTRIES = 10_000
        MIN_DEDUP_MAX_ENTRIES = 0
        MAX_DEDUP_MAX_ENTRIES = 1_000_000

        MAX_SECRETS = 8
        MAX_SIGNATURE_HEADER_BYTES = 4_096
        MAX_V1_SIGNATURES = 16
        MAX_JSON_DEPTH = 64
        MAX_EVENT_ID_BYTES = 256
        MAX_EVENT_TYPE_BYTES = 128
        MAX_OCCURRED_AT = 4_294_967_295 # 0xFFFFFFFF: unsigned 32-bit Fluent::EventTime msgpack_ext cap
        RETRY_AFTER_SECONDS = 5

        CANONICAL_EVENT_TYPES = Set.new(
          [
            # Invoice events (9)
            "invoice.awaiting_payment",
            "invoice.confirming",
            "invoice.underpaid_waiting",
            "invoice.paid",
            "invoice.paid_over",
            "invoice.underpaid",
            "invoice.expired",
            "invoice.cancelled",
            "invoice.paid_late",
            # Withdrawal events (6)
            "withdrawal.created",
            "withdrawal.processing",
            "withdrawal.completed",
            "withdrawal.failed",
            "withdrawal.cancelled",
            "withdrawal.completion_rewound",
            # Payment channel events (3)
            "payment_channel.deposit.confirming",
            "payment_channel.deposit.confirmed",
            "payment_channel.deposit.reorged"
          ].map(&:freeze)
        ).freeze

        DANGEROUS_JSON_KEYS = Set.new(%w[__proto__ constructor prototype].map(&:freeze)).freeze

        DISALLOWED_SECRET_PREFIXES = %w[
          pk_live_
          pk_test_
          rk_live_
          rk_test_
          sk_live_
          sk_test_
        ].map(&:freeze).freeze

        BARE_SECRET_PREFIXES = %w[
          whsec_
          whsec_live_
          whsec_test_
        ].map(&:freeze).freeze

        SAFE_TAG_PREFIX_RE = /\A[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\z/
        SAFE_EVENT_TYPE_RE = /\A[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+\z/
        CONTROL_OR_LINE_SEP_RE = /[\u0000-\u001F\u007F-\u009F\u2028\u2029]/
      end
    end
  end
end
