# frozen_string_literal: true

require "json"
require_relative "constants"

module Fluent
  module Plugin
    module Paymos
      # Builds RFC 9457 application/problem+json HTTP responses with closed-catalog static
      # messages so internal exceptions or verification internals are never leaked over HTTP.
      module ProblemDetails
        SECURITY_HEADERS = {
          "Content-Type" => Constants::PROBLEM_CONTENT_TYPE,
          "X-Content-Type-Options" => "nosniff",
          "Cache-Control" => "no-store"
        }.freeze

        SUCCESS_HEADERS = {
          "Content-Type" => Constants::JSON_CONTENT_TYPE,
          "X-Content-Type-Options" => "nosniff",
          "Cache-Control" => "no-store"
        }.freeze

        Entry = Struct.new(:status, :title, :code, :detail, :extra_headers, keyword_init: true)

        CATALOG = {
          method_not_allowed: Entry.new(
            status: 405,
            title: "Method Not Allowed",
            code: "method_not_allowed",
            detail: "HTTP method is not allowed for this webhook endpoint.",
            extra_headers: { "Allow" => "POST" }.freeze
          ),
          not_found: Entry.new(
            status: 404,
            title: "Not Found",
            code: "not_found",
            detail: "The requested webhook endpoint was not found.",
            extra_headers: {}.freeze
          ),
          unsupported_media_type: Entry.new(
            status: 415,
            title: "Unsupported Media Type",
            code: "unsupported_media_type",
            detail: "Content-Type must be application/json.",
            extra_headers: {}.freeze
          ),
          payload_too_large: Entry.new(
            status: 413,
            title: "Payload Too Large",
            code: "payload_too_large",
            detail: "Webhook request body exceeds the maximum allowed size.",
            extra_headers: {}.freeze
          ),
          invalid_signature: Entry.new(
            status: 401,
            title: "Unauthorized",
            code: "invalid_signature",
            detail: "Webhook signature verification failed.",
            extra_headers: {}.freeze
          ),
          timestamp_skew: Entry.new(
            status: 401,
            title: "Unauthorized",
            code: "timestamp_skew",
            detail: "Webhook timestamp is outside the allowed replay window.",
            extra_headers: {}.freeze
          ),
          invalid_request_body: Entry.new(
            status: 400,
            title: "Bad Request",
            code: "invalid_request_body",
            detail: "Webhook request body could not be read.",
            extra_headers: {}.freeze
          ),
          invalid_utf8: Entry.new(
            status: 400,
            title: "Bad Request",
            code: "invalid_utf8",
            detail: "Webhook body is not valid UTF-8.",
            extra_headers: {}.freeze
          ),
          invalid_json: Entry.new(
            status: 400,
            title: "Bad Request",
            code: "invalid_json",
            detail: "Webhook body is not valid JSON.",
            extra_headers: {}.freeze
          ),
          invalid_payload: Entry.new(
            status: 400,
            title: "Bad Request",
            code: "invalid_payload",
            detail: "Webhook payload does not match the Paymos event envelope.",
            extra_headers: {}.freeze
          ),
          unsupported_event_type: Entry.new(
            status: 400,
            title: "Bad Request",
            code: "unsupported_event_type",
            detail: "Webhook event_type is not supported.",
            extra_headers: {}.freeze
          ),
          event_in_flight: Entry.new(
            status: 503,
            title: "Service Unavailable",
            code: "event_in_flight",
            detail: "Webhook event is currently being processed; retry shortly.",
            extra_headers: { "Retry-After" => Constants::RETRY_AFTER_SECONDS.to_s }.freeze
          ),
          overloaded: Entry.new(
            status: 503,
            title: "Service Unavailable",
            code: "overloaded",
            detail: "Webhook deduplication capacity is saturated; retry shortly.",
            extra_headers: { "Retry-After" => Constants::RETRY_AFTER_SECONDS.to_s }.freeze
          ),
          service_unavailable: Entry.new(
            status: 503,
            title: "Service Unavailable",
            code: "service_unavailable",
            detail: "Unable to accept webhook event right now; retry shortly.",
            extra_headers: { "Retry-After" => Constants::RETRY_AFTER_SECONDS.to_s }.freeze
          ),
          internal_error: Entry.new(
            status: 500,
            title: "Internal Server Error",
            code: "internal_error",
            detail: "An internal error occurred while processing the webhook.",
            extra_headers: {}.freeze
          )
        }.freeze

        module_function

        def response(key, head_only: false)
          entry = CATALOG.fetch(key) { CATALOG.fetch(:internal_error) }
          headers = SECURITY_HEADERS.merge(entry.extra_headers)
          body = head_only ? "" : JSON.generate(
            "type" => "#{Constants::PROBLEM_TYPE_BASE}#{entry.code}",
            "title" => entry.title,
            "status" => entry.status,
            "detail" => entry.detail,
            "code" => entry.code
          )
          [entry.status, headers, body]
        end

        def accepted(event_id:, duplicate: false)
          body = JSON.generate(
            "received" => true,
            "duplicate" => duplicate ? true : false,
            "event_id" => event_id
          )
          [200, SUCCESS_HEADERS.dup, body]
        end
      end
    end
  end
end
