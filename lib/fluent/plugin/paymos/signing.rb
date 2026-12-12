# frozen_string_literal: true

require "digest"
require "openssl"
require_relative "constants"

module Fluent
  module Plugin
    module Paymos
      # Canonical Paymos Merchant API HMAC-SHA256 request signer (pure Ruby stdlib,
      # zero external runtime dependencies).
      module Signing
        module_function

        def string_to_sign(timestamp, method, path, query = "", body = "")
          body_bytes = body.nil? ? "".b : body.b
          body_hash = body_bytes.empty? ? "" : Digest::SHA256.hexdigest(body_bytes)
          [timestamp.to_s, method.to_s.upcase, path.to_s, query.to_s, body_hash].join("\n")
        end

        def sign(secret, value)
          raise ArgumentError, "API secret must be a non-empty string" unless secret.is_a?(String) && !secret.empty?

          [OpenSSL::HMAC.digest("SHA256", secret, value)].pack("m0")
        end

        def authorization(api_key, api_secret, timestamp, method, path, query = "", body = "")
          raise ArgumentError, "API key must be a non-empty string" unless api_key.is_a?(String) && !api_key.empty?

          sig = sign(api_secret, string_to_sign(timestamp, method, path, query, body))
          "HMAC-SHA256 #{api_key}:#{sig}"
        end

        def headers(api_key, api_secret, timestamp, method, path, query = "", body = "")
          ts = timestamp.to_s
          {
            "Authorization" => authorization(api_key, api_secret, ts, method, path, query, body),
            Constants::REQUEST_TIMESTAMP_HEADER => ts
          }
        end

        def path_segment(value)
          percent_encode(value)
        end

        def query(filters)
          parts = filters.keys.sort_by(&:to_s).flat_map do |key|
            raw = filters[key]
            next [] if raw.nil?

            values = raw.is_a?(Array) ? raw.sort_by(&:to_s) : [raw]
            raise ArgumentError, "Paymos list filter cannot be empty: #{key}" if values.empty?

            values.map do |value|
              unless value.is_a?(String) || value.is_a?(Integer)
                raise ArgumentError, "Invalid Paymos list filter: #{key}"
              end
              raise ArgumentError, "Invalid Paymos list filter: #{key}" if value.to_s.empty?

              "#{percent_encode(key)}=#{percent_encode(value)}"
            end
          end
          parts.empty? ? "" : "?#{parts.join('&')}"
        end

        def percent_encode(value)
          value.to_s.encode(Encoding::UTF_8).bytes.map do |byte|
            character = byte.chr
            character.match?(/[A-Za-z0-9._~-]/) ? character : format("%%%02X", byte)
          end.join
        end
      end
    end
  end
end
