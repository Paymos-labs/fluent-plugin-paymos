# frozen_string_literal: true

require_relative "constants"

module Fluent
  module Plugin
    module Paymos
      # Scrubs Paymos credentials, webhook signatures, obfuscated JSON/URL escapes,
      # and log-injection control characters (C0, DEL, C1, U+2028, U+2029).
      module Redactor
        REDACTED = "[REDACTED]"
        DEFAULT_MAX_BYTES = 2_048

        HMAC_SCHEME_RE = /\bHMAC-SHA256\s+[^\s,;'"}\]]+/i
        BEARER_SCHEME_RE = /\bBearer\s+[^\s,;'"}\]]+/i
        PAYMOS_TOKEN_RE = /(?:\b(?:pk|rk|sk)_|(?:pk|rk|sk)_(?:live|test)_|whsec_)[A-Za-z0-9_+\/=-]+/i
        WEBHOOK_SIG_VALUE_RE = /\bt=\d+(?:,v\d+=[0-9a-fA-F]+)+/i
        JSON_SECRET_FIELD_RE =
          /("(?:webhook_?secrets?|api_?secret|payout_?api_?secret|secret|authorization|x-webhook-signature)"\s*:\s*)"(?>[^"\\]+|\\.)*"/i
        JSON_SECRET_ARRAY_FIELD_RE =
          /("(?:webhook_?secrets?|api_?secrets?|secrets?)"\s*:\s*)\[\s*"(?>[^"\\]+|\\.)*"(?:\s*,\s*"(?>[^"\\]+|\\.)*")*\s*\]/i
        KV_SECRET_FIELD_RE =
          /(\b(?:webhook_?secrets?|api_?secret|payout_?api_?secret|secret|authorization|x-webhook-signature)\s*=\s*)(?:"(?>[^"\\]+|\\.)*"|'(?>[^'\\]+|\\.)*'|[^\s&,;'"}\]]+)/i

        JSON_UNICODE_ESCAPE_RE = /\\u([0-9a-fA-F]{4})/
        PERCENT_ESCAPE_RE = /%([0-9a-fA-F]{2})/

        module_function

        def redact(input, max_bytes: DEFAULT_MAX_BYTES)
          return "" if input.nil?

          max_len = max_bytes.is_a?(Integer) && max_bytes.positive? ? max_bytes : DEFAULT_MAX_BYTES
          raw = sanitize_utf8(input.to_s)
          raw = truncate_utf8_bytes(raw, [max_len * 4, 16_384].max)

          # Pass 1: scrub literal secrets before decoding obfuscation layers.
          current = scrub_secret_patterns(raw)

          # Iteratively decode JSON \/, JSON \uXXXX, and percent-encoded %XX escapes (up to 2 passes
          # to defeat mixed encodings like %5Cu005f or \u00255F) and re-scrub after each layer.
          2.times do
            decoded = decode_obfuscated_escapes(current)
            break if decoded == current

            current = scrub_secret_patterns(decoded)
          end

          # Neutralize all C0, DEL, C1, and Unicode line/paragraph separators.
          cleaned = current.gsub(Constants::CONTROL_OR_LINE_SEP_RE, " ")

          truncate_utf8_bytes(cleaned, max_len)
        end

        def sanitize_utf8(str)
          copy = str.dup.force_encoding(Encoding::UTF_8)
          copy.valid_encoding? ? copy : copy.scrub("?")
        end

        def decode_obfuscated_escapes(str)
          # Unescape JSON escaped solidus (\/)
          out = str.gsub("\\/", "/")

          # Unescape JSON \uXXXX escapes safely (rejecting lone surrogates)
          out = out.gsub(JSON_UNICODE_ESCAPE_RE) do
            codepoint = Regexp.last_match(1).to_i(16)
            if codepoint >= 0xD800 && codepoint <= 0xDFFF
              "?"
            elsif control_or_separator?(codepoint)
              " "
            else
              codepoint.chr(Encoding::UTF_8)
            end
          end

          # Decode ASCII %XX percent-escapes (catching %5F -> _, %2F -> /, %0A -> space, etc.)
          out.gsub(PERCENT_ESCAPE_RE) do
            byte = Regexp.last_match(1).to_i(16)
            if byte <= 0x7F
              control_or_separator?(byte) ? " " : byte.chr(Encoding::UTF_8)
            else
              " "
            end
          end
        end

        def scrub_secret_patterns(str)
          str
            .gsub(JSON_SECRET_ARRAY_FIELD_RE, "\\1[\"#{REDACTED}\"]")
            .gsub(JSON_SECRET_FIELD_RE, "\\1\"#{REDACTED}\"")
            .gsub(WEBHOOK_SIG_VALUE_RE, "t=#{REDACTED},v1=#{REDACTED}")
            .gsub(KV_SECRET_FIELD_RE, "\\1#{REDACTED}")
            .gsub(HMAC_SCHEME_RE, "HMAC-SHA256 #{REDACTED}")
            .gsub(BEARER_SCHEME_RE, "Bearer #{REDACTED}")
            .gsub(PAYMOS_TOKEN_RE, REDACTED)
        end

        def control_or_separator?(codepoint)
          codepoint <= 0x1F ||
            (codepoint >= 0x7F && codepoint <= 0x9F) ||
            codepoint == 0x2028 ||
            codepoint == 0x2029
        end

        def truncate_utf8_bytes(str, max_bytes)
          return str if str.bytesize <= max_bytes

          slice = str.byteslice(0, max_bytes)
          return "" if slice.nil?

          # Walk back at most 3 bytes if we sliced inside a multi-byte UTF-8 sequence.
          while !slice.empty? && !slice.valid_encoding?
            slice = slice.byteslice(0, slice.bytesize - 1)
          end
          slice
        end
      end
    end
  end
end
