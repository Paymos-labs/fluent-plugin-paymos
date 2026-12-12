# frozen_string_literal: true

require_relative "constants"

module Fluent
  module Plugin
    module Paymos
      # Thread-safe, O(1) amortized in-memory TTL deduplication store keyed by event_id.
      # Uses a monotonic clock and Ruby Hash insertion order so expired entries are evicted
      # from the head in O(1) amortized time without full-table scans.
      class DedupStore
        def initialize(
          ttl_seconds: Constants::DEFAULT_DEDUP_TTL_SECONDS,
          max_entries: Constants::DEFAULT_DEDUP_MAX_ENTRIES,
          clock: nil
        )
          unless ttl_seconds.is_a?(Integer) &&
                 ttl_seconds >= Constants::MIN_DEDUP_TTL_SECONDS &&
                 ttl_seconds <= Constants::MAX_DEDUP_TTL_SECONDS
            raise ArgumentError, "dedup_ttl_seconds must be an integer between #{Constants::MIN_DEDUP_TTL_SECONDS} and #{Constants::MAX_DEDUP_TTL_SECONDS}"
          end

          unless max_entries.is_a?(Integer) &&
                 max_entries >= Constants::MIN_DEDUP_MAX_ENTRIES &&
                 max_entries <= Constants::MAX_DEDUP_MAX_ENTRIES
            raise ArgumentError, "dedup_max_entries must be an integer between #{Constants::MIN_DEDUP_MAX_ENTRIES} and #{Constants::MAX_DEDUP_MAX_ENTRIES}"
          end

          @ttl_seconds = ttl_seconds
          @max_entries = max_entries
          @clock = clock || -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) }
          @mutex = Mutex.new
          @in_flight = {}
          @completed = {}
        end

        def enabled?
          @ttl_seconds.positive? && @max_entries.positive?
        end

        # Attempts to claim an event_id for processing.
        # Returns:
        #   :acquired   - caller owns the event_id and must call #complete or #release
        #   :duplicate  - event_id already completed within TTL (caller should return 200 idempotently)
        #   :in_flight  - another delivery for event_id is currently executing (caller should return 503 Retry-After: 5)
        #   :overloaded - capacity exhausted by unexpired/in-flight entries (caller should return 503 Retry-After: 5)
        def acquire(event_id)
          validate_event_id!(event_id)
          return :acquired unless enabled?

          @mutex.synchronize do
            now = @clock.call
            purge_expired_locked(now)

            return :in_flight if @in_flight.key?(event_id)

            if (expires_at = @completed[event_id])
              return :duplicate if expires_at > now

              @completed.delete(event_id)
            end

            return :overloaded if (@in_flight.size + @completed.size) >= @max_entries

            @in_flight[event_id] = now
            :acquired
          end
        end

        # Marks an in-flight event_id as completed and starts its TTL expiration window.
        def complete(event_id)
          validate_event_id!(event_id)
          return nil unless enabled?

          @mutex.synchronize do
            now = @clock.call
            @in_flight.delete(event_id)
            # Delete and re-insert so @completed remains strictly ordered by expires_at.
            @completed.delete(event_id)
            @completed[event_id] = now + @ttl_seconds
            purge_expired_locked(now)
            nil
          end
        end

        # Releases an in-flight event_id after an emit failure so Paymos retries can succeed.
        def release(event_id)
          validate_event_id!(event_id)
          return nil unless enabled?

          @mutex.synchronize do
            @in_flight.delete(event_id)
            nil
          end
        end

        def size
          @mutex.synchronize do
            purge_expired_locked(@clock.call)
            @in_flight.size + @completed.size
          end
        end

        def in_flight_size
          @mutex.synchronize { @in_flight.size }
        end

        def completed_size
          @mutex.synchronize do
            purge_expired_locked(@clock.call)
            @completed.size
          end
        end

        def clear
          @mutex.synchronize do
            @in_flight.clear
            @completed.clear
          end
        end

        private

        def validate_event_id!(event_id)
          unless event_id.is_a?(String) && event_id.valid_encoding? && !event_id.strip.empty?
            raise ArgumentError, "event_id must be a non-empty valid String"
          end
        end

        # Evicts expired completed entries from the head of the insertion-ordered Hash in O(1) amortized time.
        def purge_expired_locked(now)
          while (head = @completed.first)
            key, expires_at = head
            break if expires_at > now

            @completed.delete(key)
          end
        end
      end
    end
  end
end
