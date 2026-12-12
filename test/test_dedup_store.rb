# frozen_string_literal: true

require_relative "helper"

class DedupStoreTest < Test::Unit::TestCase
  DedupStore = Fluent::Plugin::Paymos::DedupStore

  def test_lifecycle_in_flight_completed_expired_and_release
    now = 100.0
    store = DedupStore.new(ttl_seconds: 60, max_entries: 10, clock: -> { now })

    assert_equal :acquired, store.acquire("evt_1")
    assert_equal :in_flight, store.acquire("evt_1")

    # Release on emit failure allows immediate retry
    store.release("evt_1")
    assert_equal 0, store.in_flight_size
    assert_equal :acquired, store.acquire("evt_1")

    # Complete transitions to duplicate within TTL
    store.complete("evt_1")
    assert_equal 0, store.in_flight_size
    assert_equal 1, store.completed_size
    assert_equal :duplicate, store.acquire("evt_1")

    # Still duplicate right before expiration
    now = 159.9
    assert_equal :duplicate, store.acquire("evt_1")

    # Expired at TTL boundary -> evicted in O(1) and re-acquired
    now = 160.0
    assert_equal :acquired, store.acquire("evt_1")
  end

  def test_overloaded_when_full_with_unexpired_entries_and_evicts_expired_in_order
    now = 10.0
    store = DedupStore.new(ttl_seconds: 30, max_entries: 2, clock: -> { now })

    assert_equal :acquired, store.acquire("evt_1")
    store.complete("evt_1") # expires at 40.0

    now = 15.0
    assert_equal :acquired, store.acquire("evt_2")
    store.complete("evt_2") # expires at 45.0

    # Capacity saturated with unexpired completed entries -> fail closed :overloaded
    now = 20.0
    assert_equal :overloaded, store.acquire("evt_3")
    # Existing completed entries still return :duplicate
    assert_equal :duplicate, store.acquire("evt_1")

    # Once evt_1 expires at 40.0, head eviction frees 1 slot in O(1)
    now = 40.0
    assert_equal :acquired, store.acquire("evt_3")
    assert_equal :duplicate, store.acquire("evt_2")
  end

  def test_disabled_when_ttl_or_max_entries_zero
    s1 = DedupStore.new(ttl_seconds: 0, max_entries: 100)
    assert_false s1.enabled?
    assert_equal :acquired, s1.acquire("evt_1")
    s1.complete("evt_1")
    assert_equal :acquired, s1.acquire("evt_1")

    s2 = DedupStore.new(ttl_seconds: 60, max_entries: 0)
    assert_false s2.enabled?
    assert_equal :acquired, s2.acquire("evt_1")
  end

  def test_thread_safety_under_concurrent_acquire
    store = DedupStore.new(ttl_seconds: 60, max_entries: 100)
    results = []
    mutex = Mutex.new

    threads = 16.times.map do
      Thread.new do
        status = store.acquire("evt_race")
        mutex.synchronize { results << status }
      end
    end
    threads.each(&:join)

    assert_equal 1, results.count(:acquired)
    assert_equal 15, results.count(:in_flight)
  end

  def test_rejects_invalid_event_ids_in_acquire_complete_and_release
    enabled_store = DedupStore.new(ttl_seconds: 60, max_entries: 10)
    disabled_store = DedupStore.new(ttl_seconds: 0, max_entries: 0)
    invalid_utf8 = "\xFF\xFE".dup.force_encoding(Encoding::UTF_8)

    [enabled_store, disabled_store].each do |store|
      [nil, "", "   ", "\t\n", 123, :evt_sym, invalid_utf8].each do |bad_id|
        assert_raise(ArgumentError) { store.acquire(bad_id) }
        assert_raise(ArgumentError) { store.complete(bad_id) }
        assert_raise(ArgumentError) { store.release(bad_id) }
      end
    end
  end
end
