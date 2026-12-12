# frozen_string_literal: true

require_relative "helper"

class ConformanceVectorsTest < Test::Unit::TestCase
  Signing = Fluent::Plugin::Paymos::Signing
  Verifier = Fluent::Plugin::Paymos::Verifier

  # Canonical request-signing vectors pinned directly from plugins/sdk-conformance/contract.json
  def test_post_signing_vector
    ts = "1700000000"
    body = '{"amount":"10.00"}'
    sts = Signing.string_to_sign(ts, "POST", "/v1/invoices", "", body)
    sig = Signing.sign("sk_test_secret", sts)
    auth = Signing.authorization("pk_test_key", "sk_test_secret", ts, "POST", "/v1/invoices", "", body)
    headers = Signing.headers("pk_test_key", "sk_test_secret", ts, "POST", "/v1/invoices", "", body)

    assert_equal "AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", sig
    assert_equal "HMAC-SHA256 pk_test_key:AS+pbf8GlSGee9Oh5XhpasBpXB488AGEoqjDMx+dwak=", auth
    assert_equal auth, headers["Authorization"]
    assert_equal ts, headers["X-Request-Timestamp"]
  end

  def test_post_empty_body_signing_vector
    ts = "1700000000"
    path = "/v1/invoices/inv_74BPZFhr9qy9Uz2fbRkdJX/cancel"
    sts = Signing.string_to_sign(ts, "POST", path, "", "")
    sig = Signing.sign("sk_test_secret", sts)
    auth = Signing.authorization("pk_test_key", "sk_test_secret", ts, "POST", path, "", "")

    assert_equal "3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", sig
    assert_equal "HMAC-SHA256 pk_test_key:3vOr/bIyVDPQWapX33E1H5tdzAseP+orHIX0q/HNuR8=", auth
  end

  def test_get_query_signing_vector
    query = Signing.query(status: %w[paid_over paid], project_id: "prj/a", limit: 50)
    assert_equal "?limit=50&project_id=prj%2Fa&status=paid&status=paid_over", query
    assert_equal "a%20b%2F%2A~", Signing.path_segment("a b/*~")

    sts = Signing.string_to_sign("1700000000", "GET", "/v1/invoices", query, "")
    sig = Signing.sign("sk_test_secret", sts)
    assert_equal "O8M5GGSzzJAgj5w1jDViIWS4njJvohvnZi7+twuG+e0=", sig
  end

  def test_dual_v1_webhook_vector
    secret = "whsec_test_secret"
    header = "t=1700000000,v1=ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff," \
             "v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b"
    raw_body = '{"event_id":"evt_123","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_123"}}'

    verifier = Verifier.new(secrets: [secret], tolerance_seconds: 300)
    sig_res = verifier.verify_signature(header, raw_body, now: 1_700_000_000)
    assert_true sig_res.valid?
    assert_equal 1_700_000_000, sig_res.timestamp

    evt_res = verifier.parse_and_validate_event(raw_body)
    assert_true evt_res.valid?
    assert_equal "evt_123", evt_res.event.event_id
    assert_equal "invoice.paid", evt_res.event.event_type
    assert_equal 1, evt_res.event.version
    assert_equal 1_700_000_000, evt_res.event.occurred_at
    assert_equal "inv_123", evt_res.event.data["invoice_id"]

    # Tampered body or duplicate t= must fail closed
    assert_false verifier.verify_signature(header, "{}", now: 1_700_000_000).valid?
    assert_false verifier.verify_signature("#{header},t=1700000000", raw_body, now: 1_700_000_000).valid?
  end

  TON_VECTORS = [
    {
      name: "invoice_raw",
      event_id: "evt_invoice_raw",
      event_type: "invoice.paid",
      version: 1,
      header: "t=1700000000,v1=a4fa25190387f446a419bb30ab7e77845a420ca711044b55c4e2cc9cb0face4c",
      raw_body: '{"event_id":"evt_invoice_raw","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
      expect: { %w[payment address] => "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e", %w[payment network] => "TON", %w[payment expected] => "10.50", %w[is_test] => false }
    },
    {
      name: "withdrawal_raw",
      event_id: "evt_withdrawal_raw",
      event_type: "withdrawal.completed",
      version: 1,
      header: "t=1700000000,v1=d2ddcc287aa77e0270f4a75af04e9f4008306ad8bb6f57803e6dc706875eac26",
      raw_body: '{"event_id":"evt_withdrawal_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
      expect: { %w[destination_address] => "0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e", %w[amount] => "10.50", %w[network] => "TON" }
    },
    {
      name: "refund_raw",
      event_id: "evt_refund_raw",
      event_type: "withdrawal.completed",
      version: 1,
      header: "t=1700000000,v1=624a1fe24a1af4dbc4937b739dd56e858f38f9077b1424ada3ddcef8e77bf649",
      raw_body: '{"event_id":"evt_refund_raw","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","created_at":1700000000,"completed_at":1700000000}}',
      expect: { %w[invoice_id] => "inv_1", %w[mode] => "overpayment", %w[is_final] => true }
    },
    {
      name: "channel_deposit_raw",
      event_id: "evt_channel_deposit_raw",
      event_type: "payment_channel.deposit.confirmed",
      version: 1,
      header: "t=1700000000,v1=65304a7b178cf3585bd4dbf8896e7819539aa23a66b566f12142cc0f601e304b",
      raw_body: '{"event_id":"evt_channel_deposit_raw","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
      expect: { %w[gross] => "10.50", %w[network] => "TON" }
    },
    {
      name: "invoice_friendly",
      event_id: "evt_invoice_friendly",
      event_type: "invoice.paid",
      version: 1,
      header: "t=1700000000,v1=443f23a357da0190dbe80a62a3543cbe31d901d94a56fbb02164b9670755b4e3",
      raw_body: '{"event_id":"evt_invoice_friendly","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
      expect: { %w[payment address] => "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA", %w[payment contract_address] => "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs" }
    },
    {
      name: "withdrawal_friendly",
      event_id: "evt_withdrawal_friendly",
      event_type: "withdrawal.completed",
      version: 1,
      header: "t=1700000000,v1=db8ec30417aa24b9f9a1fef4029d6ee9783b9c4d51fa910552f3f69f3e85f76e",
      raw_body: '{"event_id":"evt_withdrawal_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      expect: { %w[destination_address] => "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" }
    },
    {
      name: "refund_friendly",
      event_id: "evt_refund_friendly",
      event_type: "withdrawal.completed",
      version: 1,
      header: "t=1700000000,v1=12091805f2b1ef4272463081317ebe8397d0f435f7cc614b28f621dd76af3a1b",
      raw_body: '{"event_id":"evt_refund_friendly","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","mode":"overpayment","external_order_id":"refund-order-1","status":"completed","is_final":true,"is_test":false,"amount":"10.50","currency":"USDT","network":"TON","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","created_at":1700000000,"completed_at":1700000000,"type":"refund","project_id":"prj_1"}}',
      expect: { %w[type] => "refund", %w[project_id] => "prj_1" }
    },
    {
      name: "channel_deposit_friendly",
      event_id: "evt_channel_deposit_friendly",
      event_type: "payment_channel.deposit.confirmed",
      version: 1,
      header: "t=1700000000,v1=71d49447016c1f340b666a1b9098d8389347898e1bbf0eb43dda2b72ae0908c3",
      raw_body: '{"event_id":"evt_channel_deposit_friendly","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      expect: { %w[contract_address] => "EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs" }
    },
    {
      name: "invoice_v1",
      event_id: "evt_invoice_v1",
      event_type: "invoice.paid",
      version: 1,
      header: "t=1700000000,v1=5c3feef93b8332f1d0bb4b66f5bfca34e9d45d6a798ecf195877c3eeefe71196",
      raw_body: '{"event_id":"evt_invoice_v1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","expected":"10.50"}}}',
      expect: { %w[payment network] => "TON" }
    },
    {
      name: "withdrawal_v1",
      event_id: "evt_withdrawal_v1",
      event_type: "withdrawal.completed",
      version: 1,
      header: "t=1700000000,v1=fdbbc099095180b35f8939c8021bf73158cb3d2c99cf478b89ce7fd860447c63",
      raw_body: '{"event_id":"evt_withdrawal_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
      expect: { %w[amount] => "10.50" }
    },
    {
      name: "refund_v1",
      event_id: "evt_refund_v1",
      event_type: "withdrawal.completed",
      version: 1,
      header: "t=1700000000,v1=64ea37ea6428a281e13bc1edb5965f9b826f7fdbce04e859548cbf0f5989dbba",
      raw_body: '{"event_id":"evt_refund_v1","event_type":"withdrawal.completed","version":1,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","first_sender":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
      expect: { %w[type] => "refund", %w[invoice_id] => "inv_1" }
    },
    {
      name: "channel_deposit_v1",
      event_id: "evt_channel_deposit_v1",
      event_type: "payment_channel.deposit.confirmed",
      version: 1,
      header: "t=1700000000,v1=26171784044cbce51177d844f98bd4dff1ccb33f7ea9be273ee5a266eb396557",
      raw_body: '{"event_id":"evt_channel_deposit_v1","event_type":"payment_channel.deposit.confirmed","version":1,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe","source_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e","destination_address":"0:ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e"}}',
      expect: { %w[gross] => "10.50" }
    },
    {
      name: "invoice_v2",
      event_id: "evt_invoice_v2",
      event_type: "invoice.paid",
      version: 2,
      header: "t=1700000000,v1=b8aab224da702b154a069dd39a1c0ffa2bc3b5670436f577fe46e7a7d57e7bea",
      raw_body: '{"event_id":"evt_invoice_v2","event_type":"invoice.paid","version":2,"occurred_at":1700000000,"data":{"invoice_id":"inv_1","status":"paid","is_test":false,"payment":{"network":"TON","currency":"USDT","address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","expected":"10.50"}}}',
      expect: { %w[payment address] => "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" }
    },
    {
      name: "withdrawal_v2",
      event_id: "evt_withdrawal_v2",
      event_type: "withdrawal.completed",
      version: 2,
      header: "t=1700000000,v1=188597aa50246e9c4906d31728643cc9c539c1e4bdec083cd0a312a305882fc5",
      raw_body: '{"event_id":"evt_withdrawal_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_1","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      expect: { %w[destination_address] => "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA" }
    },
    {
      name: "refund_v2",
      event_id: "evt_refund_v2",
      event_type: "withdrawal.completed",
      version: 2,
      header: "t=1700000000,v1=7a9ebb281ce92c8e2e3860f5111ba39400ca62b7ca1433d83d541381c1508276",
      raw_body: '{"event_id":"evt_refund_v2","event_type":"withdrawal.completed","version":2,"occurred_at":1700000000,"data":{"withdrawal_id":"wdr_2","invoice_id":"inv_1","type":"refund","status":"completed","is_test":false,"network":"TON","currency":"USDT","amount":"10.50","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","first_sender":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      expect: { %w[first_sender] => "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA", %w[type] => "refund" }
    },
    {
      name: "channel_deposit_v2",
      event_id: "evt_channel_deposit_v2",
      event_type: "payment_channel.deposit.confirmed",
      version: 2,
      header: "t=1700000000,v1=97136e2e98719857858cae4a2db9cdc3a4592b8fd45d0b064f81192ecc1d732f",
      raw_body: '{"event_id":"evt_channel_deposit_v2","event_type":"payment_channel.deposit.confirmed","version":2,"occurred_at":1700000000,"data":{"id":"pcd_1","status":"confirmed","is_test":false,"network":"TON","currency":"USDT","gross":"10.50","contract_address":"EQCxE6mUtQJKFnGfaROTKOt1lZbDiiX1kCixRv7Nw2Id_sDs","source_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA","destination_address":"UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA"}}',
      expect: { %w[source_address] => "UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA", %w[gross] => "10.50" }
    }
  ].freeze

  def test_all_16_ton_webhook_vectors
    assert_equal 16, TON_VECTORS.length
    verifier = Verifier.new(secrets: ["whsec_sdk_fixture"], tolerance_seconds: 300)

    TON_VECTORS.each do |vec|
      sig_res = verifier.verify_signature(vec[:header], vec[:raw_body], now: 1_700_000_000)
      assert_true sig_res.valid?, "TON vector #{vec[:name]} signature failed"

      evt_res = verifier.parse_and_validate_event(vec[:raw_body])
      assert_true evt_res.valid?, "TON vector #{vec[:name]} envelope failed"
      assert_equal vec[:event_id], evt_res.event.event_id
      assert_equal vec[:event_type], evt_res.event.event_type
      assert_equal vec[:version], evt_res.event.version
      assert_equal 1_700_000_000, evt_res.event.occurred_at

      vec[:expect].each do |path, expected|
        actual = path.reduce(evt_res.event.data) { |cur, key| cur.fetch(key) }
        assert_equal expected, actual, "TON vector #{vec[:name]} mismatch at #{path.join('.')}"
      end

      # Trailing space must break raw-byte HMAC
      assert_false verifier.verify_signature(vec[:header], "#{vec[:raw_body]} ", now: 1_700_000_000).valid?
    end
  end
end
