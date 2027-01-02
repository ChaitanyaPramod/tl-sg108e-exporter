#!/usr/bin/env python3
"""Unit tests for tl-sg108e-exporter (BER, SNMPv2c, parsing, caching, escaping)."""

import unittest
import exporter as exp


def _make_snmp_req(pdu_tag: int, oids: list[tuple[int, ...]], community: bytes = b"secret", req_id: int = 42, non_rep: int = 0, max_rep: int = 0) -> bytes:
    vbs = b"".join(exp._tlv(exp.TAG_SEQ, exp._enc_oid(o) + exp._tlv(exp.TAG_NULL, b"")) for o in oids)
    pdu = exp._tlv(
        pdu_tag,
        exp._enc_int(req_id) + exp._enc_int(non_rep) + exp._enc_int(max_rep) + exp._tlv(exp.TAG_SEQ, vbs),
    )
    return exp._tlv(exp.TAG_SEQ, exp._enc_int(1) + exp._tlv(exp.TAG_OCTET, community) + pdu)


def _decode_resp(pkt: bytes) -> tuple[int, int, int, list[tuple[tuple[int, ...], int, bytes]]]:
    tag, msg, end = exp._dec_tlv(pkt, 0)
    assert tag == exp.TAG_SEQ and end == len(pkt)
    _, _, pos = exp._dec_tlv(msg, 0)
    _, _, pos = exp._dec_tlv(msg, pos)
    rtag, pdu, _ = exp._dec_tlv(msg, pos)
    assert rtag == exp.PDU_RESPONSE
    _, rid, pos = exp._dec_tlv(pdu, 0)
    _, es, pos = exp._dec_tlv(pdu, pos)
    _, ei, pos = exp._dec_tlv(pdu, pos)
    _, vbl, _ = exp._dec_tlv(pdu, pos)
    pos = 0
    vbs = []
    while pos < len(vbl):
        _, vb, pos = exp._dec_tlv(vbl, pos)
        _, oraw, vp = exp._dec_tlv(vb, 0)
        vtag, vraw, _ = exp._dec_tlv(vb, vp)
        vbs.append((exp._dec_oid(oraw), vtag, vraw))
    return (
        int.from_bytes(rid, "big", signed=True),
        int.from_bytes(es, "big", signed=True),
        int.from_bytes(ei, "big", signed=True),
        vbs,
    )


def _seeded_collector(num_ports: int = 8) -> exp.SwitchCollector:
    cfg = exp.Config(
        switch_host="192.0.2.8",
        switch_user="admin",
        switch_pass="pw",
        snmp_community=b"secret",
        num_ports=num_ports,
        port_names={1: 'Uplink "core"\nline'},
    )
    c = exp.SwitchCollector(cfg, start_mono=0.0)
    sysinfo = {"mac": "28:87:BA:D9:92:C8", "fw": "1.0.0", "hw": "TL-SG108E 6.0", "desc": "switch"}
    states = tuple([1] * num_ports)
    links = tuple([6] * (num_ports - 1) + [0])
    pkts = tuple([100, 1, 200, 2] * num_ports)
    soids, entries, prefixes = c._build_mib(sysinfo, num_ports, states, links, pkts)
    c._snapshot = exp.Snapshot(
        ts_mono=exp.time.monotonic(),
        ts_wall=exp.time.time(),
        sysinfo_ts_mono=exp.time.monotonic(),
        sysinfo=sysinfo,
        num_ports=num_ports,
        states=states,
        links=links,
        pkts=pkts,
        sorted_oids=soids,
        entries=entries,
        obj_prefixes=prefixes,
    )
    return c


class TestExporter(unittest.TestCase):
    def test_ber_minimal_negative_ints(self):
        self.assertEqual(exp._enc_int(-128), b"\x02\x01\x80")
        self.assertEqual(exp._enc_int(-32768), b"\x02\x02\x80\x00")
        self.assertEqual(exp._enc_int(-2147483648), b"\x02\x04\x80\x00\x00\x00")
        self.assertEqual(exp._enc_int(128), b"\x02\x02\x00\x80")
        self.assertEqual(exp._enc_int(0), b"\x02\x01\x00")

    def test_gauge32_clamps_not_wraps(self):
        enc = exp._enc_int(10_000_000_000, exp.TAG_GAUGE32)
        self.assertEqual(enc, b"\x42\x05\x00\xff\xff\xff\xff")

    def test_oid_roundtrip_including_2_x(self):
        for oid in [(1, 3, 6, 1, 2, 1, 1, 1, 0), (2, 40, 1), (2, 999, 128, 0)]:
            _, raw, _ = exp._dec_tlv(exp._enc_oid(oid), 0)
            self.assertEqual(exp._dec_oid(raw), oid)
        with self.assertRaises(ValueError):
            exp._dec_oid(b"")
        with self.assertRaises(ValueError):
            exp._dec_oid(b"\x2b\x81")  # incomplete VLQ
        with self.assertRaises(ValueError):
            exp._dec_oid(b"\x2b\x80\x01")  # non-minimal

    def test_ber_rejects_indefinite_and_truncated(self):
        with self.assertRaises(ValueError):
            exp._dec_tlv(b"\x30\x80\x00\x00", 0)
        with self.assertRaises(ValueError):
            exp._dec_tlv(b"\x30\xff\x01", 0)
        with self.assertRaises(ValueError):
            exp._dec_tlv(b"\x04\x0aabc", 0)
        with self.assertRaises(ValueError):
            exp._ber_len(-1)

    def test_parse_int_array_rejects_injection(self):
        html = "var state:[1, 0, 1]; var link_state:[9, 9];"
        self.assertEqual(exp._parse_int_array(html, "state", "test.htm"), [1, 0, 1])
        bad = "var pkts:[1\ntl_sg108e_up 999]"
        with self.assertRaises(ValueError) as ctx:
            exp._parse_int_array(bad, "pkts", "test.htm")
        self.assertIn("test.htm", str(ctx.exception))

    def test_prom_label_escaping(self):
        c = _seeded_collector(2)
        out = c.format_prometheus()
        self.assertIn('device="Uplink \\"core\\"\\nline"', out)
        self.assertNotIn('device="Uplink "core"', out)

    def test_snmp_auth_and_no_such_object_vs_instance(self):
        c = _seeded_collector(4)
        bad = _make_snmp_req(exp.PDU_GET, [(1, 3, 6, 1, 2, 1, 1, 5, 0)], community=b"wrong")
        self.assertIsNone(exp.handle_snmp_packet(bad, c))

        req = _make_snmp_req(
            exp.PDU_GET,
            [
                (1, 3, 6, 1, 2, 1, 2, 2, 1, 10, 1),  # ifInOctets omitted -> noSuchObject
                (1, 3, 6, 1, 2, 1, 2, 2, 1, 5, 99),  # missing port -> noSuchInstance
                (1, 3, 6, 1, 2, 1, 1, 5, 0),  # sysName
            ],
        )
        rid, es, ei, vbs = _decode_resp(exp.handle_snmp_packet(req, c))
        self.assertEqual((rid, es, ei), (42, 0, 0))
        self.assertEqual(vbs[0][1], exp.ERR_NO_SUCH_OBJ)
        self.assertEqual(vbs[1][1], exp.ERR_NO_SUCH_INST)
        self.assertEqual(vbs[2][2], b"TL-SG108E")

    def test_snmp_getbulk_mtu_cap_and_too_big(self):
        c = _seeded_collector(8)
        bulk = _make_snmp_req(exp.PDU_GETBULK, [(1, 3)], max_rep=64)
        resp = exp.handle_snmp_packet(bulk, c)
        self.assertLessEqual(len(resp), c.cfg.max_response_bytes)
        _, es, _, vbs = _decode_resp(resp)
        self.assertEqual(es, 0)
        self.assertGreater(len(vbs), 0)

        # Oversized GET returns tooBig
        big_get = _make_snmp_req(exp.PDU_GET, [(1, 3, 6, 1, 2, 1, 1, 1, 0)] * 40)
        _, es, _, vbs = _decode_resp(exp.handle_snmp_packet(big_get, c))
        self.assertEqual(es, exp.SNMP_ERR_TOO_BIG)
        self.assertEqual(vbs, [])

    def test_snmp_getbulk_rectangular_end_of_mib(self):
        c = _seeded_collector(2)
        bulk = _make_snmp_req(
            exp.PDU_GETBULK,
            [(1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 16, 1), (1, 3, 6, 1, 2, 1, 1, 5, 0)],
            max_rep=2,
        )
        _, es, _, vbs = _decode_resp(exp.handle_snmp_packet(bulk, c))
        self.assertEqual(es, 0)
        self.assertEqual(len(vbs) % 2, 0)
        self.assertEqual(vbs[0][1], exp.ERR_END_OF_MIB)
        self.assertEqual(vbs[2][1], exp.ERR_END_OF_MIB)

    def test_snmp_cold_cache_returns_generr(self):
        cfg = exp.Config(switch_host="192.0.2.8", switch_user="a", switch_pass="b", snmp_community=b"secret")
        c = exp.SwitchCollector(cfg)
        req = _make_snmp_req(exp.PDU_GET, [(1, 3, 6, 1, 2, 1, 1, 5, 0)])
        _, es, _, vbs = _decode_resp(exp.handle_snmp_packet(req, c))
        self.assertEqual(es, exp.SNMP_ERR_GEN_ERR)
        self.assertEqual(vbs, [])

    def test_cable_diag_signed_parsing_and_metrics(self):
        html = "var cablestate=[-1,1,2,-1];\nvar cablelength=[-1,1,12,-1];"
        cs = exp._parse_signed_int_array_eq(html, "cablestate", "CableDiagRpm.htm")
        cl = exp._parse_signed_int_array_eq(html, "cablelength", "CableDiagRpm.htm")
        self.assertEqual(cs, [-1, 1, 2, -1])
        self.assertEqual(cl, [-1, 1, 12, -1])
        with self.assertRaises(ValueError):
            exp._parse_signed_int_array_eq("var cablestate=[1\nfoo]", "cablestate", "CableDiagRpm.htm")
        with self.assertRaises(ValueError):
            exp._parse_signed_int_array_eq("var cablestate=[1,,2,3]", "cablestate", "CableDiagRpm.htm")
        with self.assertRaises(ValueError):
            exp._parse_signed_int_array_eq("var cablestate=[1,2,]", "cablestate", "CableDiagRpm.htm")

        c = _seeded_collector(4)
        s = c._snapshot
        c._snapshot = exp.Snapshot(
            ts_mono=s.ts_mono,
            ts_wall=s.ts_wall,
            sysinfo_ts_mono=s.sysinfo_ts_mono,
            sysinfo=s.sysinfo,
            num_ports=s.num_ports,
            states=s.states,
            links=s.links,
            pkts=s.pkts,
            sorted_oids=s.sorted_oids,
            entries=s.entries,
            obj_prefixes=s.obj_prefixes,
            cable_states=tuple(cs),
            cable_lengths=tuple(cl),
        )
        out = c.format_prometheus()
        self.assertIn('tl_sg108e_port_cable_state{host="192.0.2.8",port="2",device="Port2"} 1', out)
        self.assertIn('tl_sg108e_port_cable_state{host="192.0.2.8",port="3",device="Port3"} 2', out)
        self.assertIn('tl_sg108e_port_cable_distance_m{host="192.0.2.8",port="3",device="Port3"} 12', out)

    def test_auto_tdr_env_and_cached_timestamp_metric(self):
        import os
        old = dict(os.environ)
        try:
            os.environ.update({
                "SWITCH_HOST": "192.0.2.8",
                "SWITCH_USER": "a",
                "SWITCH_PASS": "b",
                "SNMP_PORT": "0",
                "AUTO_TDR_PORTS": "4,8",
                "AUTO_TDR_COOLDOWN_SEC": "900",
            })
            cfg = exp.Config.from_env()
            self.assertEqual(cfg.auto_tdr_ports, frozenset({4, 8}))
            self.assertEqual(cfg.auto_tdr_cooldown_sec, 900.0)
        finally:
            os.environ.clear()
            os.environ.update(old)

        c = _seeded_collector(8)
        c._cached_cable[8] = (2, 11, 1700000000.5, 1000, 100)
        c._last_tdr_ts[8] = 1700000000.5
        out = c.format_prometheus()
        self.assertIn('tl_sg108e_port_cable_last_auto_tdr_timestamp_seconds{host="192.0.2.8",port="8",device="Port8"} 1700000000.500', out)

    def test_auto_tdr_queued_bounded_and_bounds_num_ports(self):
        from dataclasses import replace
        from unittest import mock
        cfg = exp.Config(
            switch_host="192.0.2.8",
            switch_user="admin",
            switch_pass="pw",
            snmp_port=0,
            auto_tdr_ports=frozenset({1, 2}),
            auto_tdr_cooldown_sec=1800.0,
        )
        c = exp.SwitchCollector(cfg)
        c._snapshot = replace(_seeded_collector(2)._snapshot, links=(6, 6))  # both ports at 1000 Mbps
        # Both ports drop to 100 Mbps: _fetch_switch publishes stats immediately without running TDR
        responses = [
            "",  # logon.cgi
            "var state:[1,1]; var link_status:[5,5]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[1,1]; var cablelength=[5,7];",
            "",  # Logout.htm
        ]
        with mock.patch.object(exp, "_read_limited", side_effect=responses) as m:
            raw = c._fetch_switch({"mac": "00:11:22:33:44:55"}, False)
        self.assertEqual(m.call_count, 4)  # no inline cable_diag_get.cgi
        self.assertEqual(raw["links"], (5, 5))
        self.assertEqual(c._pending_tdr, {1: 1000, 2: 1000})

        # Update snapshot as get_snapshot would, then run bounded budget=1: only port 1 runs, port 2 remains queued
        c._snapshot = replace(c._snapshot, links=raw["links"], cable_states=raw["cable_states"], cable_lengths=raw["cable_lengths"])
        tdr_responses = [
            "",  # logon.cgi
            "var cablestate=[2,1]; var cablelength=[12,7];",  # cable_diag_get.cgi for port 1
            "",  # Logout.htm
        ]
        with mock.patch.object(exp, "_read_limited", side_effect=tdr_responses):
            done = c.run_pending_tdr(max_items=1)
        self.assertEqual(done, 1)
        self.assertEqual(c._pending_tdr, {2: 1000})
        self.assertEqual(c._snapshot.cable_states, (2, 1))
        self.assertEqual(c._snapshot.cable_lengths, (12, 7))

        bad_responses = [
            "",
            "var state:[1,1]; var link_status:[6,6]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=1000000000;",
            "var cablestate=[1,1]; var cablelength=[5,7];",
            "",
        ]
        with mock.patch.object(exp, "_read_limited", side_effect=bad_responses):
            with self.assertRaises(ValueError):
                c._fetch_switch({"mac": "00:11:22:33:44:55"}, False)

    def test_auto_tdr_skips_unknown_link_codes_and_clears_on_recovery(self):
        from dataclasses import replace
        from unittest import mock

        cfg = exp.Config(switch_host="192.0.2.8", switch_user="a", switch_pass="b", snmp_port=0, auto_tdr_ports=frozenset({2}))
        # Unknown link code 99 must NOT queue TDR
        c0 = exp.SwitchCollector(cfg)
        c0._snapshot = replace(_seeded_collector(2)._snapshot, links=(6, 6))
        with mock.patch.object(exp, "_read_limited", side_effect=[
            "",
            "var state:[1,1]; var link_status:[6,99]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[-1,-1]; var cablelength=[-1,-1];",
            "",
        ]):
            c0._fetch_switch({"mac": "00:11:22:33:44:55"}, False)
        self.assertEqual(c0._pending_tdr, {})

        # 100->10 downshift queues TDR
        c1 = exp.SwitchCollector(cfg)
        c1._snapshot = replace(_seeded_collector(2)._snapshot, links=(6, 5))
        with mock.patch.object(exp, "_read_limited", side_effect=[
            "",
            "var state:[1,1]; var link_status:[6,3]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[-1,-1]; var cablelength=[-1,-1];",
            "",
        ]):
            raw = c1._fetch_switch({"mac": "00:11:22:33:44:55"}, False)
        self.assertEqual(c1._pending_tdr, {2: 100})
        c1._snapshot = replace(c1._snapshot, links=raw["links"], cable_states=raw["cable_states"], cable_lengths=raw["cable_lengths"])
        with mock.patch.object(exp, "_read_limited", side_effect=[
            "",
            "var cablestate=[-1,3]; var cablelength=[-1,9];",
            "",
        ]):
            c1.run_pending_tdr(max_items=1)
        self.assertEqual(c1._snapshot.cable_states, (-1, 3))
        self.assertEqual(c1._snapshot.cable_lengths, (-1, 9))

        # 1000->0 link loss queues TDR; after recovery to 1000 Mbps, fault overlay clears while timestamp stays
        c2 = exp.SwitchCollector(cfg)
        c2._snapshot = replace(_seeded_collector(2)._snapshot, links=(6, 6))
        with mock.patch.object(exp, "_read_limited", side_effect=[
            "",
            "var state:[1,1]; var link_status:[6,0]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[-1,-1]; var cablelength=[-1,-1];",
            "",
        ]):
            raw2 = c2._fetch_switch({"mac": "00:11:22:33:44:55"}, False)
        self.assertEqual(c2._pending_tdr, {2: 1000})
        c2._snapshot = replace(c2._snapshot, links=raw2["links"], cable_states=raw2["cable_states"], cable_lengths=raw2["cable_lengths"])
        with mock.patch.object(exp, "_read_limited", side_effect=[
            "",
            "var cablestate=[-1,2]; var cablelength=[-1,14];",
            "",
        ]):
            c2.run_pending_tdr(max_items=1)
        self.assertEqual(c2._snapshot.cable_states, (-1, 2))
        self.assertEqual(c2._snapshot.cable_lengths, (-1, 14))

        # Recover port 2 to 1000 Mbps (link_status=6); cached entry must be invalidated while timestamp stays
        with mock.patch.object(exp, "_read_limited", side_effect=[
            "",
            "var state:[1,1]; var link_status:[6,6]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[-1,-1]; var cablelength=[-1,-1];",
            "",
        ]):
            raw_rec = c2._fetch_switch({"mac": "00:11:22:33:44:55"}, False)
        self.assertEqual(raw_rec["cable_states"], (-1, -1))
        self.assertEqual(raw_rec["cable_lengths"], (-1, -1))
        self.assertNotIn(2, c2._cached_cable)
        c2._snapshot = replace(c2._snapshot, links=raw_rec["links"], cable_states=raw_rec["cable_states"], cable_lengths=raw_rec["cable_lengths"])
        prom = c2.format_prometheus()
        self.assertIn('tl_sg108e_port_cable_last_auto_tdr_timestamp_seconds{host="192.0.2.8",port="2",device="Port2"}', prom)

        # Drop again during cooldown: old fault MUST NOT reappear
        with mock.patch.object(exp, "_read_limited", side_effect=[
            "",
            "var state:[1,1]; var link_status:[6,5]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[-1,-1]; var cablelength=[-1,-1];",
            "",
        ]):
            raw_drop2 = c2._fetch_switch({"mac": "00:11:22:33:44:55"}, False)
        self.assertEqual(raw_drop2["cable_states"], (-1, -1))
        self.assertEqual(raw_drop2["cable_lengths"], (-1, -1))

        # Queued port that recovers before worker runs must be discarded without running TDR or setting cooldown
        c3 = exp.SwitchCollector(cfg)
        c3._snapshot = replace(_seeded_collector(2)._snapshot, links=(6, 6))
        c3._pending_tdr[2] = 1000
        with mock.patch.object(exp, "_read_limited") as m_tdr:
            done3 = c3.run_pending_tdr(max_items=1)
        self.assertEqual(done3, 0)
        self.assertEqual(m_tdr.call_count, 0)
        self.assertNotIn(2, c3._last_tdr_mono)

        # Thread.start() failure resets _tdr_running so a later refresh can retry
        c4 = exp.SwitchCollector(cfg)
        c4._snapshot = replace(_seeded_collector(2)._snapshot, links=(6, 6), ts_mono=0.0)
        with mock.patch.object(exp, "_read_limited", side_effect=[
            "",
            "var state:[1,1]; var link_status:[6,5]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[-1,-1]; var cablelength=[-1,-1];",
            "",
        ]):
            with mock.patch.object(exp.threading.Thread, "start", side_effect=RuntimeError("boom")):
                snap4 = c4.get_snapshot(allow_stale=True, blocking=True)
        self.assertEqual(snap4.links, (6, 5))
        self.assertFalse(c4._tdr_running)
        self.assertEqual(c4._pending_tdr, {2: 1000})

        # Link-down cached result is also invalidated when link comes up at 100 Mbps (< 1000 Mbps)
        c5 = exp.SwitchCollector(cfg)
        c5._cached_cable[2] = (2, 14, 1700000001.0, 1000, 0)
        c5._last_tdr_ts[2] = 1700000001.0
        with mock.patch.object(exp, "_read_limited", side_effect=[
            "",
            "var state:[1,1]; var link_status:[6,5]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[-1,-1]; var cablelength=[-1,-1];",
            "",
        ]):
            raw5 = c5._fetch_switch({"mac": "00:11:22:33:44:55"}, False)
        self.assertEqual(raw5["cable_states"], (-1, -1))
        self.assertNotIn(2, c5._cached_cable)

        # Further drop during cooldown (1000->100, TDR runs, then 100->0 during cooldown):
        # clears stale 100 Mbps reading, keeps link-down queued, and lets other ready ports run.
        cfg_multi = exp.Config(switch_host="192.0.2.8", switch_user="a", switch_pass="b", snmp_port=0, auto_tdr_ports=frozenset({1, 2}), auto_tdr_cooldown_sec=1800.0)
        c6 = exp.SwitchCollector(cfg_multi)
        c6._snapshot = replace(_seeded_collector(2)._snapshot, links=(6, 6))
        with mock.patch.object(exp, "_read_limited", side_effect=[
            "",
            "var state:[1,1]; var link_status:[5,6]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[-1,-1]; var cablelength=[-1,-1];",
            "",
        ]):
            r6a = c6._fetch_switch({"mac": "00:11:22:33:44:55"}, False)
        c6._snapshot = replace(c6._snapshot, links=r6a["links"], cable_states=r6a["cable_states"], cable_lengths=r6a["cable_lengths"])
        with mock.patch.object(exp, "_read_limited", side_effect=[
            "",
            "var cablestate=[1,-1]; var cablelength=[10,-1];",
            "",
        ]):
            self.assertEqual(c6.run_pending_tdr(max_items=1), 1)
        self.assertEqual(c6._snapshot.cable_states, (1, -1))
        # Now port 1 drops to 0 (during cooldown) and port 2 drops to 100 (ready)
        with mock.patch.object(exp, "_read_limited", side_effect=[
            "",
            "var state:[1,1]; var link_status:[0,5]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[-1,-1]; var cablelength=[-1,-1];",
            "",
        ]):
            r6b = c6._fetch_switch({"mac": "00:11:22:33:44:55"}, False)
        self.assertEqual(r6b["cable_states"], (-1, -1))  # stale 100 Mbps reading cleared
        self.assertNotIn(1, c6._cached_cable)
        self.assertEqual(c6._pending_tdr, {1: 100, 2: 1000})
        c6._snapshot = replace(c6._snapshot, links=r6b["links"], cable_states=r6b["cable_states"], cable_lengths=r6b["cable_lengths"])
        with mock.patch.object(exp, "_read_limited", side_effect=[
            "",
            "var cablestate=[-1,2]; var cablelength=[-1,11];",
            "",
        ]):
            self.assertEqual(c6.run_pending_tdr(max_items=1), 1)
        self.assertEqual(c6._pending_tdr, {1: 100})  # port 1 stayed queued while cooling down
        self.assertEqual(c6._snapshot.cable_states, (-1, 2))

        # Opportunistic lock: if _lock is held and a valid stale snapshot exists, get_snapshot returns it without blocking
        c7 = exp.SwitchCollector(cfg)
        seeded = replace(_seeded_collector(2)._snapshot, ts_mono=exp.time.monotonic() - 30.0)
        c7._snapshot = seeded
        self.assertTrue(c7._lock.acquire(blocking=False))
        try:
            got = c7.get_snapshot(allow_stale=True, blocking=True)
            self.assertIs(got, seeded)
        finally:
            c7._lock.release()

        # Pre-request failure (e.g. login error) keeps port queued with short retry delay and caps at 3 attempts
        c8 = exp.SwitchCollector(cfg)
        c8._snapshot = replace(_seeded_collector(2)._snapshot, links=(6, 5))
        c8._pending_tdr[2] = 1000
        with mock.patch.object(exp, "_read_limited", side_effect=OSError("login failed")):
            self.assertEqual(c8.run_pending_tdr(max_items=1), 1)
        self.assertEqual(c8._pending_tdr, {2: 1000})
        self.assertEqual(c8._pending_tdr_attempts[2], 1)
        self.assertNotIn(2, c8._last_tdr_mono)
        # Immediately calling again respects retry_after backoff
        with mock.patch.object(exp, "_read_limited") as m_skip:
            self.assertEqual(c8.run_pending_tdr(max_items=1), 0)
        self.assertEqual(m_skip.call_count, 0)
        # Simulate attempts 2 and 3 failing -> charges full cooldown and drops from queue
        c8._pending_tdr_retry_after[2] = 0.0
        with mock.patch.object(exp, "_read_limited", side_effect=OSError("login failed")):
            c8.run_pending_tdr(max_items=1)
        c8._pending_tdr_retry_after[2] = 0.0
        with mock.patch.object(exp, "_read_limited", side_effect=OSError("login failed")):
            c8.run_pending_tdr(max_items=1)
        self.assertNotIn(2, c8._pending_tdr)
        self.assertIn(2, c8._last_tdr_mono)

        # Post-request failure (timeout after sending cable_diag_get.cgi) charges full cooldown immediately
        c9 = exp.SwitchCollector(cfg)
        c9._snapshot = replace(_seeded_collector(2)._snapshot, links=(6, 5))
        c9._pending_tdr[2] = 1000
        with mock.patch.object(exp, "_read_limited", side_effect=["", TimeoutError("tdr timeout"), ""]):
            self.assertEqual(c9.run_pending_tdr(max_items=1), 1)
        self.assertNotIn(2, c9._pending_tdr)
        self.assertIn(2, c9._last_tdr_mono)

    def test_config_rejects_empty_community(self):
        import os
        old = dict(os.environ)
        try:
            os.environ.update({"SWITCH_HOST": "192.0.2.8", "SWITCH_USER": "a", "SWITCH_PASS": "b", "SNMP_PORT": "1161", "SNMP_COMMUNITY": ""})
            os.environ.pop("ALLOW_ANY_COMMUNITY", None)
            with self.assertRaises(ValueError):
                exp.Config.from_env()
        finally:
            os.environ.clear()
            os.environ.update(old)


if __name__ == "__main__":
    unittest.main()
