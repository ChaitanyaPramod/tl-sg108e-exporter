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
                "AUTO_TDR_ON_DOWN": "1",
            })
            cfg = exp.Config.from_env()
            self.assertEqual(cfg.auto_tdr_ports, frozenset({4, 8}))
            self.assertEqual(cfg.auto_tdr_cooldown_sec, 900.0)
            self.assertTrue(cfg.auto_tdr_on_down)
        finally:
            os.environ.clear()
            os.environ.update(old)

        c = _seeded_collector(8)
        c._cached_cable[8] = (2, 11, 1700000000.5)
        out = c.format_prometheus()
        self.assertIn('tl_sg108e_port_cable_last_auto_tdr_timestamp_seconds{host="192.0.2.8",port="8",device="Port8"} 1700000000.500', out)

    def test_auto_tdr_fresh_overwrites_pretest_and_bounds_num_ports(self):
        from dataclasses import replace
        from unittest import mock
        cfg = exp.Config(
            switch_host="192.0.2.8",
            switch_user="admin",
            switch_pass="pw",
            snmp_port=0,
            auto_tdr_ports=frozenset({2}),
            auto_tdr_cooldown_sec=1800.0,
        )
        c = exp.SwitchCollector(cfg)
        c._snapshot = replace(_seeded_collector(2)._snapshot, links=(6, 6))  # both ports at 1000 Mbps
        responses = [
            "",  # logon.cgi
            "var state:[1,1]; var link_status:[6,5]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[1,1]; var cablelength=[5,7];",  # pre-test CableDiagRpm.htm
            "var cablestate=[1,2]; var cablelength=[5,12];",  # fresh cable_diag_get.cgi
            "",  # Logout.htm
        ]
        with mock.patch.object(exp, "_read_limited", side_effect=responses):
            raw = c._fetch_switch({"mac": "00:11:22:33:44:55"}, False)
        self.assertEqual(raw["cable_states"], (1, 2))
        self.assertEqual(raw["cable_lengths"], (5, 12))

        bad_responses = [
            "",
            "var state:[1,1]; var link_status:[6,6]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=1000000000;",
            "var cablestate=[1,1]; var cablelength=[5,7];",
            "",
        ]
        with mock.patch.object(exp, "_read_limited", side_effect=bad_responses):
            with self.assertRaises(ValueError):
                c._fetch_switch({"mac": "00:11:22:33:44:55"}, False)

    def test_auto_tdr_100_to_10_and_on_down_opt_in(self):
        from dataclasses import replace
        from unittest import mock

        # 100->10 downshift triggers even with auto_tdr_on_down=False
        cfg_ds = exp.Config(switch_host="192.0.2.8", switch_user="a", switch_pass="b", snmp_port=0, auto_tdr_ports=frozenset({2}), auto_tdr_on_down=False)
        c1 = exp.SwitchCollector(cfg_ds)
        c1._snapshot = replace(_seeded_collector(2)._snapshot, links=(6, 5))  # port 2 at 100Mbps
        res_100_10 = [
            "",
            "var state:[1,1]; var link_status:[6,3]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[-1,-1]; var cablelength=[-1,-1];",
            "var cablestate=[-1,3]; var cablelength=[-1,9];",
            "",
        ]
        with mock.patch.object(exp, "_read_limited", side_effect=res_100_10):
            raw = c1._fetch_switch({"mac": "00:11:22:33:44:55"}, False)
        self.assertEqual(raw["cable_states"], (-1, 3))
        self.assertEqual(raw["cable_lengths"], (-1, 9))

        # 1000->0 does NOT trigger when auto_tdr_on_down=False
        c2 = exp.SwitchCollector(cfg_ds)
        c2._snapshot = replace(_seeded_collector(2)._snapshot, links=(6, 6))
        res_down = [
            "",
            "var state:[1,1]; var link_status:[6,0]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[-1,-1]; var cablelength=[-1,-1];",
            "",
        ]
        with mock.patch.object(exp, "_read_limited", side_effect=res_down) as m:
            raw2 = c2._fetch_switch({"mac": "00:11:22:33:44:55"}, False)
        self.assertEqual(m.call_count, 4)  # no cable_diag_get.cgi call
        self.assertEqual(raw2["cable_states"], (-1, -1))

        # 1000->0 DOES trigger when auto_tdr_on_down=True
        cfg_dn = exp.Config(switch_host="192.0.2.8", switch_user="a", switch_pass="b", snmp_port=0, auto_tdr_ports=frozenset({2}), auto_tdr_on_down=True)
        c3 = exp.SwitchCollector(cfg_dn)
        c3._snapshot = replace(_seeded_collector(2)._snapshot, links=(6, 6))
        res_down_tdr = [
            "",
            "var state:[1,1]; var link_status:[6,0]; var pkts:[1,0,1,0,1,0,1,0]; var max_port_num=2;",
            "var cablestate=[-1,-1]; var cablelength=[-1,-1];",
            "var cablestate=[-1,2]; var cablelength=[-1,14];",
            "",
        ]
        with mock.patch.object(exp, "_read_limited", side_effect=res_down_tdr):
            raw3 = c3._fetch_switch({"mac": "00:11:22:33:44:55"}, False)
        self.assertEqual(raw3["cable_states"], (-1, 2))
        self.assertEqual(raw3["cable_lengths"], (-1, 14))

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
