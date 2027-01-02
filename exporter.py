#!/usr/bin/env python3
"""Prometheus exporter + read-only SNMPv2c bridge for TP-Link Easy Smart switches.

Zero third-party dependencies (Python 3.12+ stdlib only). Single-session HTTP
scraping feeds an atomic TTL-cached snapshot shared by both /metrics and SNMPv2c.
"""

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import hmac
import http.cookiejar
import logging
import os
import re
import signal
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

LOG = logging.getLogger("tl_sg108e_exporter")

# TP-Link Easy Smart operational link_status codes:
# 0=Down, 2=10Half, 3=10Full, 4=100Half, 5=100Full, 6=1000Full
LINK_MAP: dict[int, tuple[int, int, int]] = {
    0: (0, 0, 0),
    2: (1, 10, 0),
    3: (1, 10, 1),
    4: (1, 100, 0),
    5: (1, 100, 1),
    6: (1, 1000, 1),
}

# ASN.1 BER tags
TAG_INT = 0x02
TAG_OCTET = 0x04
TAG_NULL = 0x05
TAG_OID = 0x06
TAG_SEQ = 0x30
TAG_COUNTER32 = 0x41
TAG_GAUGE32 = 0x42
TAG_TIMETICKS = 0x43
PDU_GET = 0xA0
PDU_GETNEXT = 0xA1
PDU_RESPONSE = 0xA2
PDU_GETBULK = 0xA5
ERR_NO_SUCH_OBJ = 0x80
ERR_NO_SUCH_INST = 0x81
ERR_END_OF_MIB = 0x82

SNMP_ERR_NO_ERROR = 0
SNMP_ERR_TOO_BIG = 1
SNMP_ERR_GEN_ERR = 5

MAX_HTTP_BYTES = 262_144
MAX_VARBINDS = 64
MAX_RESPONSE_BYTES = 1472
SYS_UPTIME_OID = (1, 3, 6, 1, 2, 1, 1, 3, 0)


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(newurl, code, f"Unexpected redirect to {newurl}", headers, fp)


@dataclass(frozen=True)
class Config:
    switch_host: str
    switch_user: str
    switch_pass: str
    switch_name: str = "TL-SG108E"
    http_bind: str = "0.0.0.0"
    http_port: int = 9108
    snmp_bind: str = "0.0.0.0"
    snmp_port: int = 1161
    snmp_community: bytes = b""
    allow_any_community: bool = False
    cache_ttl_sec: float = 10.0
    stale_max_age_sec: float = 120.0
    sysinfo_ttl_sec: float = 3600.0
    retry_backoff_sec: float = 5.0
    http_timeout_sec: float = 5.0
    num_ports: int = 0  # 0 = auto-detect from switch HTML
    port_names: dict[int, str] | None = None
    metric_prefix: str = "tl_sg108e"
    sys_contact: str = ""
    sys_location: str = ""
    auto_tdr_ports: frozenset[int] = frozenset()
    auto_tdr_cooldown_sec: float = 1800.0
    max_response_bytes: int = MAX_RESPONSE_BYTES
    max_varbinds: int = MAX_VARBINDS

    @classmethod
    def from_env(cls) -> Config:
        host = os.environ.get("SWITCH_HOST") or os.environ.get("TL_SG108E_HOST", "")
        user = os.environ.get("SWITCH_USER") or os.environ.get("TL_SG108E_USER", "")
        password = os.environ.get("SWITCH_PASS") or os.environ.get("TL_SG108E_PASS", "")
        if not host or not user or not password:
            raise ValueError("SWITCH_HOST/TL_SG108E_HOST, SWITCH_USER/TL_SG108E_USER, and SWITCH_PASS/TL_SG108E_PASS are required")
        if "://" in host or "/" in host or "@" in host or any(c.isspace() for c in host):
            raise ValueError(f"Invalid switch host (expected bare hostname or IP): {host!r}")

        http_port = _parse_port(os.environ.get("LISTEN_PORT", "9108"), "LISTEN_PORT", allow_zero=False)
        snmp_port = _parse_port(os.environ.get("SNMP_PORT", "1161"), "SNMP_PORT", allow_zero=True)
        cache_ttl = _parse_nonneg_float(os.environ.get("CACHE_TTL_SEC", "10"), "CACHE_TTL_SEC")
        stale_max = _parse_nonneg_float(os.environ.get("STALE_MAX_AGE_SEC", "120"), "STALE_MAX_AGE_SEC")
        sysinfo_ttl = _parse_nonneg_float(os.environ.get("SYSINFO_TTL_SEC", "3600"), "SYSINFO_TTL_SEC")
        backoff = _parse_nonneg_float(os.environ.get("RETRY_BACKOFF_SEC", "5"), "RETRY_BACKOFF_SEC")
        num_ports = int(os.environ.get("NUM_PORTS", "0"))
        if num_ports < 0 or num_ports > 64:
            raise ValueError(f"Invalid NUM_PORTS: {num_ports}")

        allow_any = os.environ.get("ALLOW_ANY_COMMUNITY", "0").lower() in ("1", "true", "yes")
        community = os.environ.get("SNMP_COMMUNITY", "").encode("utf-8")
        if snmp_port > 0 and not community and not allow_any:
            raise ValueError("SNMP_COMMUNITY must be set when SNMP_PORT > 0 (or set ALLOW_ANY_COMMUNITY=1)")

        switch_name = os.environ.get("SWITCH_NAME", "TL-SG108E").strip() or "TL-SG108E"
        max_ports_env = num_ports if num_ports > 0 else 24
        port_names = {
            p: os.environ[f"PORT{p}_NAME"]
            for p in range(1, max_ports_env + 1)
            if f"PORT{p}_NAME" in os.environ
        }
        prefix = os.environ.get("METRIC_PREFIX", "tl_sg108e").strip()
        if not re.fullmatch(r"[a-zA-Z_:][a-zA-Z0-9_:]*", prefix):
            raise ValueError(f"Invalid METRIC_PREFIX: {prefix!r}")
        raw_tdr = os.environ.get("AUTO_TDR_PORTS", "").strip()
        auto_tdr_ports = frozenset(
            int(tok.strip()) for tok in raw_tdr.split(",") if tok.strip()
        )
        for p in auto_tdr_ports:
            if not (1 <= p <= 64):
                raise ValueError(f"Invalid port in AUTO_TDR_PORTS: {p}")
        auto_tdr_cooldown = _parse_nonneg_float(os.environ.get("AUTO_TDR_COOLDOWN_SEC", "1800"), "AUTO_TDR_COOLDOWN_SEC")

        return cls(
            switch_host=host,
            switch_user=user,
            switch_pass=password,
            switch_name=switch_name,
            http_bind=os.environ.get("HTTP_BIND", "0.0.0.0"),
            http_port=http_port,
            snmp_bind=os.environ.get("SNMP_BIND", "0.0.0.0"),
            snmp_port=snmp_port,
            snmp_community=community,
            allow_any_community=allow_any,
            cache_ttl_sec=cache_ttl,
            stale_max_age_sec=stale_max,
            sysinfo_ttl_sec=sysinfo_ttl,
            retry_backoff_sec=backoff,
            num_ports=num_ports,
            port_names=port_names,
            metric_prefix=prefix,
            sys_contact=os.environ.get("SYS_CONTACT", ""),
            sys_location=os.environ.get("SYS_LOCATION", ""),
            auto_tdr_ports=auto_tdr_ports,
            auto_tdr_cooldown_sec=auto_tdr_cooldown,
        )


def _parse_port(raw: str, name: str, allow_zero: bool) -> int:
    val = int(raw)
    lo = 0 if allow_zero else 1
    if not (lo <= val <= 65535):
        raise ValueError(f"{name} out of range: {val}")
    return val


def _parse_nonneg_float(raw: str, name: str) -> float:
    val = float(raw)
    if val < 0:
        raise ValueError(f"{name} must be >= 0: {val}")
    return val


def _parse_int_array(html: str, key: str, source: str = "HTML") -> list[int]:
    m = re.search(rf"\b{re.escape(key)}\s*:\s*\[([0-9,\s]+)\]", html)
    if not m:
        raise ValueError(f"Missing integer array {key!r} in {source}")
    return [int(x.strip()) for x in m.group(1).split(",") if x.strip()]


def _parse_signed_int_array_eq(html: str, key: str, source: str = "HTML") -> list[int]:
    m = re.search(rf"\b{re.escape(key)}\s*=\s*\[([-0-9,\s]+)\]", html)
    if not m:
        raise ValueError(f"Missing signed integer array {key!r} in {source}")
    items = m.group(1).split(",")
    vals: list[int] = []
    for raw in items:
        tok = raw.strip()
        if not re.fullmatch(r"-?\d+", tok):
            raise ValueError(f"Invalid or empty element in {key!r} from {source}: {raw!r}")
        vals.append(int(tok))
    return vals


def _parse_optional_int(html: str, key: str) -> int | None:
    m = re.search(rf"\b{re.escape(key)}\s*=\s*(\d+)", html)
    return int(m.group(1)) if m else None


def _parse_str_field(html: str, key: str) -> str:
    m = re.search(rf'\b{re.escape(key)}\s*:\s*\[\s*"([^"\r\n]*)"', html)
    return m.group(1).strip() if m else ""


def _escape_prom_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "")


def _mac_bytes(mac_str: str) -> bytes:
    cleaned = re.sub(r"[^0-9a-fA-F]", "", mac_str)
    return bytes.fromhex(cleaned) if len(cleaned) == 12 else b""


def _read_limited(opener: urllib.request.OpenerDirector, req, timeout: float) -> str:
    with opener.open(req, timeout=timeout) as resp:
        data = resp.read(MAX_HTTP_BYTES + 1)
    if len(data) > MAX_HTTP_BYTES:
        raise ValueError(f"Switch response exceeded {MAX_HTTP_BYTES} bytes")
    return data.decode("utf-8", errors="replace")


@dataclass(frozen=True)
class Snapshot:
    ts_mono: float
    ts_wall: float
    sysinfo_ts_mono: float
    sysinfo: dict[str, str]
    num_ports: int
    states: tuple[int, ...]
    links: tuple[int, ...]
    pkts: tuple[int, ...]
    sorted_oids: tuple[tuple[int, ...], ...]
    entries: dict[tuple[int, ...], tuple[int, object]]
    obj_prefixes: frozenset[tuple[int, ...]]
    cable_states: tuple[int, ...] = ()
    cable_lengths: tuple[int, ...] = ()


class SwitchCollector:
    """Thread-safe single-session scraper with atomic caching, backoff & MIB cache."""

    def __init__(self, cfg: Config, start_mono: float | None = None):
        self.cfg = cfg
        self.start_mono = start_mono if start_mono is not None else time.monotonic()
        self._lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._snapshot: Snapshot | None = None
        self._last_err_ts: float = 0.0
        self._last_duration_sec: float = 0.0
        self._scrape_errors: int = 0
        self._last_ok_wall: float = 0.0
        self._last_err_msg: str = ""
        # port -> (cable_state, cable_distance_m, ts_wall, pre_drop_speed_mbps, tested_speed_mbps)
        self._cached_cable: dict[int, tuple[int, int, float, int, int]] = {}
        # port -> Unix timestamp of last completed auto-TDR (retained after recovery)
        self._last_tdr_ts: dict[int, float] = {}
        self._last_tdr_mono: dict[int, float] = {}
        # port -> pre_drop_speed_mbps (FIFO via dict insertion order)
        self._pending_tdr: dict[int, int] = {}
        self._pending_tdr_attempts: dict[int, int] = {}
        self._pending_tdr_retry_after: dict[int, float] = {}
        self._tdr_running: bool = False

    def _port_name(self, port: int) -> str:
        if self.cfg.port_names and port in self.cfg.port_names:
            return self.cfg.port_names[port]
        return f"Port{port}"

    def _fetch_switch(self, prev_sysinfo: dict[str, str] | None, need_sysinfo: bool) -> dict:
        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cj),
            _NoRedirectHandler(),
        )
        base = f"http://{self.cfg.switch_host}"
        login_data = urllib.parse.urlencode(
            {"username": self.cfg.switch_user, "password": self.cfg.switch_pass, "logon": "Login"}
        ).encode("utf-8")

        sysinfo = dict(prev_sysinfo) if prev_sysinfo else {}
        sysinfo_updated = False
        logged_in = False
        try:
            _read_limited(
                opener,
                urllib.request.Request(f"{base}/logon.cgi", data=login_data),
                self.cfg.http_timeout_sec,
            )
            logged_in = True
            stats_html = _read_limited(opener, f"{base}/PortStatisticsRpm.htm", self.cfg.http_timeout_sec)
            states = _parse_int_array(stats_html, "state", "PortStatisticsRpm.htm")
            links = _parse_int_array(stats_html, "link_status", "PortStatisticsRpm.htm")
            pkts = _parse_int_array(stats_html, "pkts", "PortStatisticsRpm.htm")
            detected_ports = _parse_optional_int(stats_html, "max_port_num")

            cable_states: tuple[int, ...] = ()
            cable_lengths: tuple[int, ...] = ()
            try:
                diag_html = _read_limited(opener, f"{base}/CableDiagRpm.htm", self.cfg.http_timeout_sec)
                cs = _parse_signed_int_array_eq(diag_html, "cablestate", "CableDiagRpm.htm")
                cl = _parse_signed_int_array_eq(diag_html, "cablelength", "CableDiagRpm.htm")
                cable_states = tuple(cs)
                cable_lengths = tuple(cl)
            except Exception as exc:
                LOG.debug("CableDiagRpm.htm unavailable on %s: %s", self.cfg.switch_host, exc)

            if need_sysinfo or not sysinfo:
                info_html = _read_limited(opener, f"{base}/SystemInfoRpm.htm", self.cfg.http_timeout_sec)
                mac = _parse_str_field(info_html, "macStr")
                fw = _parse_str_field(info_html, "firmwareStr")
                hw = _parse_str_field(info_html, "hardwareStr")
                desc = _parse_str_field(info_html, "descriStr")
                if mac or fw or hw:
                    sysinfo = {
                        "mac": mac,
                        "fw": fw,
                        "hw": hw or self.cfg.switch_name,
                        "desc": desc,
                    }
                    sysinfo_updated = True
                else:
                    LOG.warning("SystemInfoRpm.htm did not contain expected switch fields")
        finally:
            if logged_in:
                try:
                    _read_limited(opener, f"{base}/Logout.htm", min(3.0, self.cfg.http_timeout_sec))
                except Exception as exc:
                    LOG.warning("Switch logout failed: %s", exc)

        num_ports = self.cfg.num_ports or detected_ports or len(links)
        if num_ports <= 0 or num_ports > 64:
            raise ValueError(f"Invalid switch port count: {num_ports}")
        if len(states) < num_ports or len(links) < num_ports or len(pkts) < num_ports * 4:
            raise ValueError(
                f"Short switch arrays for {num_ports} ports: state={len(states)} link_status={len(links)} pkts={len(pkts)}"
            )
        for p in range(num_ports):
            if links[p] not in LINK_MAP:
                LOG.warning("Port %d reported unknown link_status=%d", p + 1, links[p])

        # Queue speed drops / link-down events for bounded out-of-band TDR so stats publish immediately.
        # Keep drops queued even during cooldown so a further drop is tested once cooldown expires.
        prev_links = self._snapshot.links if self._snapshot is not None else ()
        if self.cfg.auto_tdr_ports and prev_links:
            with self._state_lock:
                for port in sorted(self.cfg.auto_tdr_ports):
                    idx = port - 1
                    if idx >= num_ports or idx >= len(prev_links):
                        continue
                    prev_code = prev_links[idx]
                    cur_code = links[idx]
                    if prev_code not in LINK_MAP or cur_code not in LINK_MAP:
                        continue
                    _, prev_spd, _ = LINK_MAP[prev_code]
                    _, cur_spd, _ = LINK_MAP[cur_code]
                    if cur_spd < prev_spd:
                        # Preserve the earliest/highest pre-drop speed if already queued.
                        if port not in self._pending_tdr or prev_spd > self._pending_tdr[port]:
                            self._pending_tdr[port] = prev_spd
                        LOG.warning("Port %d regressed %d->%d Mbps; queued for one-shot TDR", port, prev_spd, cur_spd)

        # Invalidate cached TDR entries once the port recovers (returns to pre-drop speed,
        # or comes up at any speed after a cached link-down result) OR degrades further below
        # the speed at which the reading was taken, while keeping _last_tdr_ts.
        # Overlay remaining cached results only while the switch reports -1 (untested).
        with self._state_lock:
            for port in list(self._cached_cable):
                idx = port - 1
                if idx >= num_ports:
                    continue
                cur_code = links[idx]
                if cur_code not in LINK_MAP:
                    continue
                cur_spd = LINK_MAP[cur_code][1]
                _st, _dist, _ts, pre_drop_spd, tested_spd = self._cached_cable[port]
                if cur_spd >= pre_drop_spd or cur_spd < tested_spd or (tested_spd == 0 and cur_spd > 0):
                    del self._cached_cable[port]
            cached_snapshot = dict(self._cached_cable)
        if cached_snapshot:
            cs_list = list(cable_states[:num_ports]) if len(cable_states) >= num_ports else [-1] * num_ports
            cl_list = list(cable_lengths[:num_ports]) if len(cable_lengths) >= num_ports else [-1] * num_ports
            for port, (st_val, dist_val, _ts, pre_drop_spd, tested_spd) in cached_snapshot.items():
                idx = port - 1
                if idx >= num_ports or cs_list[idx] != -1:
                    continue
                cur_code = links[idx]
                if cur_code in LINK_MAP:
                    cur_spd = LINK_MAP[cur_code][1]
                    if tested_spd <= cur_spd < pre_drop_spd and not (tested_spd == 0 and cur_spd > 0):
                        cs_list[idx] = st_val
                        cl_list[idx] = dist_val
            cable_states = tuple(cs_list)
            cable_lengths = tuple(cl_list)

        return {
            "states": tuple(states[:num_ports]),
            "links": tuple(links[:num_ports]),
            "pkts": tuple(pkts[: num_ports * 4]),
            "cable_states": cable_states[:num_ports] if len(cable_states) >= num_ports else (),
            "cable_lengths": cable_lengths[:num_ports] if len(cable_lengths) >= num_ports else (),
            "num_ports": num_ports,
            "sysinfo": sysinfo,
            "sysinfo_updated": sysinfo_updated,
        }

    def _build_mib(
        self,
        sysinfo: dict[str, str],
        num_ports: int,
        states: tuple[int, ...],
        links: tuple[int, ...],
        pkts: tuple[int, ...],
    ) -> tuple[tuple[tuple[int, ...], ...], dict[tuple[int, ...], tuple[int, object]], frozenset[tuple[int, ...]]]:
        hw = sysinfo.get("hw") or self.cfg.switch_name
        fw = sysinfo.get("fw") or "unknown"
        mac_str = sysinfo.get("mac") or ""
        mac_b = _mac_bytes(mac_str)
        vendor_hw = hw if hw.lower().startswith("tp-link") else f"TP-Link {hw}"
        descr = f"{vendor_hw} (Firmware {fw})" if fw != "unknown" else vendor_hw
        sys_name = self.cfg.switch_name or sysinfo.get("desc") or hw

        entries: dict[tuple[int, ...], tuple[int, object]] = {
            # SNMPv2-MIB scalars
            (1, 3, 6, 1, 2, 1, 1, 1, 0): (TAG_OCTET, descr),
            (1, 3, 6, 1, 2, 1, 1, 2, 0): (TAG_OID, (1, 3, 6, 1, 4, 1, 11863)),
            SYS_UPTIME_OID: (TAG_TIMETICKS, 0),  # Patched dynamically per response
            (1, 3, 6, 1, 2, 1, 1, 4, 0): (TAG_OCTET, self.cfg.sys_contact),
            (1, 3, 6, 1, 2, 1, 1, 5, 0): (TAG_OCTET, sys_name),
            (1, 3, 6, 1, 2, 1, 1, 6, 0): (TAG_OCTET, self.cfg.sys_location),
            (1, 3, 6, 1, 2, 1, 1, 7, 0): (TAG_INT, 2),
            # IF-MIB::ifNumber
            (1, 3, 6, 1, 2, 1, 2, 1, 0): (TAG_INT, num_ports),
            # BRIDGE-MIB base
            (1, 3, 6, 1, 2, 1, 17, 1, 1, 0): (TAG_OCTET, mac_b),
            (1, 3, 6, 1, 2, 1, 17, 1, 2, 0): (TAG_INT, num_ports),
            (1, 3, 6, 1, 2, 1, 17, 1, 3, 0): (TAG_INT, 2),  # transparent-only
            # ENTITY-MIB chassis metadata
            (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 2, 1): (TAG_OCTET, vendor_hw),
            (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 4, 1): (TAG_INT, 0),  # entPhysicalContainedIn
            (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 5, 1): (TAG_INT, 3),  # chassis
            (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 7, 1): (TAG_OCTET, sys_name),  # entPhysicalName
            (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 9, 1): (TAG_OCTET, fw),
            (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 10, 1): (TAG_OCTET, fw),
            (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 12, 1): (TAG_OCTET, "TP-Link"),
            (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 13, 1): (TAG_OCTET, hw),
            (1, 3, 6, 1, 2, 1, 47, 1, 1, 1, 1, 16, 1): (TAG_INT, 2),  # false (not FRU)
        }

        for port in range(1, num_ports + 1):
            idx = port - 1
            pidx = idx * 4
            alias = self._port_name(port)
            up, spd, _ = LINK_MAP.get(links[idx], (0, 0, 0))
            admin_status = 1 if states[idx] else 2
            oper_status = 1 if up else 2
            tx_good, tx_bad, rx_good, rx_bad = pkts[pidx : pidx + 4]

            # IF-MIB::ifTable (stable ifDescr; omit ifInOctets/ifOutOctets since HTTP only reports packets)
            entries[(1, 3, 6, 1, 2, 1, 2, 2, 1, 1, port)] = (TAG_INT, port)
            entries[(1, 3, 6, 1, 2, 1, 2, 2, 1, 2, port)] = (TAG_OCTET, f"port{port}")
            entries[(1, 3, 6, 1, 2, 1, 2, 2, 1, 3, port)] = (TAG_INT, 6)
            entries[(1, 3, 6, 1, 2, 1, 2, 2, 1, 4, port)] = (TAG_INT, 1500)
            entries[(1, 3, 6, 1, 2, 1, 2, 2, 1, 5, port)] = (TAG_GAUGE32, spd * 1_000_000)
            if mac_b:
                entries[(1, 3, 6, 1, 2, 1, 2, 2, 1, 6, port)] = (TAG_OCTET, mac_b)
            entries[(1, 3, 6, 1, 2, 1, 2, 2, 1, 7, port)] = (TAG_INT, admin_status)
            entries[(1, 3, 6, 1, 2, 1, 2, 2, 1, 8, port)] = (TAG_INT, oper_status)
            entries[(1, 3, 6, 1, 2, 1, 2, 2, 1, 11, port)] = (TAG_COUNTER32, rx_good)
            entries[(1, 3, 6, 1, 2, 1, 2, 2, 1, 14, port)] = (TAG_COUNTER32, rx_bad)
            entries[(1, 3, 6, 1, 2, 1, 2, 2, 1, 17, port)] = (TAG_COUNTER32, tx_good)
            entries[(1, 3, 6, 1, 2, 1, 2, 2, 1, 20, port)] = (TAG_COUNTER32, tx_bad)

            # BRIDGE-MIB base port table
            entries[(1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 1, port)] = (TAG_INT, port)
            entries[(1, 3, 6, 1, 2, 1, 17, 1, 4, 1, 2, port)] = (TAG_INT, port)

            # IF-MIB::ifXTable
            entries[(1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 1, port)] = (TAG_OCTET, f"port{port}")
            entries[(1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 15, port)] = (TAG_GAUGE32, spd)
            entries[(1, 3, 6, 1, 2, 1, 31, 1, 1, 1, 18, port)] = (TAG_OCTET, alias)

        sorted_oids = tuple(sorted(entries))
        obj_prefixes = frozenset(oid[:-1] for oid in sorted_oids)
        return sorted_oids, entries, obj_prefixes

    def get_snapshot(self, allow_stale: bool = True, blocking: bool = True) -> Snapshot:
        """Return cached snapshot, refreshing at most once per TTL with backoff & stale fallback."""
        now = time.monotonic()
        snap = self._snapshot
        if snap is not None and (now - snap.ts_mono) < self.cfg.cache_ttl_sec:
            return snap

        if not blocking:
            if snap is not None and allow_stale and (now - snap.ts_mono) <= self.cfg.stale_max_age_sec:
                return snap
            raise RuntimeError("No fresh snapshot cached")

        # Opportunistic lock acquisition avoids racing with TDR worker startup when a valid snapshot exists.
        if allow_stale and snap is not None and (now - snap.ts_mono) <= self.cfg.stale_max_age_sec:
            if not self._lock.acquire(blocking=False):
                return snap
        elif not self._lock.acquire(blocking=True):
            raise RuntimeError("Lock acquisition failed")
        should_spawn_tdr = False
        try:
            now = time.monotonic()
            snap = self._snapshot
            if snap is not None and (now - snap.ts_mono) < self.cfg.cache_ttl_sec:
                return snap
            if self._last_err_ts > 0 and (now - self._last_err_ts) < self.cfg.retry_backoff_sec:
                if snap is not None and allow_stale and (now - snap.ts_mono) <= self.cfg.stale_max_age_sec:
                    return snap
                raise RuntimeError(self._last_err_msg or "Switch scrape in backoff")

            need_sysinfo = snap is None or not snap.sysinfo or (now - snap.sysinfo_ts_mono) >= self.cfg.sysinfo_ttl_sec
            t0 = time.monotonic()
            try:
                raw = self._fetch_switch(snap.sysinfo if snap else None, need_sysinfo)
                dur = time.monotonic() - t0
                sorted_oids, entries, prefixes = self._build_mib(
                    raw["sysinfo"], raw["num_ports"], raw["states"], raw["links"], raw["pkts"]
                )
                now_done = time.monotonic()
                now_wall = time.time()
                sysinfo_ts = now_done if raw["sysinfo_updated"] else (snap.sysinfo_ts_mono if snap else 0.0)
                new_snap = Snapshot(
                    ts_mono=now_done,
                    ts_wall=now_wall,
                    sysinfo_ts_mono=sysinfo_ts,
                    sysinfo=raw["sysinfo"],
                    num_ports=raw["num_ports"],
                    states=raw["states"],
                    links=raw["links"],
                    pkts=raw["pkts"],
                    sorted_oids=sorted_oids,
                    entries=entries,
                    obj_prefixes=prefixes,
                    cable_states=raw.get("cable_states", ()),
                    cable_lengths=raw.get("cable_lengths", ()),
                )
                self._snapshot = new_snap
                self._last_duration_sec = dur
                self._last_ok_wall = now_wall
                self._last_err_ts = 0.0
                self._last_err_msg = ""
                with self._state_lock:
                    has_ready_tdr = any(
                        (now_done - self._last_tdr_mono.get(p, -1e9)) >= self.cfg.auto_tdr_cooldown_sec
                        and now_done >= self._pending_tdr_retry_after.get(p, -1e9)
                        for p in self._pending_tdr
                    )
                    if has_ready_tdr and not self._tdr_running:
                        self._tdr_running = True
                        should_spawn_tdr = True
                return new_snap
            except Exception as exc:
                self._last_duration_sec = time.monotonic() - t0
                self._scrape_errors += 1
                self._last_err_ts = time.monotonic()
                self._last_err_msg = str(exc)
                LOG.warning("Switch scrape failed for %s: %s", self.cfg.switch_host, exc)
                if snap is not None and allow_stale and (time.monotonic() - snap.ts_mono) <= self.cfg.stale_max_age_sec:
                    return snap
                raise
        finally:
            self._lock.release()
            if should_spawn_tdr:
                try:
                    threading.Thread(target=self._run_pending_tdr_worker, daemon=True).start()
                except Exception as exc:
                    with self._state_lock:
                        self._tdr_running = False
                    LOG.warning("Failed to start auto-TDR worker thread: %s", exc)

    def _run_pending_tdr_worker(self) -> None:
        try:
            self.run_pending_tdr(max_items=1)
        finally:
            with self._state_lock:
                self._tdr_running = False

    def _execute_tdr_port(self, port: int, pre_drop_spd: int, tested_spd: int) -> str:
        """Run one-shot TDR. Returns 'ok', 'pre_request_error', or 'post_request_error'."""
        cj = http.cookiejar.CookieJar()
        opener = urllib.request.build_opener(
            urllib.request.HTTPCookieProcessor(cj),
            _NoRedirectHandler(),
        )
        base = f"http://{self.cfg.switch_host}"
        login_data = urllib.parse.urlencode(
            {"username": self.cfg.switch_user, "password": self.cfg.switch_pass, "logon": "Login"}
        ).encode("utf-8")
        logged_in = False
        tdr_sent = False
        idx = port - 1
        try:
            _read_limited(
                opener,
                urllib.request.Request(f"{base}/logon.cgi", data=login_data),
                self.cfg.http_timeout_sec,
            )
            logged_in = True
            tdr_sent = True
            tdr_html = _read_limited(
                opener,
                f"{base}/cable_diag_get.cgi?chk_{port}={port}&Apply=Apply",
                max(15.0, self.cfg.http_timeout_sec),
            )
            tcs = _parse_signed_int_array_eq(tdr_html, "cablestate", "cable_diag_get.cgi")
            tcl = _parse_signed_int_array_eq(tdr_html, "cablelength", "cable_diag_get.cgi")
            if idx < len(tcs) and idx < len(tcl):
                ts_wall = time.time()
                with self._state_lock:
                    self._cached_cable[port] = (tcs[idx], tcl[idx], ts_wall, pre_drop_spd, tested_spd)
                    self._last_tdr_ts[port] = ts_wall
                snap = self._snapshot
                if snap is not None and idx < snap.num_ports:
                    cur_code = snap.links[idx]
                    if cur_code in LINK_MAP:
                        cur_spd = LINK_MAP[cur_code][1]
                        if tested_spd <= cur_spd < pre_drop_spd and not (tested_spd == 0 and cur_spd > 0):
                            cs_list = list(snap.cable_states[: snap.num_ports]) if len(snap.cable_states) >= snap.num_ports else [-1] * snap.num_ports
                            cl_list = list(snap.cable_lengths[: snap.num_ports]) if len(snap.cable_lengths) >= snap.num_ports else [-1] * snap.num_ports
                            cs_list[idx] = tcs[idx]
                            cl_list[idx] = tcl[idx]
                            self._snapshot = replace(snap, cable_states=tuple(cs_list), cable_lengths=tuple(cl_list))
                LOG.warning("Port %d TDR result: state=%d distance=%dm", port, tcs[idx], tcl[idx])
                return "ok"
            return "post_request_error"
        except Exception as exc:
            LOG.warning("Port %d auto-TDR failed (%s): %s", port, "post-request" if tdr_sent else "pre-request", exc)
            return "post_request_error" if tdr_sent else "pre_request_error"
        finally:
            if logged_in:
                try:
                    _read_limited(opener, f"{base}/Logout.htm", min(3.0, self.cfg.http_timeout_sec))
                except Exception as exc:
                    LOG.warning("Switch logout failed: %s", exc)

    def run_pending_tdr(self, max_items: int = 1) -> int:
        """Process up to max_items queued auto-TDR ports under the single-session lock."""
        if max_items <= 0:
            return 0
        if not self._lock.acquire(blocking=False):
            return 0
        processed = 0
        max_pre_req_attempts = 3
        retry_delay_sec = 60.0
        try:
            while processed < max_items:
                now_mono = time.monotonic()
                snap = self._snapshot
                selected: tuple[int, int, int] | None = None
                with self._state_lock:
                    if not self._pending_tdr:
                        break
                    for port, pre_drop_spd in list(self._pending_tdr.items()):
                        # Discard job if port recovered (or link code is unknown) before recording cooldown.
                        idx = port - 1
                        if snap is None or idx >= len(snap.links):
                            del self._pending_tdr[port]
                            self._pending_tdr_attempts.pop(port, None)
                            self._pending_tdr_retry_after.pop(port, None)
                            continue
                        cur_code = snap.links[idx]
                        if cur_code not in LINK_MAP:
                            del self._pending_tdr[port]
                            self._pending_tdr_attempts.pop(port, None)
                            self._pending_tdr_retry_after.pop(port, None)
                            continue
                        cur_spd = LINK_MAP[cur_code][1]
                        if cur_spd >= pre_drop_spd:
                            del self._pending_tdr[port]
                            self._pending_tdr_attempts.pop(port, None)
                            self._pending_tdr_retry_after.pop(port, None)
                            continue
                        # Leave cooling-down or retry-backed-off jobs queued and move on to other ready ports.
                        if (now_mono - self._last_tdr_mono.get(port, -1e9)) < self.cfg.auto_tdr_cooldown_sec:
                            continue
                        if now_mono < self._pending_tdr_retry_after.get(port, -1e9):
                            continue
                        del self._pending_tdr[port]
                        selected = (port, pre_drop_spd, cur_spd)
                        break
                if selected is None:
                    break
                port, pre_drop_spd, cur_spd = selected
                status = self._execute_tdr_port(port, pre_drop_spd, cur_spd)
                done_mono = time.monotonic()
                with self._state_lock:
                    if status == "pre_request_error":
                        attempts = self._pending_tdr_attempts.get(port, 0) + 1
                        if attempts < max_pre_req_attempts:
                            self._pending_tdr_attempts[port] = attempts
                            self._pending_tdr_retry_after[port] = done_mono + retry_delay_sec
                            if port not in self._pending_tdr or pre_drop_spd > self._pending_tdr[port]:
                                self._pending_tdr[port] = pre_drop_spd
                        else:
                            # Exhausted bounded pre-request retries; charge full cooldown.
                            self._pending_tdr_attempts.pop(port, None)
                            self._pending_tdr_retry_after.pop(port, None)
                            self._last_tdr_mono[port] = done_mono
                    else:
                        # On 'ok' or 'post_request_error' (request may already have run), charge full cooldown.
                        self._pending_tdr_attempts.pop(port, None)
                        self._pending_tdr_retry_after.pop(port, None)
                        self._last_tdr_mono[port] = done_mono
                processed += 1
            return processed
        finally:
            self._lock.release()

    def current_uptime_cs(self) -> int:
        return int((time.monotonic() - self.start_mono) * 100) & 0xFFFFFFFF

    def format_prometheus(self) -> str:
        p = self.cfg.metric_prefix
        host_lbl = _escape_prom_label(self.cfg.switch_host)
        try:
            snap = self.get_snapshot(allow_stale=True, blocking=True)
            is_fresh = (time.monotonic() - snap.ts_mono) <= self.cfg.cache_ttl_sec * 2 or self._last_err_ts == 0
            up_val = 1 if is_fresh else 0
        except Exception:
            snap = None
            up_val = 0

        age = (time.monotonic() - snap.ts_mono) if snap is not None else -1.0
        lines = [
            f"# TYPE {p}_up gauge",
            f'{p}_up{{host="{host_lbl}"}} {up_val}',
            f"# TYPE {p}_scrape_duration_seconds gauge",
            f'{p}_scrape_duration_seconds{{host="{host_lbl}"}} {self._last_duration_sec:.6f}',
            f"# TYPE {p}_scrape_errors_total counter",
            f'{p}_scrape_errors_total{{host="{host_lbl}"}} {self._scrape_errors}',
            f"# TYPE {p}_last_success_timestamp_seconds gauge",
            f'{p}_last_success_timestamp_seconds{{host="{host_lbl}"}} {self._last_ok_wall:.3f}',
            f"# TYPE {p}_cache_age_seconds gauge",
            f'{p}_cache_age_seconds{{host="{host_lbl}"}} {max(age, 0.0):.3f}',
        ]
        if snap is None:
            return "\n".join(lines) + "\n"

        lines.extend(
            [
                f"# TYPE {p}_port_enabled gauge",
                f"# TYPE {p}_port_link_up gauge",
                f"# TYPE {p}_port_link_speed_mbps gauge",
                f"# TYPE {p}_port_duplex_full gauge",
                f"# TYPE {p}_port_tx_good_packets_total counter",
                f"# TYPE {p}_port_tx_bad_packets_total counter",
                f"# TYPE {p}_port_rx_good_packets_total counter",
                f"# TYPE {p}_port_rx_bad_packets_total counter",
            ]
        )
        for port in range(1, snap.num_ports + 1):
            idx = port - 1
            pidx = idx * 4
            dev_lbl = _escape_prom_label(self._port_name(port))
            lbl = f'host="{host_lbl}",port="{port}",device="{dev_lbl}"'
            enabled = 1 if snap.states[idx] else 0
            link_up, spd, full = LINK_MAP.get(snap.links[idx], (0, 0, 0))
            lines.append(f"{p}_port_enabled{{{lbl}}} {enabled}")
            lines.append(f"{p}_port_link_up{{{lbl}}} {link_up}")
            lines.append(f"{p}_port_link_speed_mbps{{{lbl}}} {spd}")
            lines.append(f"{p}_port_duplex_full{{{lbl}}} {full}")
            lines.append(f"{p}_port_tx_good_packets_total{{{lbl}}} {snap.pkts[pidx]}")
            lines.append(f"{p}_port_tx_bad_packets_total{{{lbl}}} {snap.pkts[pidx + 1]}")
            lines.append(f"{p}_port_rx_good_packets_total{{{lbl}}} {snap.pkts[pidx + 2]}")
            lines.append(f"{p}_port_rx_bad_packets_total{{{lbl}}} {snap.pkts[pidx + 3]}")
        if len(snap.cable_states) >= snap.num_ports and len(snap.cable_lengths) >= snap.num_ports:
            lines.append(f"# HELP {p}_port_cable_state Last passive TDR result (-1=untested,0=no_cable,1=normal,2=open,3=short,4=open_short,5=cross)")
            lines.append(f"# TYPE {p}_port_cable_state gauge")
            lines.append(f"# HELP {p}_port_cable_distance_m Last passive TDR fault/cable distance in meters (-1=untested)")
            lines.append(f"# TYPE {p}_port_cable_distance_m gauge")
            for port in range(1, snap.num_ports + 1):
                idx = port - 1
                dev_lbl = _escape_prom_label(self._port_name(port))
                lbl = f'host="{host_lbl}",port="{port}",device="{dev_lbl}"'
                lines.append(f"{p}_port_cable_state{{{lbl}}} {snap.cable_states[idx]}")
                lines.append(f"{p}_port_cable_distance_m{{{lbl}}} {snap.cable_lengths[idx]}")
        with self._state_lock:
            ts_map = dict(self._last_tdr_ts)
            for port, entry in self._cached_cable.items():
                ts_map.setdefault(port, entry[2])
            cached_ts_items = sorted(ts_map.items())
        if cached_ts_items:
            lines.append(f"# HELP {p}_port_cable_last_auto_tdr_timestamp_seconds Unix time of last auto-TDR triggered by link speed regression or link-down")
            lines.append(f"# TYPE {p}_port_cable_last_auto_tdr_timestamp_seconds gauge")
            for port, ts_wall in cached_ts_items:
                dev_lbl = _escape_prom_label(self._port_name(port))
                lbl = f'host="{host_lbl}",port="{port}",device="{dev_lbl}"'
                lines.append(f"{p}_port_cable_last_auto_tdr_timestamp_seconds{{{lbl}}} {ts_wall:.3f}")
        return "\n".join(lines) + "\n"


# --- Strict ASN.1 BER / SNMPv2c engine (stdlib only) ---


def _ber_len(n: int) -> bytes:
    if n < 0:
        raise ValueError(f"Negative BER length: {n}")
    if n < 0x80:
        return bytes([n])
    out = []
    while n:
        out.append(n & 0xFF)
        n >>= 8
    return bytes([0x80 | len(out)] + out[::-1])


def _tlv(tag: int, payload: bytes) -> bytes:
    return bytes([tag]) + _ber_len(len(payload)) + payload


def _enc_int(val: int, tag: int = TAG_INT) -> bytes:
    if tag == TAG_GAUGE32:
        val = max(0, min(val, 0xFFFFFFFF))
        if val == 0:
            return _tlv(tag, b"\x00")
        b = val.to_bytes((val.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return _tlv(tag, b)
    if tag in (TAG_COUNTER32, TAG_TIMETICKS):
        val &= 0xFFFFFFFF
        if val == 0:
            return _tlv(tag, b"\x00")
        b = val.to_bytes((val.bit_length() + 7) // 8, "big")
        if b[0] & 0x80:
            b = b"\x00" + b
        return _tlv(tag, b)
    if val == 0:
        return _tlv(tag, b"\x00")
    size = ((val + 1 if val < 0 else val).bit_length() + 8) // 8
    return _tlv(tag, val.to_bytes(size, "big", signed=True))


def _enc_vlq(arc: int) -> bytes:
    if arc < 0:
        raise ValueError(f"Negative OID arc: {arc}")
    if arc < 0x80:
        return bytes([arc])
    parts = [arc & 0x7F]
    arc >>= 7
    while arc:
        parts.append(0x80 | (arc & 0x7F))
        arc >>= 7
    return bytes(reversed(parts))


def _enc_oid(oid: tuple[int, ...]) -> bytes:
    if len(oid) < 2:
        raise ValueError(f"OID must have at least 2 arcs: {oid}")
    if oid[0] not in (0, 1, 2):
        raise ValueError(f"Invalid first OID arc: {oid[0]}")
    if oid[0] in (0, 1) and oid[1] >= 40:
        raise ValueError(f"Invalid second OID arc {oid[1]} for root {oid[0]}")
    out = bytearray(_enc_vlq(40 * oid[0] + oid[1]))
    for arc in oid[2:]:
        out.extend(_enc_vlq(arc))
    return _tlv(TAG_OID, bytes(out))


def _enc_val(tag: int, val: object) -> bytes:
    if tag == TAG_NULL or tag in (ERR_NO_SUCH_OBJ, ERR_NO_SUCH_INST, ERR_END_OF_MIB):
        return _tlv(tag, b"")
    if tag == TAG_OCTET:
        b = val if isinstance(val, (bytes, bytearray)) else str(val).encode("utf-8")
        return _tlv(TAG_OCTET, bytes(b))
    if tag == TAG_OID:
        return _enc_oid(val)  # type: ignore[arg-type]
    return _enc_int(int(val), tag)  # type: ignore[arg-type]


def _dec_len(buf: bytes, pos: int) -> tuple[int, int]:
    if pos >= len(buf):
        raise ValueError("Truncated BER length")
    first = buf[pos]
    pos += 1
    if not (first & 0x80):
        return first, pos
    if first == 0x80 or first == 0xFF:
        raise ValueError(f"Invalid BER length indicator: {hex(first)}")
    nbytes = first & 0x7F
    if nbytes > 4 or pos + nbytes > len(buf):
        raise ValueError("Truncated or oversized BER length")
    return int.from_bytes(buf[pos : pos + nbytes], "big"), pos + nbytes


def _dec_tlv(buf: bytes, pos: int) -> tuple[int, bytes, int]:
    if pos >= len(buf):
        raise ValueError("Truncated BER TLV tag")
    tag = buf[pos]
    length, pos = _dec_len(buf, pos + 1)
    end = pos + length
    if end > len(buf):
        raise ValueError("Truncated BER TLV payload")
    return tag, buf[pos:end], end


def _dec_oid(raw: bytes) -> tuple[int, ...]:
    if not raw:
        raise ValueError("Empty OID")
    subids: list[int] = []
    val = 0
    in_arc = False
    for b in raw:
        if not in_arc and b == 0x80:
            raise ValueError("Non-minimal OID subidentifier encoding")
        in_arc = True
        val = (val << 7) | (b & 0x7F)
        if not (b & 0x80):
            subids.append(val)
            val = 0
            in_arc = False
    if in_arc:
        raise ValueError("Incomplete trailing OID subidentifier")
    first = subids[0]
    if first < 40:
        head = (0, first)
    elif first < 80:
        head = (1, first - 40)
    else:
        head = (2, first - 80)
    return head + tuple(subids[1:])


def _encode_response(
    community: bytes,
    req_id: int,
    err_stat: int,
    err_idx: int,
    vbs: list[tuple[tuple[int, ...], int, object]],
) -> bytes:
    vb_bytes = b"".join(_tlv(TAG_SEQ, _enc_oid(oid) + _enc_val(vtag, val)) for oid, vtag, val in vbs)
    resp_pdu = _tlv(
        PDU_RESPONSE,
        _enc_int(req_id) + _enc_int(err_stat) + _enc_int(err_idx) + _tlv(TAG_SEQ, vb_bytes),
    )
    return _tlv(TAG_SEQ, _enc_int(1) + _tlv(TAG_OCTET, community) + resp_pdu)


def _lookup_entry(snap: Snapshot, uptime_cs: int, oid: tuple[int, ...]) -> tuple[int, object]:
    if oid == SYS_UPTIME_OID:
        return (TAG_TIMETICKS, uptime_cs)
    return snap.entries[oid]


def handle_snmp_packet(packet: bytes, collector: SwitchCollector) -> bytes | None:
    """Decode one SNMPv2c request PDU and return BER-encoded GetResponse packet."""
    cfg = collector.cfg
    tag, msg, end_msg = _dec_tlv(packet, 0)
    if tag != TAG_SEQ or end_msg != len(packet):
        raise ValueError("Invalid SNMP message envelope")

    t_ver, v_raw, pos = _dec_tlv(msg, 0)
    if t_ver != TAG_INT or not v_raw:
        raise ValueError("Invalid SNMP version field")
    version = int.from_bytes(v_raw, "big", signed=True)
    if version != 1:  # SNMPv2c only
        return None

    t_com, community, pos = _dec_tlv(msg, pos)
    if t_com != TAG_OCTET:
        raise ValueError("Invalid SNMP community field")
    if not cfg.allow_any_community and not hmac.compare_digest(community, cfg.snmp_community):
        LOG.debug("SNMP rejected unauthorized community")
        return None

    pdu_tag, pdu_body, end_pdu = _dec_tlv(msg, pos)
    if end_pdu != len(msg) or pdu_tag not in (PDU_GET, PDU_GETNEXT, PDU_GETBULK):
        return None

    t_rid, req_id_raw, pos = _dec_tlv(pdu_body, 0)
    if t_rid != TAG_INT:
        raise ValueError("Invalid SNMP request-id")
    req_id = int.from_bytes(req_id_raw, "big", signed=True)

    t_es, err_stat_raw, pos = _dec_tlv(pdu_body, pos)
    t_ei, err_idx_raw, pos = _dec_tlv(pdu_body, pos)
    if t_es != TAG_INT or t_ei != TAG_INT:
        raise ValueError("Invalid SNMP error-status/error-index")
    non_rep = int.from_bytes(err_stat_raw, "big", signed=True)
    max_rep = int.from_bytes(err_idx_raw, "big", signed=True)

    t_vbl, vbl_raw, end_vbl = _dec_tlv(pdu_body, pos)
    if t_vbl != TAG_SEQ or end_vbl != len(pdu_body):
        raise ValueError("Invalid SNMP varbind list")

    req_oids: list[tuple[int, ...]] = []
    vpos = 0
    while vpos < len(vbl_raw):
        t_vb, vb, vpos = _dec_tlv(vbl_raw, vpos)
        if t_vb != TAG_SEQ:
            raise ValueError("Invalid SNMP varbind entry")
        t_oid, oid_raw, op = _dec_tlv(vb, 0)
        if t_oid != TAG_OID:
            raise ValueError("Invalid SNMP varbind OID")
        _, _, op = _dec_tlv(vb, op)  # Require exactly 2 elements (OID, value)
        if op != len(vb):
            raise ValueError("Trailing bytes in SNMP varbind")
        req_oids.append(_dec_oid(oid_raw))

    if len(req_oids) > cfg.max_varbinds and pdu_tag in (PDU_GET, PDU_GETNEXT):
        return _encode_response(community, req_id, SNMP_ERR_TOO_BIG, 0, [])

    try:
        # Never block UDP loop on switch HTTP I/O if a stale snapshot is available
        snap = collector.get_snapshot(allow_stale=True, blocking=False)
    except Exception:
        return _encode_response(community, req_id, SNMP_ERR_GEN_ERR, 0, [])

    uptime_cs = collector.current_uptime_cs()
    sorted_oids = snap.sorted_oids
    out_vbs: list[tuple[tuple[int, ...], int, object]] = []

    if pdu_tag == PDU_GET:
        for oid in req_oids:
            if oid in snap.entries:
                out_vbs.append((oid, *_lookup_entry(snap, uptime_cs, oid)))
            elif oid[:-1] in snap.obj_prefixes:
                out_vbs.append((oid, ERR_NO_SUCH_INST, None))
            else:
                out_vbs.append((oid, ERR_NO_SUCH_OBJ, None))
        resp = _encode_response(community, req_id, SNMP_ERR_NO_ERROR, 0, out_vbs)
        if len(resp) > cfg.max_response_bytes:
            return _encode_response(community, req_id, SNMP_ERR_TOO_BIG, 0, [])
        return resp

    if pdu_tag == PDU_GETNEXT:
        for oid in req_oids:
            i = bisect_right(sorted_oids, oid)
            if i < len(sorted_oids):
                noid = sorted_oids[i]
                out_vbs.append((noid, *_lookup_entry(snap, uptime_cs, noid)))
            else:
                out_vbs.append((oid, ERR_END_OF_MIB, None))
        resp = _encode_response(community, req_id, SNMP_ERR_NO_ERROR, 0, out_vbs)
        if len(resp) > cfg.max_response_bytes:
            return _encode_response(community, req_id, SNMP_ERR_TOO_BIG, 0, [])
        return resp

    # PDU_GETBULK (RFC 3416 §4.2.3)
    n = max(0, min(non_rep, len(req_oids), cfg.max_varbinds))
    r = max(0, min(max_rep, cfg.max_varbinds))
    for oid in req_oids[:n]:
        if len(out_vbs) >= cfg.max_varbinds:
            break
        i = bisect_right(sorted_oids, oid)
        if i < len(sorted_oids):
            noid = sorted_oids[i]
            out_vbs.append((noid, *_lookup_entry(snap, uptime_cs, noid)))
        else:
            out_vbs.append((oid, ERR_END_OF_MIB, None))

    cursors: list[tuple[int, ...] | None] = list(req_oids[n : cfg.max_varbinds])
    for _ in range(r):
        if not cursors or len(out_vbs) + len(cursors) > cfg.max_varbinds:
            break
        row: list[tuple[tuple[int, ...], int, object]] = []
        next_cursors: list[tuple[int, ...] | None] = []
        for oid in cursors:
            if oid is None:
                row.append((req_oids[n + len(next_cursors)], ERR_END_OF_MIB, None))
                next_cursors.append(None)
                continue
            i = bisect_right(sorted_oids, oid)
            if i < len(sorted_oids):
                noid = sorted_oids[i]
                row.append((noid, *_lookup_entry(snap, uptime_cs, noid)))
                next_cursors.append(noid)
            else:
                row.append((oid, ERR_END_OF_MIB, None))
                next_cursors.append(None)
        candidate = _encode_response(community, req_id, SNMP_ERR_NO_ERROR, 0, out_vbs + row)
        if len(candidate) > cfg.max_response_bytes:
            break
        out_vbs.extend(row)
        if all(c is None for c in next_cursors):
            break
        cursors = next_cursors

    resp = _encode_response(community, req_id, SNMP_ERR_NO_ERROR, 0, out_vbs)
    if len(resp) > cfg.max_response_bytes:
        return _encode_response(community, req_id, SNMP_ERR_TOO_BIG, 0, [])
    return resp


def _bg_poller(collector: SwitchCollector, stop_event: threading.Event) -> None:
    interval = max(1.0, collector.cfg.cache_ttl_sec)
    while not stop_event.is_set():
        try:
            collector.get_snapshot(allow_stale=True, blocking=True)
        except Exception:
            pass
        stop_event.wait(interval)


def _serve_snmp(sock: socket.socket, collector: SwitchCollector, stop_event: threading.Event) -> None:
    sock.settimeout(1.0)
    while not stop_event.is_set():
        try:
            pkt, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        except OSError as exc:
            if not stop_event.is_set():
                LOG.warning("SNMP recv error: %s", exc)
            continue
        try:
            resp = handle_snmp_packet(pkt, collector)
            if resp:
                sock.sendto(resp, addr)
        except Exception as exc:
            LOG.debug("Malformed SNMP packet from %s: %s", addr, exc)


def make_http_server(collector: SwitchCollector) -> ThreadingHTTPServer:
    class Handler(BaseHTTPRequestHandler):
        timeout = 5

        def do_GET(self):
            path = urllib.parse.urlsplit(self.path).path
            if path == "/healthz":
                body = b"ok\n"
                status = 200
                ctype = "text/plain; charset=utf-8"
            elif path == "/metrics":
                body = collector.format_prometheus().encode("utf-8")
                status = 200
                ctype = "text/plain; version=0.0.4; charset=utf-8"
            else:
                body = b"not found\n"
                status = 404
                ctype = "text/plain; charset=utf-8"
            try:
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            except (BrokenPipeError, ConnectionResetError):
                pass

        def log_message(self, format, *args):
            LOG.debug("HTTP %s", format % args)

    srv = ThreadingHTTPServer((collector.cfg.http_bind, collector.cfg.http_port), Handler)
    srv.daemon_threads = True
    return srv


def main() -> None:
    logging.basicConfig(
        level=os.environ.get("LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )
    cfg = Config.from_env()
    collector = SwitchCollector(cfg)
    stop_event = threading.Event()

    # Bind SNMP before spawning threads so bind errors fail loudly on startup.
    snmp_sock: socket.socket | None = None
    if cfg.snmp_port > 0:
        snmp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        snmp_sock.bind((cfg.snmp_bind, cfg.snmp_port))
        LOG.info("SNMPv2c responder bound on %s:%d", cfg.snmp_bind, cfg.snmp_port)

    srv = make_http_server(collector)
    LOG.info("Prometheus exporter bound on %s:%d", cfg.http_bind, cfg.http_port)

    def _handle_stop(signum, _frame):
        LOG.info("Received signal %d, shutting down", signum)
        stop_event.set()
        threading.Thread(target=srv.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    # Warm snapshot & start background refresh loop so SNMP never blocks on HTTP.
    threading.Thread(target=_bg_poller, args=(collector, stop_event), daemon=True).start()
    if snmp_sock is not None:
        threading.Thread(target=_serve_snmp, args=(snmp_sock, collector, stop_event), daemon=True).start()

    try:
        srv.serve_forever()
    finally:
        stop_event.set()
        if snmp_sock is not None:
            snmp_sock.close()
        srv.server_close()


if __name__ == "__main__":
    main()
