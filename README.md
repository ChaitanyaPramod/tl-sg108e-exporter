# tl-sg108e-exporter (Prometheus + SNMPv2c Bridge)

Zero-dependency Python 3.12+ exporter that scrapes **TP-Link Easy Smart** switches (e.g., `TL-SG105E`, `TL-SG108E`, `TL-SG108PE`, `TL-SG1016DE`) over their single-session HTTP web UI and serves:

- **Prometheus `/metrics`** (port `9108/tcp`, plus `/healthz`)
- **Read-only SNMPv2c responder** (port `1161/udp`, optional `SNMP_PORT=0` to disable)

Both interfaces share a single atomic TTL-cached snapshot refreshed by a background thread, so SNMP walks (`snmpwalk`/`snmpbulkwalk`, NetPulse, LibreNMS, Zabbix, Checkmk) never hammer the switch's single admin session or block UDP replies on HTTP timeouts.

## Security Notes

- TP-Link Easy Smart switches only offer **plaintext HTTP** management. Isolate the switch on a dedicated management VLAN.
- Do **not** expose UDP `1161` to untrusted networks or use `public` on a reachable interface (SNMPv2c over UDP can amplify traffic; this responder enforces `MAX_RESPONSE_BYTES=1472`, `MAX_VARBINDS=64`, and RFC 3416 `tooBig`).
- `SNMP_COMMUNITY` must be explicitly configured (non-empty) when `SNMP_PORT > 0`.

## Supported SNMPv2c MIBs

- **`SNMPv2-MIB`**: `sysDescr`, `sysObjectID` (`1.3.6.1.4.1.11863`), `sysUpTime`, `sysContact`, `sysName`, `sysLocation`, `sysServices`
- **`IF-MIB`**: `ifNumber`, `ifTable` (`ifIndex`, stable `ifDescr`, `ifType`, `ifMtu`, clamped `ifSpeed`, `ifPhysAddress`, `ifAdminStatus`, `ifOperStatus`, `ifInUcastPkts`*, `ifInErrors`, `ifOutUcastPkts`*, `ifOutErrors`), `ifXTable` (`ifName`, `ifHighSpeed`, `ifAlias`)
- **`BRIDGE-MIB`**: `dot1dBaseBridgeAddress`, `dot1dBaseNumPorts`, `dot1dBaseType`, `dot1dBasePort`, `dot1dBasePortIfIndex`
- **`ENTITY-MIB`**: chassis `entPhysicalDescr`, `entPhysicalContainedIn`, `entPhysicalClass`, `entPhysicalName`, `entPhysicalFirmwareRev`, `entPhysicalSoftwareRev`, `entPhysicalMfgName`, `entPhysicalModelName`, `entPhysicalIsFRU`

*\*TP-Link Easy Smart HTTP exposes total good/bad packet counts only (no octet counters), so `ifInOctets`/`ifOutOctets` are intentionally omitted instead of reporting misleading zeros, and `ifInUcastPkts`/`ifOutUcastPkts` carry total good packets.*

## Quick Start

```sh
cp .env.example .env
# Edit .env with switch IP/credentials and a non-default SNMP_COMMUNITY
docker compose -f compose.example.yml up -d --build
```

Run unit tests locally (stdlib only):

```sh
python3 -m unittest -v test_exporter.py
```

## Prometheus Metrics

Prefix defaults to `tl_sg108e` (override with `METRIC_PREFIX`):

- `*_up`, `*_scrape_duration_seconds`, `*_scrape_errors_total`, `*_last_success_timestamp_seconds`, `*_cache_age_seconds`
- `*_port_enabled`, `*_port_link_up`, `*_port_link_speed_mbps`, `*_port_duplex_full`
- `*_port_tx_good_packets_total`, `*_port_tx_bad_packets_total`, `*_port_rx_good_packets_total`, `*_port_rx_bad_packets_total`
