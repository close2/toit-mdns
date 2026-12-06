# Hardware End-to-End Tests

These scripts target real ESP32 hardware (via Jaguar) and a PC on the same
Wi-Fi LAN. They are excluded from CTest (`make test`) because they require
physical devices and network access.

## Existing diagnostic scripts

- `esp32-broadcast-test.toit` / `esp32-receive-multicast-test.toit`: Raw UDP
  multicast send/receive sanity checks.
- `esp32-mcast-ping.toit` / `esp32-send-proxy.toit` / `esp32-send-to-pc.toit` /
  `pc-send-multicast-test.toit`: Host-to-ESP32 multicast round-trip helpers.
- `esp32-mdns-device-a.toit` / `esp32-mdns-device-b.toit`: Two-device discovery
  smoke test.

## ESP32 verification batch (H1–H11)

Scripts output `PASS:` / `FAIL:` lines captured via `jag monitor`:

- **Shared helper**: `hw-common.toit` (`HwRunner`, `HwSync` using multicast discovery followed by unicast UDP barriers).
- **H1–H4 (`h1-h4-suite-a.toit` / `h1-h4-suite-b.toit`)**: Probe, announce, browse, binary/UTF-8 TXT & SRV lookup (`H1`), hostname conflict tiebreak & restart stability (`H2`), service conflict & 1 s tiebreak deferral (`H3`), and mutual discovery + TXT-only update without re-probing (`H4`).
- **H5, H6, H10, H11 (`h5-h6-h10-h11-a.toit` / `h5-h6-h10-h11-b.toit`)**: Android NSD AD-bit queries & foreign AAAA ignore (`H5`), heap/cache-fill/40-window NSEC/pointer-loop flood stability (`H6`), multi-packet MTU splitting (`H10`), and shared-answer delay + `NSEC` additionals (`H11`).
- **H7 & H9 (`h7-h9-provider.toit` + `pc-h9-check.py`)**: Repeated open/close cycles & simulated socket-drop recovery (`H7`), plus routed off-link `--local-prefix-length=24` rejection and legacy unicast rate limiting (`H9`).
- **H8 (`h8-c1.toit`, `h8-c2.toit`, `h8-observer-b.toit`)**: Installed `mdns` service container (`examples/provider.toit`) shared across containers (`jag container install`), `PERMISSION_DENIED` on foreign services, per-client quota (`8`), `unregister-service`, and `TTL=0` goodbye emission on `jag container uninstall`.
