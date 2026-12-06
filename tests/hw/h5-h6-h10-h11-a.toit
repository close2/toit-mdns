/**
ESP32 Device A suite covering H10, H5, H11, and H6.

Companion to `h5-h6-h10-h11-b.toit` running concurrently on Device B.
*/

import system
import net.modules.dns
import mdns.client show Client
import mdns.service show MdnsServiceProvider
import .hw-common

main:
  print "=== ESP32 A: H5/H6/H10/H11 suite starting ==="
  runner := HwRunner
  sync := HwSync
  try:
    run-suite_ sync runner
  finally:
    sync.close
    runner.summary "H5-H6-H10-H11-A"

run-suite_ sync/HwSync runner/HwRunner -> none:
  // Wait for B to attach its raw sniffer before registering services (H10).
  sync.barrier "h10-sniff-ready" "a" "b"

  provider := MdnsServiceProvider
  client := Client --hostname="hw-wire.local" --service=(provider.connect-locally)
  try:
    pad := "x" * 190
    // Register all 6 large-TXT services synchronously so they announce together.
    6.repeat: | i |
      idx := i + 1
      client.register-service "_hwmtu._tcp" (8000 + idx)
          --name="MtuSvc$idx"
          --txt={"a": pad, "b": pad, "n": "$idx"}

    // Wait for probes + announcements to go out over Wi-Fi.
    sleep --ms=4000
    sync.barrier "h10-done" "a" "b"

    // --- H5 & H11 driven passively by Device B queries ---
    sync.barrier "h5-h11-done" "a" "b"
    runner.check (client.hostname == "hw-wire.local")
        "H5 host kept hw-wire.local after foreign AAAA"
        "actual=$client.hostname"

    // --- H6: Cache-fill & 40-window NSEC flood stability ---
    // Warm up once, then snapshot heap before flood.
    catch: client.dns-lookup "warmup-miss.local" --timeout=(Duration --ms=150)
    sleep --ms=100
    stats-before := system.process-stats
    free-before := stats-before[system.STATS-INDEX-SYSTEM-FREE-MEMORY]

    sync.barrier "h6-flood-go" "a" "b"
    // Exercise active lookup concurrently with incoming _fl._tcp flood packets so cache fills & evicts.
    catch:
      client.browse "_fl._tcp" --timeout=(Duration --ms=2200)
    sync.barrier "h6-flood-done" "a" "b"

    sleep --ms=400
    stats-after := system.process-stats
    free-after := stats-after[system.STATS-INDEX-SYSTEM-FREE-MEMORY]
    cache-bytes := provider.cache_ ? provider.cache_.bytes : 0
    free-drop := free-before - free-after
    print "H6 stats: free_before=$free-before free_after=$free-after free_drop=$free-drop cache_bytes=$cache-bytes"

    runner.check (cache-bytes <= 16_384) "H6 cache bounded <= 16384B" "cache_bytes=$cache-bytes"
    runner.check (free-drop < 24_576) "H6 ESP32 free RAM stayed within budget (no OOM)" "free_drop=$free-drop"

    // Verify responder still works post-flood.
    sync.barrier "h6-verify-alive" "a" "b"
    sync.barrier "h6-all-done" "a" "b"
  finally:
    client.close
    provider.close
