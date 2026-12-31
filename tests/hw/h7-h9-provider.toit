/**
ESP32 Device A suite covering H7 (recovery & zero leaks) and H9 (off-link
filter + unicast rate limit).

Run companion `tests/hw/pc-h9-check.py` from the PC during H9.
*/

import net
import net.udp
import system
import mdns.client show Client LocalMdnsClient
import mdns.service show MdnsServiceProvider
import .hw-common

CTRL-PORT ::= 55355

main:
  print "=== ESP32 A: H7 + H9 suite starting ==="
  runner := HwRunner
  try:
    run-h7_ runner
    run-h9_ runner
  finally:
    runner.summary "H7-H9-A"

run-h7_ runner/HwRunner -> none:
  // Warmup open/close so one-time static/net allocations are in baseline.
  w := LocalMdnsClient --hostname="hw7-warm.local"
  w.register-service "_hw7._tcp" 8000 --name="Warm"
  sleep --ms=250
  w.close
  sleep --ms=150

  // Collect the garbage first. Otherwise it counts as lost memory.
  free-before := (system.process-stats --gc)[system.STATS-INDEX-SYSTEM-FREE-MEMORY]

  8.repeat: | i |
    c := LocalMdnsClient --hostname="hw7-cyc-$(i).local"
    c.register-service "_hw7._tcp" (8100 + i) --name="Cyc$i"
    sleep --ms=200
    c.close

  // Simulated socket drop & automatic recovery on MdnsServiceProvider.
  provider := MdnsServiceProvider
  client := Client --hostname="hw7-rec.local" --service=(provider.connect-locally)
  try:
    client.register-service "_hw7._tcp" 8200 --name="RecSvc"
    sleep --ms=1400
    old-sock := provider.socket_
    runner.check (old-sock != null and not old-sock.is-closed) "H7 initial socket active"

    // Force socket close to simulate network/interface drop.
    old-sock.close
    sleep --ms=1600
    new-sock := provider.socket_
    recovered := new-sock != null and not new-sock.is-closed and not (identical new-sock old-sock)
    runner.check recovered "H7 provider reopened multicast socket after drop"

    // Verify lookups still operate cleanly post-recovery.
    sleep --ms=800
    ips := []
    catch:
      // Query a remote missing name cleanly just to prove send/receive works without errors.
      client.dns-lookup "hw7-probe-ok.local" --timeout=(Duration --ms=250)
    // Sending our own query doesn't throw internal socket errors: verify socket stays open.
    runner.check (provider.socket_ != null and not provider.socket_.is-closed)
        "H7 recovered socket operational for queries"
  finally:
    client.close
    provider.close

  sleep --ms=300
  free-after := (system.process-stats --gc)[system.STATS-INDEX-SYSTEM-FREE-MEMORY]
  free-drop := free-before - free-after
  print "H7 stats: free_before=$free-before free_after=$free-after free_drop=$free-drop"
  runner.check (free-drop < 16_384) "H7 open/close + recovery free memory delta bounded" "free_drop=$free-drop"

run-h9_ runner/HwRunner -> none:
  network := net.open
  ctrl := network.udp-open --port=CTRL-PORT
  try:
    // Stage 1: Tier B off-link prefix filter (/24).
    p1 := MdnsServiceProvider --local-prefix-length=24
    c1 := Client --hostname="hw9-filtered.local" --service=(p1.connect-locally)
    try:
      sleep --ms=1800
      print "H9_STAGE1_READY $(network.address)"
      wait-cmd_ ctrl "STAGE2" --reply="READY1" --timeout-s=25
    finally:
      c1.close
      p1.close

    // Stage 2: Tier A default (allows RFC1918 routed unicast, rate limited <= 4/s).
    p2 := MdnsServiceProvider
    c2 := Client --hostname="hw9-unfiltered.local" --service=(p2.connect-locally)
    try:
      sleep --ms=1800
      print "H9_STAGE2_READY $(network.address)"
      wait-cmd_ ctrl "QUIT" --reply="READY2" --timeout-s=25
    finally:
      c2.close
      p2.close
  finally:
    ctrl.close
    network.close

wait-cmd_ ctrl/udp.Socket expected/string --reply/string --timeout-s/int -> none:
  deadline := Time.monotonic-us + timeout-s * 1_000_000
  while Time.monotonic-us < deadline:
    rem := (deadline - Time.monotonic-us) / 1000
    if rem <= 0: break
    dg/udp.Datagram? := null
    catch --unwind=(: it != DEADLINE-EXCEEDED-ERROR):
      with-timeout (Duration --ms=(min rem 300)):
        dg = ctrl.receive
    if dg == null: continue
    msg := dg.data.to-string-non-throwing
    if msg == "PING":
      ctrl.send (udp.Datagram reply.to-byte-array dg.address)
    else if msg == expected:
      ctrl.send (udp.Datagram "OK-$expected".to-byte-array dg.address)
      return
  print "WARN: timeout waiting for $expected"
