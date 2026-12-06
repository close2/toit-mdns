/**
ESP32 Device A suite covering H1, H4, H2, and H3.

Companion to `h1-h4-suite-b.toit` running concurrently on Device B.
*/

import net.modules.dns
import mdns.client show LocalMdnsClient
import .hw-common

main:
  print "=== ESP32 A: H1-H4 suite starting ==="
  runner := HwRunner
  sync := HwSync
  try:
    run-suite_ sync runner
  finally:
    sync.close
    runner.summary "H1-H4-A"

run-suite_ sync/HwSync runner/HwRunner -> none:
  // --- H1: Probe, announce, and advertise ---
  c1 := LocalMdnsClient --hostname="hw1-a.local"
  c1.register-service "_hwtst._tcp" 8080
      --name="HwSvcA"
      --txt={"v": "1", "bin": #[0xff, 0x41]}
  sleep --ms=2000

  sync.barrier "h1-ready" "a" "b" "$sync.network.address"
  sync.barrier "h1-verified" "a" "b"

  // --- H4: Mutual discovery + TXT update without re-probing ---
  sync.barrier "h4-reg" "a" "b"
  sync.barrier "h4-mutual" "a" "b"

  instances := c1.browse "_hwtst._tcp" --timeout=(Duration --s=4)
  found-b := instances.contains "HwSvcB._hwtst._tcp.local"
  runner.check found-b "H4 mutual browse found HwSvcB" "got=$instances"

  b-details := c1.dns-lookup "HwSvcB._hwtst._tcp.local"
      --record-types={dns.RECORD-SRV, dns.RECORD-TXT}
      --timeout=(Duration --s=3)
  has-b-srv := b-details.any: | r |
    r is dns.SrvResource and (r as dns.SrvResource).port == 9090
  has-b-txt := b-details.any: | r | r == "role=b"
  runner.check (has-b-srv and has-b-txt) "H4 resolved HwSvcB SRV+TXT"
  sync.barrier "h4-mutual-verified" "a" "b"

  sync.barrier "h4-sniff-ready" "a" "b"
  // Update TXT only on existing service without changing port or name.
  c1.register-service "_hwtst._tcp" 8080
      --name="HwSvcA"
      --txt={"v": "2"}
  sleep --ms=1500
  sync.barrier "h4-sniff-done" "a" "b"

  c1.close
  sleep --ms=600

  // --- H2: Hostname conflict + restart stability ---
  sync.barrier "h2-clash-go" "a" "b"
  c2 := LocalMdnsClient --hostname="hw-clash.local"
  sleep --ms=3500

  my-host := c2.hostname
  peer := sync.barrier "h2-hosts" "a" "b" my-host
  peer-host/string := peer["payload"]
  both := {my-host, peer-host}
  h2-ok := both.size == 2 and (both.contains "hw-clash.local") and (both.contains "hw-clash-2.local")
  runner.check h2-ok "H2 exactly one renamed" "a=$my-host b=$peer-host"

  if my-host != "hw-clash.local":
    c2.close
    sleep --ms=300
    c2 = LocalMdnsClient --hostname="hw-clash.local"
  sleep --ms=3200

  my-host-2 := c2.hostname
  peer-2 := sync.barrier "h2-recheck" "a" "b" my-host-2
  peer-host-2/string := peer-2["payload"]
  both-2 := {my-host-2, peer-host-2}
  h2-recheck-ok := both-2.size == 2 and
      (both-2.contains "hw-clash.local") and
      (both-2.contains "hw-clash-2.local")
  runner.check h2-recheck-ok "H2 restart stability no ping-pong" "a=$my-host-2 b=$peer-host-2"

  c2.close
  sleep --ms=600

  // --- H3: Service conflict & simultaneous-probe tiebreak ---
  c3 := LocalMdnsClient --hostname="hw3-a.local"
  sleep --ms=1800
  sync.barrier "h3-svc-go" "a" "b"
  c3.register-service "_hwtst._tcp" 7070 --name="SharedSvc" --txt={"owner": "a"}
  sleep --ms=4000
  sync.barrier "h3-svc-settled" "a" "b"

  c3-browse := c3.browse "_hwtst._tcp" --timeout=(Duration --s=3)
  has-shared-1 := c3-browse.contains "SharedSvc._hwtst._tcp.local"
  has-shared-2 := c3-browse.contains "SharedSvc-2._hwtst._tcp.local"
  h3-ok := has-shared-1 and has-shared-2
  runner.check h3-ok "H3 both SharedSvc and SharedSvc-2 present" "got=$c3-browse"

  sync.barrier "h3-done" "a" "b"
  c3.close
