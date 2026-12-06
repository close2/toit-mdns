/**
ESP32 Device B suite covering H1, H4, H2, and H3.

Companion to `h1-h4-suite-a.toit` running concurrently on Device A.
*/

import net.modules.dns
import net.udp
import mdns.client show LocalMdnsClient
import mdns.private.dns-helper as dns-helper
import mdns.private.mdns-socket show MdnsSocket
import .hw-common

main:
  print "=== ESP32 B: H1-H4 suite starting ==="
  runner := HwRunner
  sync := HwSync
  try:
    run-suite_ sync runner
  finally:
    sync.close
    runner.summary "H1-H4-B"

run-suite_ sync/HwSync runner/HwRunner -> none:
  // --- H1: Probe, announce, and resolve ---
  ready := sync.barrier "h1-ready" "b" "a"
  peer-ip := ready["ip"]

  c1 := LocalMdnsClient --hostname="hw1-b.local"
  sleep --ms=1200

  a-ips := dns.dns-lookup-multi "hw1-a.local"
      --network=sync.network
      --client=c1.dns-client
      --timeout=(Duration --s=4)
  runner.check (a-ips.contains peer-ip) "H1 dns-lookup-multi hw1-a.local" "got=$a-ips expected=$peer-ip"

  instances := c1.browse "_hwtst._tcp" --timeout=(Duration --s=4)
  has-ptr := instances.contains "HwSvcA._hwtst._tcp.local"
  runner.check has-ptr "H1 browse PTR HwSvcA" "got=$instances"

  details := c1.dns-lookup "HwSvcA._hwtst._tcp.local"
      --record-types={dns.RECORD-SRV, dns.RECORD-TXT}
      --timeout=(Duration --s=4)
  has-srv := details.any: | r |
    r is dns.SrvResource and
        (r as dns.SrvResource).port == 8080 and
        (dns-helper.name-equals (r as dns.SrvResource).value "hw1-a.local")
  has-txt-v1 := details.any: | r | r == "v=1"
  expected-bin := #[0x62, 0x69, 0x6e, 0x3d, 0xff, 0x41]
  has-txt-bin := details.any: | r | r is ByteArray and (r as ByteArray) == expected-bin
  h1-det-ok := has-srv and has-txt-v1 and has-txt-bin
  runner.check h1-det-ok "H1 resolve SRV + UTF8/binary TXT" "srv=$has-srv v1=$has-txt-v1 bin=$has-txt-bin"

  sync.barrier "h1-verified" "b" "a"

  // --- H4: Register HwSvcB then wait for A to finish mutual discovery ---
  sync.barrier "h4-reg" "b" "a"
  c1.register-service "_hwtst._tcp" 9090 --name="HwSvcB" --txt={"role": "b"}
  sleep --ms=2000
  sync.barrier "h4-mutual" "b" "a"
  // Wait for A to finish browsing and resolving HwSvcB before closing c1.
  sync.barrier "h4-mutual-verified" "b" "a"

  // Close client so B acts purely as passive raw sniffer during TXT update.
  c1.close
  sleep --ms=300
  raw := MdnsSocket --network=sync.network --owns-network=false
  probe-count := 0
  saw-txt-v2 := false
  try:
    sniff-done := false
    sniffer := task::
      try:
        while not sniff-done:
          dg/udp.Datagram? := null
          catch --unwind=(: it != DEADLINE-EXCEEDED-ERROR):
            with-timeout (Duration --ms=200):
              dg = raw.receive
          if dg == null or dg.address.ip != peer-ip: continue
          catch:
            pkt := dns-helper.parse dg.data
            if not pkt.is-response and not pkt.authorities.is-empty:
              pkt.authorities.do: | r/dns.Resource |
                if (dns-helper.name-equals r.name "HwSvcA._hwtst._tcp.local") or
                    (dns-helper.name-equals r.name "hw1-a.local"):
                  probe-count++
            if pkt.is-response:
              check-res := : | r/dns.Resource |
                if r.type == dns.RECORD-TXT and
                    (dns-helper.name-equals r.name "HwSvcA._hwtst._tcp.local") and
                    r is dns.TxtResource:
                  if (r as dns.TxtResource).text.contains "v=2":
                    saw-txt-v2 = true
              pkt.resources.do check-res
              pkt.additionals.do check-res
      finally:
        // Stopped cleanly when sniff-done.

    sync.barrier "h4-sniff-ready" "b" "a"
    sync.barrier "h4-sniff-done" "b" "a"
    sniff-done = true
    sleep --ms=250
  finally:
    raw.close

  h4-ok := probe-count == 0 and saw-txt-v2
  runner.check h4-ok "H4 TXT update without re-probing" "probes=$probe-count v2=$saw-txt-v2"

  // --- H2: Hostname conflict + restart stability ---
  sleep --ms=600
  sync.barrier "h2-clash-go" "b" "a"
  c2 := LocalMdnsClient --hostname="hw-clash.local"
  sleep --ms=3500

  my-host := c2.hostname
  peer := sync.barrier "h2-hosts" "b" "a" my-host
  peer-host/string := peer["payload"]
  both := {my-host, peer-host}
  h2-ok := both.size == 2 and (both.contains "hw-clash.local") and (both.contains "hw-clash-2.local")
  runner.check h2-ok "H2 exactly one renamed" "b=$my-host a=$peer-host"

  winner-before := my-host == "hw-clash.local" ? "b" : "a"
  if my-host != "hw-clash.local":
    c2.close
    sleep --ms=300
    c2 = LocalMdnsClient --hostname="hw-clash.local"
  sleep --ms=3200

  my-host-2 := c2.hostname
  peer-2 := sync.barrier "h2-recheck" "b" "a" my-host-2
  peer-host-2/string := peer-2["payload"]
  winner-after := my-host-2 == "hw-clash.local" ? "b" : (peer-host-2 == "hw-clash.local" ? "a" : "none")
  h2-stable := winner-after == winner-before and my-host-2 != peer-host-2
  runner.check h2-stable "H2 winner kept name on loser restart" "before=$winner-before after=$winner-after b=$my-host-2 a=$peer-host-2"

  c2.close
  sleep --ms=600

  // --- H3: Service conflict & simultaneous-probe tiebreak ---
  c3 := LocalMdnsClient --hostname="hw3-b.local"
  sleep --ms=1800
  sync.barrier "h3-svc-go" "b" "a"
  c3.register-service "_hwtst._tcp" 7070 --name="SharedSvc" --txt={"owner": "b"}
  sleep --ms=4000
  sync.barrier "h3-svc-settled" "b" "a"

  s1 := c3.dns-lookup "SharedSvc._hwtst._tcp.local" --record-types={dns.RECORD-SRV} --timeout=(Duration --s=3)
  s2 := c3.dns-lookup "SharedSvc-2._hwtst._tcp.local" --record-types={dns.RECORD-SRV} --timeout=(Duration --s=3)
  t1 := s1.is-empty ? "none" : (s1.first as dns.SrvResource).value
  t2 := s2.is-empty ? "none" : (s2.first as dns.SrvResource).value
  distinct-targets := ({t1, t2} == {"hw3-a.local", "hw3-b.local"}) or
      (not s1.is-empty and not s2.is-empty and not (dns-helper.name-equals t1 t2))
  runner.check distinct-targets "H3 distinct SRV targets for SharedSvc & SharedSvc-2" "s1=$t1 s2=$t2"

  sync.barrier "h3-done" "b" "a"
  c3.close
