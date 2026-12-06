/**
ESP32 B passive observer for H8: Sniffs Wi-Fi multicast for C1Svc announcement
and subsequent `TTL=0` goodbye packet when container `hw-c1` is uninstalled on
Device A.
*/

import net
import net.udp
import net.modules.dns
import mdns.private.dns-helper as dns-helper
import mdns.private.mdns-socket show MdnsSocket
import .hw-common

main:
  print "=== ESP32 B: H8 passive observer starting ==="
  runner := HwRunner
  network := net.open
  raw := MdnsSocket --network=network --owns-network=false
  saw-announce := false
  saw-goodbye := false
  try:
    deadline := Time.monotonic-us + 40_000_000
    while Time.monotonic-us < deadline:
      rem := (deadline - Time.monotonic-us) / 1000
      if rem <= 0: break
      dg/udp.Datagram? := null
      catch --unwind=(: it != DEADLINE-EXCEEDED-ERROR):
        with-timeout (Duration --ms=(min rem 300)):
          dg = raw.receive
      if dg == null: continue
      catch:
        pkt := dns-helper.parse dg.data
        if not pkt.is-response: continue
        check-rec := : | r/dns.Resource |
          is-c1 := (dns-helper.name-equals r.name "C1Svc._hwmc._tcp.local") or
              (r.type == dns.RECORD-PTR and r is dns.StringResource and
                  (dns-helper.name-equals (r as dns.StringResource).value "C1Svc._hwmc._tcp.local"))
          if is-c1:
            if r.ttl > 0: saw-announce = true
            if r.ttl == 0: saw-goodbye = true
        pkt.resources.do check-rec
        pkt.additionals.do check-rec
      if saw-announce and saw-goodbye: break

    runner.check saw-announce "H8 observer saw C1Svc announcement from Device A"
    runner.check saw-goodbye "H8 observer saw C1Svc TTL=0 goodbye on uninstall"
  finally:
    raw.close
    network.close
    runner.summary "H8-OBSERVER-B"
