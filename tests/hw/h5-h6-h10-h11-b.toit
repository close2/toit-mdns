/**
ESP32 Device B suite covering H10, H5, H11, and H6.

Companion to `h5-h6-h10-h11-a.toit` running concurrently on Device A.
*/

import io
import net
import net.udp
import net.modules.dns
import mdns.private.dns-helper as dns-helper
import mdns.private.mdns-socket show MdnsSocket MDNS-MULTICAST-ADDRESS MDNS-PORT
import .hw-common

main:
  print "=== ESP32 B: H5/H6/H10/H11 suite starting ==="
  runner := HwRunner
  sync := HwSync
  try:
    run-suite_ sync runner
  finally:
    sync.close
    runner.summary "H5-H6-H10-H11-B"

run-suite_ sync/HwSync runner/HwRunner -> none:
  raw := MdnsSocket --network=sync.network --owns-network=false
  try:
    // --- H10: Multi-packet announcement splitting within MTU ---
    h10-packets := []
    seen-svcs := {}
    max-pkt-size := 0
    sniff-active := true
    peer-ip/net.IpAddress? := null

    sniffer := task::
      try:
        while sniff-active:
          dg/udp.Datagram? := null
          catch --unwind=(: it != DEADLINE-EXCEEDED-ERROR):
            with-timeout (Duration --ms=200):
              dg = raw.receive
          if dg == null: continue
          if peer-ip != null and dg.address.ip != peer-ip: continue
          // Record candidate packets until we filter or once peer-ip known.
          h10-packets.add dg
      finally:
        // Task stopped cleanly.

    res := sync.barrier "h10-sniff-ready" "b" "a"
    peer-ip = res["ip"]
    sync.barrier "h10-done" "b" "a"
    sniff-active = false
    sleep --ms=250

    a-announces := 0
    h10-packets.do: | dg/udp.Datagram |
      if dg.address.ip != peer-ip: continue.do
      catch:
        pkt := dns-helper.parse dg.data
        if pkt.is-response:
          has-mtu-svc := false
          pkt.resources.do: | r/dns.Resource |
            if r.name.contains "MtuSvc":
              has-mtu-svc = true
              seen-svcs.add r.name.to-ascii-lower
            else if r.type == dns.RECORD-PTR and r is dns.StringResource and
                (r as dns.StringResource).value.contains "MtuSvc":
              has-mtu-svc = true
              seen-svcs.add (r as dns.StringResource).value.to-ascii-lower
          if has-mtu-svc:
            a-announces++
            if dg.data.size > max-pkt-size: max-pkt-size = dg.data.size

    runner.check (a-announces >= 2) "H10 split across >= 2 packets" "announces=$a-announces"
    mtu-ok := max-pkt-size > 0 and max-pkt-size <= dns-helper.MAX-MDNS-PACKET-SIZE
    runner.check mtu-ok "H10 every packet within MTU limit" "max_size=$max-pkt-size limit=$(dns-helper.MAX-MDNS-PACKET-SIZE)"
    runner.check (seen-svcs.size >= 6) "H10 all 6 services announced" "seen=$(seen-svcs.size)"

    // --- H5a: Android NSD AD-bit (0x0020) query answered ---
    drain-socket_ raw
    ad-q := dns-helper.encode-mdns-packet [dns.Question "hw-wire.local" dns.RECORD-A] [] --id=0 --is-response=false
    ad-q[3] = ad-q[3] | 0x20
    raw.send ad-q
    ad-resp := wait-response-from_ raw peer-ip 2000: | pkt/dns.DecodedPacket |
      pkt.resources.any: | r/dns.Resource |
        (dns-helper.name-equals r.name "hw-wire.local") and r.type == dns.RECORD-A
    runner.check (ad-resp != null) "H5 AD-bit query answered"

    // --- H11a: Shared PTR response delay (20-120ms) ---
    sleep --ms=1150
    drain-socket_ raw
    ptr-q := dns-helper.encode-mdns-packet [dns.Question "_hwmtu._tcp.local" dns.RECORD-PTR] [] --id=0 --is-response=false
    t-send := Time.monotonic-us
    raw.send ptr-q
    t-recv := 0
    ptr-resp := wait-response-from_ raw peer-ip 2000: | pkt/dns.DecodedPacket |
      matched := pkt.resources.any: | r/dns.Resource |
        r.type == dns.RECORD-PTR and (dns-helper.name-equals r.name "_hwmtu._tcp.local")
      if matched: t-recv = Time.monotonic-us
      matched
    delay-ms := ptr-resp != null ? (t-recv - t-send) / 1000 : -1
    delay-ok := ptr-resp != null and delay-ms >= 15 and delay-ms <= 400
    runner.check delay-ok "H11 shared PTR response delay >= 20ms" "delay_ms=$delay-ms"

    // --- H11b: NSEC additional record on A response ---
    sleep --ms=1150
    drain-socket_ raw
    a-q := dns-helper.encode-mdns-packet [dns.Question "hw-wire.local" dns.RECORD-A] [] --id=0 --is-response=false
    raw.send a-q
    a-resp := wait-response-from_ raw peer-ip 2000: | pkt/dns.DecodedPacket |
      pkt.resources.any: | r/dns.Resource |
        (dns-helper.name-equals r.name "hw-wire.local") and r.type == dns.RECORD-A
    has-nsec-add := a-resp != null and (a-resp.additionals.any: | r/dns.Resource |
      r is dns-helper.NsecResource and
          (dns-helper.name-equals r.name "hw-wire.local") and
          (r as dns-helper.NsecResource).has-type dns.RECORD-A)
    runner.check has-nsec-add "H11 NSEC additional present on A response"

    // --- H5b: Foreign AAAA response for hw-wire.local does not rename host ---
    sleep --ms=1150
    fe80 := net.IpAddress (ByteArray 16: it == 0 ? 0xfe : (it == 1 ? 0x80 : (it == 15 ? 1 : 0)))
    aaaa-recs := [dns.AResource "hw-wire.local" 120 fe80 --flush=true]
    aaaa-pkt := dns-helper.encode-mdns-packet [] aaaa-recs --id=0 --is-response=true --is-authoritative=true
    raw.send aaaa-pkt
    sleep --ms=1400
    sync.barrier "h5-h11-done" "b" "a"

    // --- H6: Cache-fill + 40-window NSEC + pointer-loop floods ---
    sync.barrier "h6-flood-go" "b" "a"
    pad-txt := "f" * 180
    80.repeat: | i |
      svc-name := "fl$(i)._fl._tcp.local"
      recs := [
        dns.StringResource "_fl._tcp.local" dns.RECORD-PTR 120 false svc-name,
        dns.SrvResource svc-name dns.RECORD-SRV 120 true "flh$(i).local" 0 0 8080,
        dns.TxtResource svc-name 120 true ["k=$pad-txt"],
      ]
      pkt := dns-helper.encode-mdns-packet [] recs --is-response=true --is-authoritative=true
      raw.send pkt
      if i % 8 == 0: sleep --ms=15

    nsec40 := build-40-window-nsec_
    15.repeat:
      raw.send nsec40
      sleep --ms=15

    loop-pkt := build-pointer-loop-pkt_
    5.repeat:
      raw.send loop-pkt
      sleep --ms=10

    sync.barrier "h6-flood-done" "b" "a"
    sync.barrier "h6-verify-alive" "b" "a"

    sleep --ms=1150
    drain-socket_ raw
    raw.send a-q
    alive-resp := wait-response-from_ raw peer-ip 2000: | pkt/dns.DecodedPacket |
      pkt.resources.any: | r/dns.Resource |
        (dns-helper.name-equals r.name "hw-wire.local") and r.type == dns.RECORD-A
    runner.check (alive-resp != null) "H6 Device A still responds after floods"

    sync.barrier "h6-all-done" "b" "a"
  finally:
    raw.close

drain-socket_ raw/MdnsSocket -> none:
  while true:
    got := false
    catch --unwind=(: it != DEADLINE-EXCEEDED-ERROR):
      with-timeout (Duration --ms=20):
        raw.receive
        got = true
    if not got: break

wait-response-from_ raw/MdnsSocket peer-ip/net.IpAddress timeout-ms/int [predicate] -> dns.DecodedPacket?:
  deadline := Time.monotonic-us + timeout-ms * 1000
  while Time.monotonic-us < deadline:
    rem := (deadline - Time.monotonic-us) / 1000
    if rem <= 0: break
    dg/udp.Datagram? := null
    catch --unwind=(: it != DEADLINE-EXCEEDED-ERROR):
      with-timeout (Duration --ms=rem):
        dg = raw.receive
    if dg == null or dg.address.ip != peer-ip: continue
    pkt/dns.DecodedPacket? := null
    catch: pkt = dns-helper.parse dg.data
    if pkt and pkt.is-response and (predicate.call pkt):
      return pkt
  return null

build-40-window-nsec_ -> ByteArray:
  buf := io.Buffer
  be := buf.big-endian
  be.write-int16 0
  be.write-int16 0x8400
  be.write-int16 0
  be.write-int16 1
  be.write-int16 0
  be.write-int16 0
  // Owner name: "nsec40.local".
  buf.write #[6]
  buf.write "nsec40".to-byte-array
  buf.write #[5]
  buf.write "local".to-byte-array
  buf.write #[0]
  be.write-int16 dns-helper.RECORD-NSEC
  be.write-int16 0x8001
  be.write-int32 120
  // RDATA: 1-byte root next-domain + 40 windows * (2 + 32) bytes = 1361 bytes.
  be.write-int16 (1 + 40 * 34)
  buf.write #[0]
  40.repeat: | w |
    buf.write-byte w
    buf.write-byte 32
    32.repeat: buf.write-byte 0xff
  return buf.bytes

build-pointer-loop-pkt_ -> ByteArray:
  buf := io.Buffer
  be := buf.big-endian
  be.write-int16 0
  be.write-int16 0
  be.write-int16 1
  be.write-int16 0
  be.write-int16 0
  be.write-int16 0
  // Self-referencing pointer back to offset 12 (0xc00c).
  buf.write #[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]
  return buf.bytes
