/**
Tests that operations of the state manager that overlap don't disturb each other.

Sending can yield to other tasks. The socket of these tests always does.
*/

import expect show *
import net
import net.modules.dns

import mdns.private.conflict-manager show ConflictManager
import mdns.private.dns-helper as dns-helper
import mdns.private.mdns-socket show MdnsSocket
import mdns.private.state-manager show StateManager
import mdns.service show MdnsServiceProvider

import .e2e-param show TEST-PORT

LOCAL-IP ::= net.IpAddress.parse "127.0.0.1"
PEER ::= net.SocketAddress (net.IpAddress.parse "127.0.0.2") TEST-PORT
TYPE ::= "_http._tcp"

main:
  test-register-right-after-update
  test-no-answer-after-goodbye-of-stop
  test-no-answer-after-goodbye-of-rename
  test-concurrent-register

/** A socket that takes time to send, and records the sent packets. */
class SlowSocket extends MdnsSocket:
  sent/List := []

  constructor: super --network=net.open --port=TEST-PORT

  send packet/ByteArray remote/net.SocketAddress=(net.SocketAddress LOCAL-IP TEST-PORT) -> none:
    sent.add (dns-helper.parse packet)
    sleep --ms=50

with-established hostname/string [block] -> none:
  socket := SlowSocket
  manager := StateManager socket ConflictManager hostname LOCAL-IP --expected-port=TEST-PORT
  try:
    manager.start
    manager.register-service TYPE 80 --name="Web" --txt={"version": "1"}
    wait-established manager
    // The announced records may be multicast again after one second.
    sleep --ms=1_100
    socket.sent.clear
    block.call manager socket
  finally:
    manager.stop
    socket.close

wait-established manager/StateManager -> none:
  with-timeout --ms=5_000:
    while manager.state_ != StateManager.STATE-ESTABLISHED: sleep --ms=20

query questions/List -> dns.DecodedPacket:
  return dns-helper.parse (dns-helper.encode-mdns-packet questions [] --is-response=false)

/** Returns the ttls of the A records of $hostname, in the order in which they were sent. */
sent-ttls socket/SlowSocket hostname/string -> List:
  result := []
  socket.sent.do: | packet/dns.DecodedPacket |
    if packet.is-response:
      (packet.resources + packet.additionals).do: | record/dns.Resource |
        if record.type == dns.RECORD-A and record.name == hostname: result.add record.ttl
  return result

test-register-right-after-update:
  with-established "update.local": | manager/StateManager socket/SlowSocket |
    manager.register-service TYPE 80 --name="Web" --txt={"version": "2"}
    manager.register-service TYPE 81 --name="New"
    wait-established manager
    probes := socket.sent.filter: dns-helper.is-probe-for it "New.$(TYPE).local"
    expect-equals 3 probes.size

test-no-answer-after-goodbye-of-stop:
  with-established "stop.local": | manager/StateManager socket/SlowSocket |
    // The first question is answered with a unicast, the second one with a multicast.
    task::
      manager.process-packet --source=PEER
          query [
            dns.Question "stop.local" dns.RECORD-A --unicast-ok,
            dns.Question "Web.$(TYPE).local" dns.RECORD-SRV,
          ]
    sleep --ms=10
    expect-equals 1 socket.sent.size
    manager.stop
    sleep --ms=200
    expect-equals 0 (sent-ttls socket "stop.local").last

test-no-answer-after-goodbye-of-rename:
  with-established "old.local": | manager/StateManager socket/SlowSocket |
    task:: manager.set-hostname "new.local"
    sleep --ms=10
    expect-equals [0] (sent-ttls socket "old.local")
    manager.process-packet (query [dns.Question "old.local" dns.RECORD-A]) --source=PEER
    sleep --ms=200
    expect-equals [0] (sent-ttls socket "old.local")

test-concurrent-register:
  provider := MdnsServiceProvider --port=TEST-PORT --local-ip=LOCAL-IP
  try:
    2.repeat:
      provider.on-opened it
      provider.client-set-hostname_ it "shared.local"
    // Only one of the clients may own the service.
    errors := Task.group
        List 2: | client | :: catch: provider.client-register_ client TYPE (80 + client) --name="Web"
    expect-structural-equals
        {0: null, 1: "PERMISSION_DENIED: service is owned by another client"}
        errors
    expect-equals [0] provider.service-owners_.values
    expect-equals 1 provider.managers_["shared.local"].services-count
  finally:
    provider.close
