/**
Tests that lookups ask for, and return, exactly the requested record types.

The `dns.RECORD-*` constants are numbers. If they are treated as flags, then
  `SRV` (33) includes `A` (1), and `AAAA` (28) includes `TXT` (16) and
  `PTR` (12).
*/

import expect show *
import net
import net.modules.dns
import system.services

import mdns.api.mdns-service show MdnsService
import mdns.client show Client MdnsServiceClient
import mdns.private.cache show MdnsCache
import mdns.private.dns-helper as dns-helper
import mdns.private.mdns-socket show MdnsSocket
import mdns.private.query-engine show QueryEngine
import mdns.service show MdnsServiceProvider

import .e2e-param show TEST-PORT
import .support.capture

LOCAL-IP ::= net.IpAddress.parse "127.0.0.1"

main:
  test-normalize
  test-questions
  test-results
  test-rpc

test-normalize:
  normalize := : dns-helper.normalize-lookup-types it
  expect-equals [dns.RECORD-SRV] (normalize.call {dns.RECORD-SRV})
  expect-equals [dns.RECORD-SRV] (normalize.call dns.RECORD-SRV)
  expect-equals [dns.RECORD-AAAA] (normalize.call [dns.RECORD-AAAA])
  expect-equals [dns.RECORD-TXT, dns.RECORD-PTR] (normalize.call [dns.RECORD-PTR, dns.RECORD-TXT])
  expect-equals dns-helper.LOOKUP-TYPES (normalize.call [dns.RECORD-ANY])
  expect-equals dns-helper.LOOKUP-TYPES (normalize.call dns.RECORD-ANY)
  expect-equals [] (normalize.call [])
  // A mask of an old client must still include what was meant.
  old := normalize.call (dns.RECORD-SRV | dns.RECORD-TXT)
  expect (old.contains dns.RECORD-SRV)
  expect (old.contains dns.RECORD-TXT)
  expect-throw "INVALID_ARGUMENT: unsupported record type: 47": normalize.call [47]
  expect-throw "INVALID_ARGUMENT": normalize.call "A"

test-questions:
  capture := PacketCapture --port=TEST-PORT
  socket := MdnsSocket --network=net.open --port=TEST-PORT
  engine := QueryEngine socket MdnsCache
  try:
    [
      [dns.RECORD-SRV],
      [dns.RECORD-AAAA],
      [dns.RECORD-PTR],
      [dns.RECORD-A, dns.RECORD-AAAA],
      [dns.RECORD-TXT, dns.RECORD-SRV],
    ].do: | types/List |
      capture.clear
      engine.lookup "questions.local" --record-types=types --timeout-us=20_000
      packet := capture.wait-for: not it.is-response
      expect-equals types (packet.decoded.questions.map: | q/dns.Question | q.type)
  finally:
    engine.close
    socket.close
    capture.close

test-results:
  capture := PacketCapture --port=TEST-PORT
  provider := MdnsServiceProvider --port=TEST-PORT --local-ip=LOCAL-IP
  client := Client --hostname="types.local" --service=provider.connect-locally
  answers := [
    dns.AResource "peer.local" 120 (net.IpAddress.parse "127.0.0.2"),
    dns.TxtResource "peer.local" 120 false ["not-an-address"],
  ]
  responder := task::
    while true:
      sleep --ms=20
      capture.send (dns-helper.encode-mdns-packet [] answers --is-response)
  try:
    // The SDK picks a random entry of this list, so it must only contain addresses.
    addresses := client.dns-lookup "peer.local"
        --record-types=[dns.RECORD-A, dns.RECORD-AAAA]
        --timeout=(Duration --ms=500)
    expect-equals [net.IpAddress.parse "127.0.0.2"] addresses

    // There are no such records.
    [dns.RECORD-SRV, dns.RECORD-AAAA].do:
      expect-equals []
          client.dns-lookup "peer.local" --record-types=[it] --timeout=(Duration --ms=100)
  finally:
    responder.cancel
    client.close
    provider.close
    capture.close

test-rpc:
  provider := MdnsServiceProvider --port=TEST-PORT --local-ip=LOCAL-IP
  provider.install
  client := Client --hostname="types-rpc.local"
  try:
    result := client.dns-lookup "nobody.local"
        --record-types={dns.RECORD-SRV, dns.RECORD-TXT}
        --timeout=(Duration --ms=50)
    expect-equals [] result
    expect-throw "INVALID_ARGUMENT: unsupported record type: 47":
      client.dns-lookup "nobody.local" --record-types={47} --timeout=(Duration --ms=50)
  finally:
    client.close
    provider.close
    provider.uninstall
