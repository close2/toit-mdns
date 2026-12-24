/**
Tests that cached records follow the updates of their owners, even if no
  lookup is pending when the update arrives.
*/

import expect show *
import net
import net.modules.dns

import mdns.private.cache show CacheEntry MdnsCache
import mdns.private.dns-helper as dns-helper
import mdns.service show MdnsServiceProvider

import .e2e-param show TEST-PORT
import .support.capture

LOCAL-IP ::= net.IpAddress.parse "127.0.0.1"
OLD-IP ::= net.IpAddress.parse "127.0.0.2"
NEW-IP ::= net.IpAddress.parse "127.0.0.3"

TYPE ::= "_http._tcp.local"

main:
  test-known-answers-have-half-ttl
  // The provider has no manager in these tests. It must handle the updates
  // although it has no other reason to look at responses.
  test-goodbye
  test-changed-address
  test-service-goodbye
  test-unrelated-is-not-cached
  test-cleared-on-new-socket

test-known-answers-have-half-ttl:
  cache := MdnsCache
  record := dns.AResource "half.local" 100 OLD-IP
  cache.add record
  expect-equals 1 (cache.lookup-known-answers "half.local" dns.RECORD-A).size
  entries/List := cache.records_.values.first
  now := Time.monotonic-us
  entries[0] = CacheEntry record now (now + 40_000_000) (entries[0] as CacheEntry).size
  expect-equals 0 (cache.lookup-known-answers "half.local" dns.RECORD-A).size
  expect-equals 1 (cache.lookup "half.local" dns.RECORD-A).size

/** Looks up $name while a peer answers with the given $answers. */
prime provider/MdnsServiceProvider peer/PacketCapture name/string type/int answers/List -> List:
  responder := task::
    while true:
      sleep --ms=20
      send peer answers
  try:
    return provider.lookup name --record-types=type --timeout-us=300_000
  finally:
    responder.cancel
    // Let the remaining packets drain.
    sleep --ms=50

send peer/PacketCapture answers/List -> none:
  peer.send (dns-helper.encode-mdns-packet [] answers --is-response)

with-provider [block] -> none:
  peer := PacketCapture --port=TEST-PORT
  provider := MdnsServiceProvider --port=TEST-PORT --local-ip=LOCAL-IP
  try:
    block.call provider peer
  finally:
    provider.close
    peer.close

addresses provider/MdnsServiceProvider name/string -> List:
  results := provider.lookup name --record-types=dns.RECORD-A --timeout-us=50_000
  return results.map: net.IpAddress it[1]

test-goodbye:
  with-provider: | provider/MdnsServiceProvider peer/PacketCapture |
    prime provider peer "peer.local" dns.RECORD-A [dns.AResource "peer.local" 120 OLD-IP --flush]
    expect-equals [OLD-IP] (addresses provider "peer.local")
    send peer [dns.AResource "peer.local" 0 OLD-IP]
    sleep --ms=50
    expect-equals [] (addresses provider "peer.local")

test-changed-address:
  with-provider: | provider/MdnsServiceProvider peer/PacketCapture |
    prime provider peer "peer.local" dns.RECORD-A [dns.AResource "peer.local" 120 OLD-IP --flush]
    // Records of the last second survive a flush.
    sleep --ms=1_100
    send peer [dns.AResource "PEER.local" 120 NEW-IP --flush]
    sleep --ms=50
    expect-equals [NEW-IP] (addresses provider "peer.local")

test-service-goodbye:
  with-provider: | provider/MdnsServiceProvider peer/PacketCapture |
    ptr := : | ttl/int name/string | dns.StringResource TYPE dns.RECORD-PTR ttl false "$name.$TYPE"
    found := prime provider peer TYPE dns.RECORD-PTR [ptr.call 4500 "one", ptr.call 4500 "two"]
    expect-equals 2 found.size
    send peer [ptr.call 0 "one"]
    sleep --ms=50
    left := provider.lookup TYPE --record-types=dns.RECORD-PTR --timeout-us=50_000
    expect-equals [[dns.RECORD-PTR, "two.$TYPE"]] left

test-unrelated-is-not-cached:
  with-provider: | provider/MdnsServiceProvider peer/PacketCapture |
    prime provider peer "peer.local" dns.RECORD-A [dns.AResource "peer.local" 120 OLD-IP --flush]
    send peer [dns.AResource "other.local" 120 NEW-IP --flush]
    sleep --ms=50
    expect-equals [] (addresses provider "other.local")

test-cleared-on-new-socket:
  with-provider: | provider/MdnsServiceProvider peer/PacketCapture |
    prime provider peer "peer.local" dns.RECORD-A [dns.AResource "peer.local" 120 OLD-IP --flush]
    provider.query-engine_.update-socket provider.socket_
    expect-equals [] (addresses provider "peer.local")
