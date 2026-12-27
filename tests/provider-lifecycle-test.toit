/**
Tests that the provider's sockets and reference counts stay correct if clients
  come and go concurrently.
*/

import expect show *
import net

import mdns.client show Client
import mdns.private.mdns-socket show MdnsSocket
import mdns.private.state-manager show StateManager
import mdns.service show MdnsServiceProvider

import .e2e-param show TEST-PORT
import .support.capture

LOCAL-IP ::= net.IpAddress.parse "127.0.0.1"

main:
  test-concurrent-open
  test-failed-open
  test-use-after-close
  test-concurrent-set-hostname
  test-hostname-taken-over-during-goodbye
  test-shared-hostname-releases-services
  test-closed-client
  test-close-in-canceled-task

with-provider [block] -> none:
  provider := MdnsServiceProvider --port=TEST-PORT --local-ip=LOCAL-IP
  try:
    block.call provider
  finally:
    provider.close

/** Runs the given lambdas concurrently, and waits for all of them. */
concurrently lambdas/List -> none:
  Task.group lambdas

wait-established provider/MdnsServiceProvider hostname/string -> none:
  manager/StateManager := provider.managers_[hostname]
  with-timeout --ms=5_000:
    while manager.state_ != StateManager.STATE-ESTABLISHED: sleep --ms=20

/** Checks that the maps of the $provider agree on the $expected hostnames of the clients. */
expect-commitments provider/MdnsServiceProvider expected/Map -> none:
  expect-structural-equals expected provider.client-commitments_
  refs := {:}
  expected.do --values: refs.update it --init=0: it + 1
  expect-structural-equals refs provider.manager-refs_
  expect-equals refs.size provider.managers_.size
  refs.do --keys: expect provider.managers_[it].state_ != StateManager.STATE-STOPPED

/** Checks that no socket is left on the test port. */
expect-port-is-free -> none:
  network := net.open
  error := null
  // The system frees the port shortly after the socket was closed.
  50.repeat:
    sleep --ms=20
    // This socket doesn't allow others on the same port.
    error = catch: (network.udp-open --port=TEST-PORT).close
    if not error:
      network.close
      // Let the system free the port again.
      sleep --ms=100
      return
  throw error

test-concurrent-open:
  with-provider: | provider/MdnsServiceProvider |
    sockets := []
    concurrently
        List 3: | id |
          ::
            provider.on-opened id
            sockets.add provider.socket_
    sockets.do: expect-identical provider.socket_ it
  expect-port-is-free

test-failed-open:
  // Not a multicast address. Joining the group fails.
  provider := MdnsServiceProvider --port=TEST-PORT --local-ip=LOCAL-IP --group=LOCAL-IP
  expect-not-null (catch: provider.connect-locally)
  expect provider.clients_.is-empty
  expect-null provider.socket_
  expect-port-is-free
  provider.close

test-use-after-close:
  provider := MdnsServiceProvider --port=TEST-PORT --local-ip=LOCAL-IP
  service := provider.connect-locally
  provider.close
  expect-throw "CLOSED":
    service.lookup "peer.local" --accept-ipv4 --no-accept-ipv6 --timeout-us=10_000
  expect-throw "CLOSED": service.set-hostname "late.local"
  expect-null provider.socket_
  service.close
  expect-port-is-free

test-concurrent-set-hostname:
  with-provider: | provider/MdnsServiceProvider |
    2.repeat:
      provider.on-opened it
      provider.client-set-hostname_ it "shared.local"
    provider.client-register_ 0 "_http._tcp" 80
    wait-established provider "shared.local"
    // Sending the goodbye yields. Client 0 must release the name only once, as
    // client 1 still needs it.
    concurrently [
      :: provider.client-set-hostname_ 0 "a.local",
      :: provider.client-set-hostname_ 0 "b.local",
    ]
    expect-commitments provider {0: "b.local", 1: "shared.local"}
    expect-equals "shared.local" (provider.client-get-hostname_ 1)

test-hostname-taken-over-during-goodbye:
  with-provider: | provider/MdnsServiceProvider |
    2.repeat: provider.on-opened it
    provider.client-set-hostname_ 0 "handover.local"
    wait-established provider "handover.local"
    concurrently [
      :: provider.on-closed 0,
      :: provider.client-set-hostname_ 1 "handover.local",
    ]
    expect-commitments provider {1: "handover.local"}

test-shared-hostname-releases-services:
  with-provider: | provider/MdnsServiceProvider |
    2.repeat:
      provider.on-opened it
      provider.client-set-hostname_ it "shared.local"
      provider.client-register_ it "_http._tcp" 80 --name="service-$it"
    provider.on-closed 0
    expect-commitments provider {1: "shared.local"}
    expect-equals 1 provider.managers_["shared.local"].services-count
    expect-equals [1] provider.service-owners_.values

test-closed-client:
  with-provider: | provider/MdnsServiceProvider |
    provider.on-opened 0
    provider.on-closed 0
    // The request was still being handled when the client went away.
    expect-throw "CLIENT_CLOSED": provider.client-set-hostname_ 0 "ghost.local"
    expect-commitments provider {:}

test-close-in-canceled-task:
  capture := PacketCapture --port=TEST-PORT
  provider := MdnsServiceProvider --port=TEST-PORT --local-ip=LOCAL-IP
  client := Client --hostname="canceled.local" --service=provider.connect-locally
  wait-established provider "canceled.local"
  capture.clear
  closer := task::
    try:
      sleep --ms=10_000
    finally:
      client.close
      provider.close
  sleep --ms=20
  closer.cancel
  goodbye := capture.wait-for: | packet/CapturedPacket |
    packet.is-response and packet.all-records.any: it.name == "canceled.local" and it.ttl == 0
  expect-not-null goodbye
  sleep --ms=20
  expect-null provider.socket_
  capture.close
  expect-port-is-free
