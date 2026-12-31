/**
Tests that registering a service again updates it, and that nobody can change
  the services of others.
*/

import expect show *
import net
import net.modules.dns

import mdns.client show Client
import mdns.private.dns-helper as dns-helper
import mdns.private.state-manager show Probing RegisteredService StateManager
import mdns.service show MdnsServiceProvider

import .e2e-param show TEST-PORT
import .support.capture

LOCAL-IP ::= net.IpAddress.parse "127.0.0.1"
PEER ::= net.SocketAddress (net.IpAddress.parse "127.0.0.2") TEST-PORT
TYPE ::= "_http._tcp"

main:
  test-different-case-is-same-service
  test-quota-counts-services
  test-changed-txt-map-is-announced
  test-default-name-after-hostname-conflict
  test-renamed-service-belongs-to-owner
  test-rename-avoids-own-services

with-provider [block] -> none:
  provider := MdnsServiceProvider --port=TEST-PORT --local-ip=LOCAL-IP
  try:
    block.call provider
  finally:
    provider.close

with-client provider/MdnsServiceProvider hostname/string [block] -> none:
  client := Client --hostname=hostname --service=provider.connect-locally
  try:
    block.call client
  finally:
    client.close

wait-established manager/StateManager -> none:
  with-timeout --ms=5_000:
    while manager.state_ != StateManager.STATE-ESTABLISHED: sleep --ms=20

/** Lets a peer claim the names of the given $records while the $manager is probing. */
cause-conflict manager/StateManager records/List -> none:
  with-timeout --ms=2_000:
    while not (manager.event: manager.current is Probing): sleep --ms=5
  packet := dns-helper.encode-mdns-packet [] records --is-response
  manager.process-packet (dns-helper.parse packet) --source=PEER

cause-service-conflict manager/StateManager name/string -> none:
  cause-conflict manager
      [dns.SrvResource "$name.$(TYPE).local" dns.RECORD-SRV 120 true "peer.local" 0 0 1]

instance-names manager/StateManager -> List:
  return manager.services_.map: | s/RegisteredService | s.instance-name

test-different-case-is-same-service:
  with-provider: | provider/MdnsServiceProvider |
    with-client provider "case.local": | client/Client |
      client.register-service TYPE 80 --name="Web"
      client.register-service "_HTTP._tcp" 81 --name="WEB"
      manager/StateManager := provider.managers_["case.local"]
      expect-equals ["Web"] (instance-names manager)
      expect-equals 81 (manager.services_[0] as RegisteredService).port
      expect (client.unregister-service TYPE --name="web")
      expect-equals 0 manager.services-count

test-quota-counts-services:
  with-provider: | provider/MdnsServiceProvider |
    with-client provider "quota.local": | client/Client |
      8.repeat: | i |
        2.repeat: | round |
          client.register-service TYPE 80 --name=(round == 0 ? "name-$i" : "NAME-$i")
      expect-equals 8 provider.managers_["quota.local"].services-count
      expect-throw "QUOTA_EXCEEDED: too many services for client":
        client.register-service TYPE 80 --name="one-more"

test-changed-txt-map-is-announced:
  capture := PacketCapture --port=TEST-PORT
  with-provider: | provider/MdnsServiceProvider |
    with-client provider "txt.local": | client/Client |
      txt := {"version": "1"}
      client.register-service TYPE 80 --name="Web" --txt=txt
      wait-established provider.managers_["txt.local"]
      capture.clear
      // The client uses the same map again.
      txt["version"] = "2"
      client.register-service TYPE 80 --name="Web" --txt=txt
      announcement := capture.wait-for --timeout=(Duration --s=1): | packet/CapturedPacket |
        packet.is-response and packet.all-records.any: it is dns.TxtResource and it.text == ["version=2"]
      expect-not-null announcement
  capture.close

test-default-name-after-hostname-conflict:
  with-provider: | provider/MdnsServiceProvider |
    with-client provider "device.local": | client/Client |
      client.register-service TYPE 80
      cause-conflict provider.managers_["device.local"]
          [dns.AResource "device.local" 120 (net.IpAddress.parse "127.0.0.9") --flush]
      expect-equals "device-2.local" client.hostname
      client.register-service TYPE 81
      expect-equals ["device"] (instance-names provider.managers_["device-2.local"])
      expect (client.unregister-service TYPE)
      expect-equals 0 provider.managers_["device-2.local"].services-count

test-renamed-service-belongs-to-owner:
  with-provider: | provider/MdnsServiceProvider |
    with-client provider "shared.local": | owner/Client |
      with-client provider "shared.local": | other/Client |
        owner.register-service TYPE 80 --name="Web"
        manager/StateManager := provider.managers_["shared.local"]
        cause-service-conflict manager "Web"
        expect-equals ["Web-2"] (instance-names manager)
        expect-throw "PERMISSION_DENIED: service is owned by another client":
          other.register-service TYPE 666 --name="Web-2"
        expect-equals 80 (manager.services_[0] as RegisteredService).port
        // The owner can use both names.
        owner.register-service TYPE 81 --name="Web-2"
        expect-equals 1 manager.services-count
        expect (owner.unregister-service TYPE --name="Web-2")
        expect-equals 0 manager.services-count

test-rename-avoids-own-services:
  with-provider: | provider/MdnsServiceProvider |
    with-client provider "own.local": | client/Client |
      client.register-service TYPE 80 --name="Web-2"
      client.register-service TYPE 81 --name="Web"
      manager/StateManager := provider.managers_["own.local"]
      cause-service-conflict manager "Web"
      expect-equals ["Web-2", "Web-3"] (instance-names manager)
