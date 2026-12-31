import expect show *
import net
import net.udp
import net.modules.dns
import mdns.api.mdns-service show MdnsService
import mdns.private.mdns_socket show MdnsSocket
import .e2e-param show TEST-PORT
import mdns.private.conflict_manager show ConflictManager
import mdns.private.state_manager show StateManager

main:
  test-conflict-resolution
  test-conflict-resolution-with-hyphenated-hostname

test-conflict-resolution:
  print "Testing conflict resolution..."
  network := net.open
  
  socket := MdnsSocket --network=network
  conflict-manager := ConflictManager
  hostname := "test.local"
  local-ip := net.IpAddress.parse "127.0.0.1"
  
  state-manager := StateManager socket conflict-manager hostname local-ip --expected-port=TEST-PORT
  
  // Start the state machine (enters probing)
  state-manager.start
  
  // Simulate an incoming authoritative response for "test.local" (Conflict!)
  // This should trigger a rename to "test-2.local"
  
  // The first probe is sent after 0 to 250 ms, and probing takes 750 ms. Wait
  // until the middle, so slow machines have time.
  sleep (Duration --ms=500)
  
  // Construct conflict packet
  questions := []
  fake-ip := net.IpAddress.parse "1.1.1.1"
  answers := [dns.AResource "test.local" 120 fake-ip --flush=true]
  packet := dns.create-dns-packet questions answers --id=0 --is-response=true --is-authoritative=true
  
  // Inject packet into state machine
  state-manager.process-packet (dns.decode-packet packet --error-name="test")
  
  // Check if renamed
  // We need to wait a moment for the rename logic (it's synchronous but lets be safe)
  expect-equals "test-2.local" state-manager.hostname
  final-hostname := state-manager.hostname
  print "Conflict resolution: OK (Renamed to $final-hostname)"
  
  // Let it run to established
  // Jitter (0-250ms) + 3 probes × 250ms + 2 announcements 1s apart = ~2.5s max.
  print "Waiting for establishment..."
  sleep (Duration --ms=3000)
  
  // Now it should be established with "test-2.local"
  // Setup: Two providers on the SAME PORT (simulating same network)
  // MdnsSocket uses SO_REUSEPORT, so this is allowed.
  port := TEST-PORT
  
  // 1. Start Server A (First claimer)
  // We can verify this by checking if it responds to queries for "test-2.local"
  
  // NOTE: In a real test we would capture the output or mock the socket sending.
  // For now, checking the internal hostname is a good proxy.
  expect-equals "test-2.local" state-manager.hostname
  
  socket.close

test-conflict-resolution-with-hyphenated-hostname:
  print "Testing conflict resolution with hyphenated hostname..."
  network := net.open

  socket := MdnsSocket --network=network
  conflict-manager := ConflictManager
  hostname := "rc-test.local"
  local-ip := net.IpAddress.parse "127.0.0.1"

  state-manager := StateManager socket conflict-manager hostname local-ip --expected-port=TEST-PORT

  state-manager.start
  sleep (Duration --ms=500)

  fake-ip := net.IpAddress.parse "1.1.1.2"
  answers := [dns.AResource hostname 120 fake-ip --flush=true]
  packet := dns.create-dns-packet [] answers --id=0 --is-response=true --is-authoritative=true

  state-manager.process-packet (dns.decode-packet packet --error-name="test")

  expect-equals "rc-test-2.local" state-manager.hostname
  print "Conflict resolution with hyphenated hostname: OK ($(state-manager.hostname))"

  state-manager.stop
  socket.close
