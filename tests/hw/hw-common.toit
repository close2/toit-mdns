/**
Shared synchronization and assertion helpers for paired ESP32 hardware tests.

Uses an isolated UDP multicast group (`239.255.77.88:55354`) so control
traffic never interferes with mDNS port `5353` packet captures.
*/

import net
import net.udp

SYNC-GROUP ::= net.IpAddress #[239, 255, 77, 88]
SYNC-PORT ::= 55354

/** Records a passing hardware check. */
hw-pass label/string detail/string="" -> none:
  if detail.is-empty:
    print "PASS: $label"
  else:
    print "PASS: $label ($detail)"

/** Records a failing hardware check. */
hw-fail label/string detail/string="" -> none:
  if detail.is-empty:
    print "FAIL: $label"
  else:
    print "FAIL: $label ($detail)"

/** Asserts $cond and prints a PASS/FAIL line. Returns $cond. */
hw-check cond/bool label/string detail/string="" -> bool:
  if cond:
    hw-pass label detail
  else:
    hw-fail label detail
  return cond

/** Tracks overall pass/fail counts for a hardware test script. */
class HwRunner:
  passed/int := 0
  failed/int := 0

  /** Checks $cond and updates counters. */
  check cond/bool label/string detail/string="" -> bool:
    if (hw-check cond label detail):
      passed++
      return true
    failed++
    return false

  /** Prints the final suite summary line. */
  summary suite/string -> none:
    status := failed == 0 ? "PASS" : "FAIL"
    print "$status: SUITE $suite finished (passed=$passed failed=$failed)"

/** Control barrier between Device A and Device B. */
class HwSync:
  network/net.Client
  socket_/udp.MulticastSocket
  target_/net.SocketAddress
  peer-addr_/net.SocketAddress? := null

  constructor:
    network = net.open
    target_ = net.SocketAddress SYNC-GROUP SYNC-PORT
    socket_ = network.udp-open-multicast
        --port=SYNC-PORT
        --reuse-address
        --reuse-port
        --loopback=false
    socket_.multicast-add-membership SYNC-GROUP

  /**
  Exchanges $payload with $peer-role on barrier $phase.

  Uses multicast only until peer IP is learned, then switches to unicast UDP so
  zero extra multicast frames compete with mDNS on Wi-Fi DTIM queues.
  */
  barrier phase/string my-role/string peer-role/string payload/string=""
      --timeout-ms/int=25_000 -> Map:
    msg := "$phase|$my-role|$payload".to-byte-array
    done := false
    peer-payload/string? := null
    peer-ip/net.IpAddress? := null
    dest := peer-addr_ ? peer-addr_ : target_
    tx-interval-ms := peer-addr_ ? 350 : 150

    sender := task::
      try:
        while not done:
          catch: socket_.send (udp.Datagram msg dest)
          sleep --ms=tx-interval-ms
      finally:
        // Cancelled on exit.

    try:
      deadline := Time.monotonic-us + timeout-ms * 1000
      while Time.monotonic-us < deadline:
        rem-ms := (deadline - Time.monotonic-us) / 1000
        if rem-ms <= 0: break
        step-ms := min rem-ms 250
        dg/udp.Datagram? := null
        catch --unwind=(: it != DEADLINE-EXCEEDED-ERROR):
          with-timeout (Duration --ms=step-ms):
            dg = socket_.receive
        if dg == null: continue
        text := dg.data.to-string-non-throwing
        parts := text.split "|"
        if parts.size >= 3 and parts[0] == phase and parts[1] == peer-role:
          peer-payload = parts[2]
          peer-ip = dg.address.ip
          peer-addr_ = net.SocketAddress peer-ip SYNC-PORT
          break
    finally:
      done = true
      sender.cancel

    if peer-ip == null:
      throw "SYNC_TIMEOUT: phase=$phase waiting for $peer-role"

    // Send 3 fast unicast copies directly to peer so both exit the barrier cleanly.
    final-dest := peer-addr_ ? peer-addr_ : target_
    3.repeat:
      catch: socket_.send (udp.Datagram msg final-dest)
      sleep --ms=25

    return {"payload": peer-payload, "ip": peer-ip}

  /** Closes the sync socket and owned network interface. */
  close -> none:
    catch: socket_.close
    catch: network.close
