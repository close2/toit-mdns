/**
ESP32 H8 client container #1: Claims shared hostname `hw8-shared.local` and
registers `C1Svc._hwmc._tcp`.

Uninstall this container while `h8-observer-b.toit` is listening to verify
automatic `TTL=0` goodbye emission upon RPC client disconnect.
*/

import mdns.client show Client
import .hw-common

main:
  print "=== H8 C1 starting ==="
  c1 := Client --hostname="hw8-shared.local"
  c1.register-service "_hwmc._tcp" 8081 --name="C1Svc" --txt={"from": "c1"}
  hw-pass "H8-C1 registered C1Svc" "host=$(c1.hostname)"
  // Keep running so H8-C2 and container uninstall can exercise shared state.
  sleep --ms=45_000
  c1.close
