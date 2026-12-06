/**
ESP32 H8 client container #2: Connects to shared `mdns` service container,
checks shared hostname, `PERMISSION_DENIED` on foreign service overwrite,
per-client registration quota (`<= 8`), and `unregister-service`.
*/

import mdns.client show Client
import .hw-common

main:
  print "=== H8 C2 starting ==="
  runner := HwRunner
  c2 := Client --hostname="hw8-shared.local"
  try:
    host := c2.hostname
    runner.check (host == "hw8-shared.local") "H8-C2 shared hostname hw8-shared.local" "got=$host"

    // Attempt to overwrite C1's service on the same hostname.
    perm-err := catch:
      c2.register-service "_hwmc._tcp" 9999 --name="C1Svc"
    perm-ok := perm-err != null and "$perm-err".contains "PERMISSION_DENIED"
    runner.check perm-ok "H8-C2 foreign service overwrite rejected" "err=$perm-err"

    // Fill per-client quota (8 services), verify 9th throws QUOTA_EXCEEDED.
    8.repeat: | i |
      c2.register-service "_hwmc._tcp" (8200 + i) --name="C2Svc$i"
    quota-err := catch:
      c2.register-service "_hwmc._tcp" 8299 --name="C2Svc8"
    quota-ok := quota-err != null and "$quota-err".contains "QUOTA_EXCEEDED"
    runner.check quota-ok "H8-C2 per-client quota (8) enforced" "err=$quota-err"

    unreg-ok := c2.unregister-service "_hwmc._tcp" --name="C2Svc7"
    runner.check unreg-ok "H8-C2 unregister-service returned true"
  finally:
    c2.close
    runner.summary "H8-C2"
