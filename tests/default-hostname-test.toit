import expect show *

import mdns.client show Client
import mdns.private.names as names

main:
  test-to-local-hostname
  test-default-is-valid

test-to-local-hostname:
  {
    "esp32": "esp32.local",
    "MacBook.local": "MacBook.local",
    "printer.example.com": "printer.local",
    "": "toit.local",
    ".example.com": "toit.local",
    "x" * 70: "$("x" * 63).local",
  }.do: | system-hostname/string expected/string |
    hostname := names.to-local-hostname system-hostname
    expect-equals expected hostname
    names.validate-hostname hostname

test-default-is-valid:
  names.validate-hostname Client.DEFAULT-HOSTNAME
