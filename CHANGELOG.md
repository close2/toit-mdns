# Changelog

## v2.2.0

The state manager now uses the package [statemachine](https://github.com/close2/toit-statemachine), with a class for each state. The packets on the network are the same.

### Memory
- A responder needs about 830 bytes while it probes, instead of 2,100, and no task while it waits. The code gets about 4 KB larger.

### Bug Fixes
- A service that is registered right after another one was updated is announced.
- No answer is sent after the goodbyes of `stop`.
- The old hostname isn't answered anymore after its goodbye in `set-hostname`.

## v2.1.0

### Compatibility
- **Service API**: The minor version of `MdnsService.SELECTOR` is now `3`. Clients of this version need a provider of this version, so update the provider container first. Old clients work with a new provider, but a combined lookup of `PTR` and `TXT` is read as `AAAA`.
- **New errors**: A closed provider throws `"CLOSED"` instead of opening a new socket. Looking up an unsupported record type throws `"INVALID_ARGUMENT"`.

### Security & Memory
- A client can no longer take away the hostname of another client by changing its own hostname several times at once (#19).
- Registering a service with a different case no longer bypasses the quotas (#20).
- A client can no longer change a service of another client that was renamed because of a conflict (#20).
- Fixed leaked sockets and networks when clients connect at the same time, or when opening the socket fails (#19).
- Hostnames of clients that disappear during a request are released (#19).
- TXT entries are encoded once per registration, not for each packet (#20).

### Bug Fixes
- Lookups only ask for, and return, the requested record types. `SRV` lookups also asked for `A`, and `AAAA` lookups also for `TXT` and `PTR` (#17).
- `dns.RECORD-ANY` and `dns.RECORD-CNAME` can be looked up (#17).
- Cached records follow goodbyes and changes even if no lookup is pending (#18).
- The cache is cleared when the socket is replaced (#18).
- Known answers with less than half of their TTL left are not sent (RFC 6762 §7.1) (#18).
- Registering a service again after a hostname conflict updates it instead of adding a second one, and changes to a reused TXT map are announced (#20).
- Renaming a service avoids the names of other services of the same host (#20).
- Goodbyes are sent even if the client is closed in a canceled task (#19).
- The default hostname works if the hostname of the system contains a dot (#21).

## v2.0.0

### Breaking Changes
- **`Client.dns-lookup` error type**: Throws `dns.DnsException` (`"No name record found"` / `"Not a .local name"`) instead of the `"HOST_NOT_FOUND"` string, matching `net.modules.dns.DnsClient`.
- **Service authorization**: Removed `--hostname` from `Client.register-service` and `MdnsService.register` (bumped `MdnsService.SELECTOR` minor version to `2`). Clients can only register services on their own committed hostname and cannot overwrite or unregister services owned by another client.
- **Strict input validation**: `set-hostname`, `register-service`, and `build-txt-list_` validate single-label `.local` hostnames, RFC 6763 §7 service types, 1–63 octet instance names (dots rejected), and RFC 6763 §6 TXT keys/lengths instead of truncating or failing silently during packet encoding.
- **Internal modules moved**: Moved `mdns.net.*` and `mdns.server.*` to `src/private/` (`mdns.private.*`), and moved `src/main.toit` to `examples/provider.toit`.
- **`MdnsServiceProvider.hostname`**: Returns `string?` (`null` instead of `"no-active-check"` when no hostname is active).

### Security & Memory Hardening
- Enforced a 16 KB default byte budget (`--cache-max-bytes`) on `MdnsCache` with sorted earliest-expiry eviction and 2-hop DNS-SD relevance filtering in `QueryEngine`.
- Replaced `NsecResource` type lists with a bounded 32-byte Window 0 `ByteArray` bitmap.
- Added Tier A public-source filtering (and opt-in `--local-prefix-length`) plus per-source legacy unicast rate limiting (4/s).
- Added per-client quotas (8 services, 4 concurrent lookups), per-hostname quota (16 services), and RPC argument/port/timeout validation.
- Fixed `MdnsSocket.close` to close its owned `net.Client` handle.

### RFC 6762 / 6763 Compliance & Bug Fixes
- Added `unregister-service` API and automatic goodbye/cleanup on client close or hostname change.
- Split oversized mDNS messages across packets within UDP MTU (§17), setting `TC` on split Known-Answer queries (§7.2).
- Ignored AAAA records in IPv4-only hostname conflict checks (§9), reset established conflicts to probing instead of defending-then-renaming (§9), deferred lost service tiebreaks (§8.2), and re-announced port/TXT updates without probing (§8.4).
- Delayed shared `PTR` responses by 20–120 ms (§6), attached `NSEC` additionals to positive `A` responses (§6.1), and cancelled deferred `PTR` responses on matching peer replies (§7.4).
- Prevented constructor resource leaks, woke pending lookups on provider close, re-keyed provider managers on rename, skipped goodbye cache entries on lookup, normalized valid UTF-8 `ByteArray` TXT values, and added periodic local IP refresh.
