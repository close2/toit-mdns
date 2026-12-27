/**
mDNS state management and RFC 6762 / RFC 6763 compliant responder.

Manages the lifecycle of hostname claims and service registrations through
a state machine: `PROBING -> ANNOUNCING -> ESTABLISHED`. See $ManagerState for
the classes of the states.
*/

import log
import net
import net.modules.dns
import statemachine show *

import .mdns-socket
import .dns-helper as dns
import .ip-scope as ip-scope
import .names as names
import .conflict-manager

class DeferredRecord_:
  record/dns.Resource
  rate-key/string
  due-us/int
  additionals/List

  constructor .record .rate-key .due-us .additionals=[]:

/**
mDNS state machine managing hostname claims, service announcements,
conflict defense, restricted-form `NSEC` negative responses, and
rate-limited / deferred multicast transmission.

The machine has no state until $start is called, and after $stop.
*/
class StateManager extends Machine:
  /// Currently probing for name availability.
  static STATE-PROBING ::= 0
  /// Successfully probed, announcing presence.
  static STATE-ANNOUNCING ::= 1
  /// Stable state, responding to queries and defending name.
  static STATE-ESTABLISHED ::= 2
  /// Not started, or stopped.
  static STATE-STOPPED ::= 3

  static CONFLICT-RATE-LIMIT-THRESHOLD_ ::= 15
  static CONFLICT-RATE-LIMIT-WINDOW-US_ ::= 10_000_000  // 10 seconds.
  static CONFLICT-RATE-LIMIT-DELAY-MS_ ::= 5_000        // 5 seconds.

  /// Per-record multicast rate limit (RFC 6762 §6: at most once per second).
  static MULTICAST-RATE-LIMIT-WINDOW-US_ ::= 1_000_000
  /// Probe-defense rate limit exception (RFC 6762 §6: at most once per 250ms).
  static PROBE-DEFENSE-RATE-LIMIT-US_ ::= 250_000
  /// Quarter of longest emitted TTL (4500s / 4), used for RFC 6762 §5.4 QU decisions.
  static MAX-QU-MULTICAST-WINDOW-US_ ::= 4500 * 250_000
  /// Upper bound on queued deferred multicast records.
  static MAX-DEFERRED-RECORDS_ ::= 64
  /// Maximum legacy/unicast replies per second to a single source IP.
  static MAX-UNICAST-PER-SOURCE-PER-SEC_ ::= 4
  /// Upper bound on tracked source IPs for unicast rate limiting.
  static MAX-UNICAST-RATE-SOURCES_ ::= 16

  socket_/MdnsSocket := ?
  conflict-manager_/ConflictManager
  local-ip_/net.IpAddress := ?
  hostname_/string := ?
  expected-port_/int
  local-prefix-length_/int?
  on-rename_/Lambda?

  conflict-count_/int := 0
  conflict-window-start_/int := 0

  last-multicast-times_/Map := {:}  // rate-key -> monotonic-us
  unicast-source-rates_/Map := {:}  // source-ip -> [window-start-us, count]

  services_/List := []  // List<RegisteredService>

  host-a-probe_/dns.AResource? := null
  host-a-120_/dns.AResource? := null
  host-a-10_/dns.AResource? := null
  host-goodbye_/dns.AResource? := null
  host-a-rate-key_/string := ""
  host-nsec-rate-key_/string := ""

  /** Number of registered services. Exposed for tests. */
  services-count -> int:
    return services_.size

  /** The phase, one of the `STATE-*` constants. Exposed for tests. */
  state_ -> int:
    return event: active_ ? active_.phase : STATE-STOPPED

  /** The current state, or null if the machine is stopped. Must be used in $event. */
  active_ -> ManagerState?:
    state := current
    return state and (state as ManagerState)

  /**
  Creates a new $StateManager.
  The $hostname must end with `.local` (case-insensitive).
  */
  constructor .socket_ .conflict-manager_ hostname/string .local-ip_
      --expected-port/int=5353
      --local-prefix-length/int?=null
      --on-rename/Lambda?=null:
    assert: names.validate-hostname hostname
    hostname_ = hostname
    expected-port_ = expected-port
    local-prefix-length_ = local-prefix-length
    on-rename_ = on-rename
    rebuild-host-records_

  rebuild-host-records_ -> none:
    lower := hostname_.to-ascii-lower
    host-a-probe_ = dns.AResource hostname_ 120 local-ip_
    host-a-120_ = dns.AResource hostname_ 120 local-ip_ --flush
    host-a-10_ = dns.AResource hostname_ 10 local-ip_
    host-goodbye_ = dns.AResource hostname_ 0 local-ip_
    host-a-rate-key_ = "$lower:$(dns.RECORD-A)"
    host-nsec-rate-key_ = "$lower:$(dns.RECORD-NSEC)"

  /**
  Updates the socket and local IP after a network interface recovery and
  restarts probing per RFC 6762 §8.1.
  */
  update-network socket/MdnsSocket local-ip/net.IpAddress -> none:
    event:
      old-ip := local-ip_
      socket_ = socket
      local-ip_ = local-ip
      rebuild-host-records_
      if active_:
        if old-ip != local-ip: active_.withdraw [dns.AResource hostname_ 0 old-ip]
        active_.become WaitingToProbe

  /**
  Registers a DNS-SD service to be probed and announced.
  */
  register-service type/string port/int -> none
      --txt/Map?=null
      --name/string?=null:
    assert: names.validate-service-type type
    if name: assert: names.validate-instance-name name
    assert: names.validate-txt txt
    // Encode the map now. The caller might change it later.
    txt-entries := build-txt-list_ txt
    event:
      instance-name := name or hostname_[..hostname_.size - 6]
      // Dedup across reconnects: match both original-instance-name and the
      // conflict-renamed instance-name so re-registering after a rename keeps
      // the conflict-resolved name stable without duplicating entries.
      services_.size.repeat: | i |
        existing/RegisteredService := services_[i]
        if existing.matches type instance-name:
          if existing.port == port and existing.txt == txt-entries: return
          services_[i] = RegisteredService type existing.original-instance-name existing.instance-name port txt-entries
          if active_: active_.announce-change
          return
      services_.add (RegisteredService type instance-name instance-name port txt-entries)
      if active_: active_.become WaitingToProbe

  /**
  Unregisters a previously registered service, sending voluntary `TTL=0`
  goodbye records if currently announcing or established.
  */
  unregister-service type/string --name/string?=null -> bool:
    event:
      target-name := name or hostname_[..hostname_.size - 6]
      services_.size.repeat: | i |
        s/RegisteredService := services_[i]
        if s.matches type target-name:
          services_.remove --at=i
          if active_: active_.withdraw (service-goodbye-records_ s)
          return true
    return false

  /**
  Returns the instance name with which the service was registered.

  A service that was renamed because of a conflict is found by both of its
    names. Returns $name if there is no such service.
  */
  registered-instance-name type/string name/string -> string:
    services_.do: | s/RegisteredService |
      if s.matches type name: return s.original-instance-name
    return name

  /** Starts the state machine by entering the probing phase. */
  start -> none:
    event:
      if active_: active_.become WaitingToProbe
      else: super WaitingToProbe

  /**
  Stops probing/announcing, cancels background work, and sends voluntary
  `TTL=0` goodbye records (RFC 6762 §10.1) if ownership was announced.
  */
  stop -> none:
    event:
      try:
        if active_: active_.withdraw goodbye-records_
      finally:
        super

  /**
  Updates the hostname and restarts probing if it changed.
  */
  set-hostname new-hostname/string -> none:
    assert: names.validate-hostname new-hostname
    event:
      if dns.name-equals hostname_ new-hostname: return
      if active_:
        active_.withdraw [host-goodbye_]
        active_.become WaitingToProbe
      hostname_ = new-hostname
      rebuild-host-records_

  /**
  Processes an incoming mDNS packet for conflict detection, tiebreaking,
  and query responses.
  */
  process-packet decoded/dns.DecodedPacket --source/net.SocketAddress?=null -> none:
    if source and not (ip-scope.is-local-source source.ip local-ip_ --prefix-length=local-prefix-length_):
      return
    if not dns.is-valid-mdns-message decoded: return

    // RFC 6762 §6 (source port): Reject responses not from the expected mDNS port.
    if decoded.is-response and source:
      if source.port != expected-port_: return

    event:
      state := active_
      if state: state.process-packet decoded --source=source

  /** Whether $decoded has a probe for our hostname that wins against ours (RFC 6762 §8.2). */
  loses-hostname-tiebreak_ decoded/dns.DecodedPacket -> bool:
    if not dns.is-probe-for decoded hostname_: return false
    cmp := dns.compare-probe-tiebreak [host-a-probe_] decoded.authorities hostname_
    return cmp != null and cmp < 0

  /** Whether $decoded has a probe for the service $s that wins against ours (RFC 6762 §8.2). */
  loses-service-tiebreak_ s/RegisteredService decoded/dns.DecodedPacket -> bool:
    if not dns.is-probe-for decoded s.full-name: return false
    our-srv-records := [
      dns.SrvResource s.full-name dns.RECORD-SRV 120 false hostname_ 0 0 s.port,
      dns.TxtResource s.full-name 4500 false s.txt,
    ]
    cmp := dns.compare-probe-tiebreak our-srv-records decoded.authorities s.full-name
    return cmp != null and cmp < 0

  /** Whether somebody else uses our hostname, in any response section (RFC 6762 §9). */
  has-hostname-conflict_ decoded/dns.DecodedPacket -> bool:
    if not dns.is-authoritative-response-for decoded hostname_: return false
    dns.do-response-records-for decoded hostname_: | res/dns.Resource |
      if res.type == dns.RECORD-A and res is dns.AResource:
        if (res as dns.AResource).address != local-ip_: return true
    return false

  /** Whether somebody else uses the name of the service $s (RFC 6762 §8 / §9). */
  has-service-conflict_ s/RegisteredService decoded/dns.DecodedPacket -> bool:
    if not dns.is-authoritative-response-for decoded s.full-name: return false
    dns.do-response-records-for decoded s.full-name: | res/dns.Resource |
      if res.type == dns.RECORD-SRV and res is dns.SrvResource:
        srv := res as dns.SrvResource
        if not (dns.name-equals srv.value hostname_) or srv.port != s.port: return true
    return false

  has-relevant-question_ query/dns.DecodedPacket -> bool:
    if dns.is-query-for query hostname_: return true
    n := services_.size
    n.repeat: | i |
      s/RegisteredService := services_[i]
      if dns.is-query-for query s.full-name: return true
      if dns.is-query-for query s.type-domain: return true
    return dns.is-query-for query "_services._dns-sd._udp.local"

  /** Whether there were too many conflicts recently (RFC 6762 §8.1). */
  is-rate-limited_ -> bool:
    now := Time.monotonic-us
    if now - conflict-window-start_ > CONFLICT-RATE-LIMIT-WINDOW-US_:
      conflict-count_ = 0
      conflict-window-start_ = now
    return conflict-count_ >= CONFLICT-RATE-LIMIT-THRESHOLD_

  /** Chooses a new hostname. The caller must restart probing. */
  handle-hostname-conflict_ -> none:
    record-conflict_
    candidate := conflict-manager_.resolve-probing-conflict hostname_
    if on-rename_:
      candidate = on-rename_.call hostname_ candidate
    hostname_ = candidate
    rebuild-host-records_

  /** Chooses a new name for the service with index $i. The caller must restart probing. */
  handle-service-conflict_ i/int -> none:
    record-conflict_
    s/RegisteredService := services_[i]
    new-instance := conflict-manager_.resolve-probing-conflict s.instance-name
    // Don't take the name of another service of this host.
    while services_.any (: it != s and it.matches s.type new-instance):
      new-instance = conflict-manager_.resolve-probing-conflict new-instance
    services_[i] = RegisteredService s.type s.original-instance-name new-instance s.port s.txt
    log.warn "Service-instance renamed"
        --tags={"old": s.instance-name, "new": new-instance}

  record-conflict_ -> none:
    now := Time.monotonic-us
    if now - conflict-window-start_ > CONFLICT-RATE-LIMIT-WINDOW-US_:
      conflict-count_ = 0
      conflict-window-start_ = now
    conflict-count_++

  send-probe_ -> none:
    if socket_.is-closed: return
    max-size := socket_.max-payload-size
    // Group each name's Question with its Authority records so split probes
    // keep matching Questions and Authorities together per RFC 6762 §8.2.
    groups := [
      [
        [dns.Question hostname_ dns.RECORD-ANY --unicast-ok],
        [host-a-probe_],
      ],
    ]
    services_.do: | s/RegisteredService |
      groups.add [
        [dns.Question s.full-name dns.RECORD-ANY --unicast-ok],
        [
          dns.SrvResource s.full-name dns.RECORD-SRV 120 false hostname_ 0 0 s.port,
          dns.TxtResource s.full-name 4500 false s.txt,
        ],
      ]

    batch-q := []
    batch-auth := []
    groups.do: | group/List |
      gq := group[0] as List
      ga := group[1] as List
      if not batch-q.is-empty:
        cand-q := batch-q.copy
        cand-q.add-all gq
        cand-auth := batch-auth.copy
        cand-auth.add-all ga
        fits := false
        catch:
          pkts := dns.encode-mdns-packets cand-q []
              --is-response=false
              --authorities=cand-auth
              --max-size=max-size
          fits = pkts.size == 1
        if fits:
          batch-q = cand-q
          batch-auth = cand-auth
        else:
          send-raw_ --queries=batch-q --records=[] --no-is-response --authorities=batch-auth
          batch-q = gq.copy
          batch-auth = ga.copy
      else:
        batch-q.add-all gq
        batch-auth.add-all ga
    if not batch-q.is-empty:
      send-raw_ --queries=batch-q --records=[] --no-is-response --authorities=batch-auth

  build-full-announcement-records_ -> List:
    answers := [host-a-120_]
    services_.do: | s/RegisteredService |
      answers.add (dns.StringResource s.type-domain dns.RECORD-PTR 4500 false s.full-name)
      answers.add (dns.SrvResource s.full-name dns.RECORD-SRV 120 true hostname_ 0 0 s.port)
      answers.add (dns.TxtResource s.full-name 4500 true s.txt)
    return answers

  send-announcement_ -> none:
    if socket_.is-closed: return
    answers := build-full-announcement-records_
    now := Time.monotonic-us
    answers.do: | rec/dns.Resource |
      last-multicast-times_[record-rate-key_ rec] = now
    send-raw_ --queries=[] --records=answers --is-response --is-authoritative

  goodbye-records_ -> List:
    records := [host-goodbye_]
    services_.do: records.add-all (service-goodbye-records_ it)
    return records

  service-goodbye-records_ s/RegisteredService -> List:
    return [
      dns.StringResource s.type-domain dns.RECORD-PTR 0 false s.full-name,
      dns.SrvResource s.full-name dns.RECORD-SRV 0 false hostname_ 0 0 s.port,
      dns.TxtResource s.full-name 0 false s.txt,
    ]

  was-multicast-within-quarter-ttl_ rec/dns.Resource ttl-s/int now/int -> bool:
    last := last-multicast-times_.get (record-rate-key_ rec)
    if not last: return false
    return (now - last) < (ttl-s * 250_000)

  record-rate-key_ rec/dns.Resource -> string:
    if rec.type == dns.RECORD-A and (dns.name-equals rec.name hostname_):
      return host-a-rate-key_
    if rec.type == dns.RECORD-NSEC and (dns.name-equals rec.name hostname_):
      return host-nsec-rate-key_
    owner := rec.name.to-ascii-lower
    if rec.type == dns.RECORD-PTR and rec is dns.StringResource:
      return "$owner:$(rec.type):$((rec as dns.StringResource).value.to-ascii-lower)"
    return "$owner:$(rec.type)"

  /**
  Sends a response to a query, handling QU/legacy unicast, Known-Answer
  Suppression (RFC 6762 §7.1), restricted-form `NSEC` negative answers
  (RFC 6762 §6.1), and rate-limited / deferred multicast transmission.

  The multicast answers are sent by the $claim.
  */
  send-response_ claim/Claim query/dns.DecodedPacket? --source/net.SocketAddress?=null -> none:
    if socket_.is-closed: return
    unicast-answers := []
    unicast-additionals := []
    multicast-answers := []
    multicast-additionals := []
    legacy-query := source != null and source.port != expected-port_
    is-probe-query := query != null and not query.authorities.is-empty
    now := Time.monotonic-us

    // 1. Hostname A record + restricted-form NSEC for unsupported types (e.g. AAAA).
    q-host := find-question_ query hostname_ dns.RECORD-A
    if q-host:
      host-answer := legacy-query ? host-a-10_ : host-a-120_
      if not query or not dns.has-known-answer query hostname_ dns.RECORD-A 120 --record=host-answer:
        // Probe defenses are always multicast so co-hosted SO_REUSEPORT sockets
        // and LAN peers reliably observe the defense (RFC 6762 §6 / §8).
        use-unicast := legacy-query or
            (not is-probe-query and source != null and q-host.unicast-ok and
                (was-multicast-within-quarter-ttl_ host-answer 120 now))
        ans-target := use-unicast ? unicast-answers : multicast-answers
        add-target := use-unicast ? unicast-additionals : multicast-additionals
        add-unique-record_ ans-target host-answer
        // RFC 6762 §6.1: Include restricted-form NSEC as additional on positive A answers.
        nsec-ttl := legacy-query ? 10 : 120
        add-unique-record_ add-target
            (dns.NsecResource hostname_ nsec-ttl (not legacy-query) hostname_ [dns.RECORD-A])
    else if not query:
      add-unique-record_ multicast-answers host-a-120_

    q-host-neg := find-negative-question_ query hostname_ [dns.RECORD-A]
    if q-host-neg:
      nsec-ttl := legacy-query ? 10 : 120
      nsec := dns.NsecResource hostname_ nsec-ttl (not legacy-query) hostname_ [dns.RECORD-A]
      if not dns.has-known-answer query hostname_ dns.RECORD-NSEC 120 --record=nsec:
        use-unicast := legacy-query or
            (not is-probe-query and source != null and q-host-neg.unicast-ok and
                (was-multicast-within-quarter-ttl_ nsec 120 now))
        add-unique-record_ (use-unicast ? unicast-answers : multicast-answers) nsec

    // 2. Registered Services.
    services-snapshot-size := services_.size
    services-snapshot-size.repeat: | i |
      s/RegisteredService := services_[i]
      q-ptr := find-question_ query s.type-domain dns.RECORD-PTR
      q-meta := find-question_ query "_services._dns-sd._udp.local" dns.RECORD-PTR

      ptr-ttl := legacy-query ? 10 : 4500
      srv-ttl := legacy-query ? 10 : 120
      txt-ttl := legacy-query ? 10 : 4500
      host-ttl := legacy-query ? 10 : 120
      additional-flush := not legacy-query

      if q-meta:
        meta-answer := dns.StringResource
            "_services._dns-sd._udp.local"
            dns.RECORD-PTR
            ptr-ttl
            false
            s.type-domain
        if not (query and dns.has-known-answer query "_services._dns-sd._udp.local" dns.RECORD-PTR 4500 --record=meta-answer):
          use-unicast := legacy-query or
              (not is-probe-query and source != null and q-meta.unicast-ok and
                  (was-multicast-within-quarter-ttl_ meta-answer 4500 now))
          add-unique-record_ (use-unicast ? unicast-answers : multicast-answers) meta-answer

      if q-ptr:
        ptr-answer := dns.StringResource s.type-domain dns.RECORD-PTR ptr-ttl false s.full-name
        ptr-suppressed := query and
            dns.has-known-answer query s.type-domain dns.RECORD-PTR 4500 --record=ptr-answer
        if not ptr-suppressed:
          use-unicast := legacy-query or
              (not is-probe-query and source != null and q-ptr.unicast-ok and
                  (was-multicast-within-quarter-ttl_ ptr-answer 4500 now))
          ans-target := use-unicast ? unicast-answers : multicast-answers
          add-target := use-unicast ? unicast-additionals : multicast-additionals
          add-unique-record_ ans-target ptr-answer
          // RFC 6763 §12.1: Include SRV, TXT, and A in the Additional Record Section.
          add-unique-record_ add-target (dns.SrvResource s.full-name dns.RECORD-SRV srv-ttl additional-flush hostname_ 0 0 s.port)
          add-unique-record_ add-target (dns.TxtResource s.full-name txt-ttl additional-flush s.txt)
          add-unique-record_ add-target (legacy-query ? host-a-10_ : host-a-120_)

      q-srv := find-question_ query s.full-name dns.RECORD-SRV
      q-txt := find-question_ query s.full-name dns.RECORD-TXT
      if q-srv or q-txt:
        srv-rec := dns.SrvResource s.full-name dns.RECORD-SRV srv-ttl additional-flush hostname_ 0 0 s.port
        txt-rec := dns.TxtResource s.full-name txt-ttl additional-flush s.txt
        srv-suppressed := q-srv != null and query != null and
            (dns.has-known-answer query s.full-name dns.RECORD-SRV 120 --record=srv-rec)
        txt-suppressed := q-txt != null and query != null and
            (dns.has-known-answer query s.full-name dns.RECORD-TXT 4500 --record=txt-rec)

        want-srv := q-srv != null and not srv-suppressed
        want-txt := q-txt != null and not txt-suppressed
        if want-srv or want-txt:
          srv-ok := not want-srv or (q-srv.unicast-ok and (was-multicast-within-quarter-ttl_ srv-rec 120 now))
          txt-ok := not want-txt or (q-txt.unicast-ok and (was-multicast-within-quarter-ttl_ txt-rec 4500 now))
          use-unicast := legacy-query or (not is-probe-query and source != null and srv-ok and txt-ok)
          ans-target := use-unicast ? unicast-answers : multicast-answers
          add-target := use-unicast ? unicast-additionals : multicast-additionals
          if want-srv: add-unique-record_ ans-target srv-rec
          if want-txt: add-unique-record_ ans-target txt-rec
          // RFC 6763 §12.2: Include target host address in the Additional Record Section.
          add-unique-record_ add-target (legacy-query ? host-a-10_ : host-a-120_)

      q-srv-neg := find-negative-question_ query s.full-name [dns.RECORD-SRV, dns.RECORD-TXT]
      if q-srv-neg:
        nsec-ttl := legacy-query ? 10 : 120
        nsec := dns.NsecResource s.full-name nsec-ttl additional-flush s.full-name [dns.RECORD-TXT, dns.RECORD-SRV]
        if not dns.has-known-answer query s.full-name dns.RECORD-NSEC 120 --record=nsec:
          use-unicast := legacy-query or
              (not is-probe-query and source != null and q-srv-neg.unicast-ok and
                  (was-multicast-within-quarter-ttl_ nsec 120 now))
          add-unique-record_ (use-unicast ? unicast-answers : multicast-answers) nsec

    if not unicast-answers.is-empty and source:
      if allow-unicast-reply_ source now:
        filtered-uni-add := unicast-additionals.filter: | r/dns.Resource |
          not (unicast-answers.any (: dns.resource-equals it r))
        id := query ? query.id : 0
        questions := legacy-query and query ? query.questions : []
        send-raw_
            --queries=questions
            --records=unicast-answers
            --additionals=filtered-uni-add
            --id=id
            --is-response
            --is-authoritative
            --target=source

    if not multicast-answers.is-empty:
      filtered-mcast-add := multicast-additionals.filter: | r/dns.Resource |
        not (multicast-answers.any (: dns.resource-equals it r))
      // RFC 6762 §6: Probe defenses are permitted at 250ms intervals;
      // normal multicast responses are limited to 1s intervals.
      // Shared-record (PTR) answers SHOULD be delayed 20-120ms.
      min-interval := is-probe-query ? PROBE-DEFENSE-RATE-LIMIT-US_ : MULTICAST-RATE-LIMIT-WINDOW-US_
      has-shared := multicast-answers.any: | r/dns.Resource | r.type == dns.RECORD-PTR
      delay-us := (not is-probe-query and has-shared) ? (20_000 + (random 101) * 1_000) : 0
      claim.enqueue-or-send multicast-answers now
          --additionals=filtered-mcast-add
          --min-interval-us=min-interval
          --delay-us=delay-us

  add-unique-record_ list/List record/dns.Resource -> none:
    if list.any (: dns.resource-equals it record): return
    list.add record

  allow-unicast-reply_ source/net.SocketAddress now/int -> bool:
    key := source.ip.stringify
    entry/List? := unicast-source-rates_.get key
    if not entry or (now - (entry[0] as int)) >= 1_000_000:
      if not entry and unicast-source-rates_.size >= MAX-UNICAST-RATE-SOURCES_:
        oldest-k/string? := null
        oldest-t := int.MAX
        unicast-source-rates_.do: | k v/List |
          if (v[0] as int) < oldest-t:
            oldest-t = v[0] as int
            oldest-k = k
        if oldest-k: unicast-source-rates_.remove oldest-k
      unicast-source-rates_[key] = [now, 1]
      return true
    count := entry[1] as int
    if count >= MAX-UNICAST-PER-SOURCE-PER-SEC_: return false
    entry[1] = count + 1
    return true

  send-raw_ -> none
      --queries/List
      --records/List
      --id/int=0
      --is-response/bool
      --is-authoritative/bool=false
      --authorities/List=[]
      --additionals/List=[]
      --target/net.SocketAddress?=null:
    if socket_.is-closed: return
    packets/List? := null
    encode-err := catch:
      packets = dns.encode-mdns-packets queries records
          --id=id
          --is-response=is-response
          --is-authoritative=is-authoritative
          --authorities=authorities
          --additionals=additionals
          --max-size=socket_.max-payload-size
    if encode-err or not packets:
      record-names := records.map: | r/dns.Resource | r.name
      log.error "mDNS encode failed" --tags={"error": encode-err, "records": record-names}
      return
    packets.do: | packet/ByteArray |
      send-err := catch:
        if target:
          socket_.send packet target
        else:
          socket_.send packet
      if send-err:
        log.debug "mDNS send skipped" --tags={"error": send-err}

  prune-last-multicast-times_ now/int -> none:
    if last-multicast-times_.size <= 32: return
    last-multicast-times_.filter --in-place: | _ timestamp/int |
      (now - timestamp) < MAX-QU-MULTICAST-WINDOW-US_

  find-question_ query/dns.DecodedPacket? name/string type/int -> dns.Question?:
    if not query: return null
    query.questions.do: | q/dns.Question |
      if (dns.name-equals q.name name) and (q.type == type or q.type == dns.RECORD-ANY):
        return q
    return null

  find-negative-question_ query/dns.DecodedPacket? name/string owned-types/List -> dns.Question?:
    if not query: return null
    query.questions.do: | q/dns.Question |
      if (dns.name-equals q.name name) and q.type != dns.RECORD-ANY and not (owned-types.contains q.type):
        return q
    return null

  /** Returns the current (possibly conflict-renamed) hostname. */
  hostname -> string:
    return hostname_

  /**
  Encodes a DNS-SD TXT map into RFC 6763 §6.4 `<character-string>` entries:
  - Empty / null map -> `[""]` (single empty string per RFC 6763 §6.1).
  - `v == false` -> key omitted.
  - `v == null` or `v == true` -> `"key"` (boolean / no-value attribute without `=`).
  - `v is ByteArray` -> binary `key=<raw bytes>` `ByteArray` clamped to 255 octets.
  - Other values -> `"key=value"` clamped to 255 octets.
  */
  build-txt-list_ txt/Map? -> List:
    if not txt or txt.is-empty: return [""]
    list := []
    txt.do: | k v |
      key-str := "$k"
      if key-str.is-empty or key-str.size > 255: continue.do
      if v == false: continue.do
      if v == null or v == true:
        list.add key-str
      else if v is ByteArray:
        prefix := "$key-str=".to-byte-array
        raw := v as ByteArray
        if prefix.size + raw.size > 255:
          throw "INVALID_TXT: entry for '$key-str' exceeds 255 octets"
        combined := prefix + raw
        list.add (combined.is-valid-string-content ? combined.to-string : combined)
      else:
        entry := "$key-str=$v"
        if entry.size > 255:
          throw "INVALID_TXT: entry for '$key-str' exceeds 255 octets"
        list.add entry
    return list.is-empty ? [""] : list

/**
A state of a $StateManager.

- $WaitingToProbe: before the first probe. $Deferring comes before it, if another
  host won a tiebreak.
- $Probing: at least one probe was sent.
- $Announcing, $Established: inside of a $Claim.
*/
abstract class ManagerState extends State:
  constructor --outer/State?=null: super --outer=outer

  manager -> StateManager: return machine as StateManager

  /** One of the `StateManager.STATE-*` constants. */
  abstract phase -> int

  abstract process-packet decoded/dns.DecodedPacket --source/net.SocketAddress? -> none

  /** Sends the goodbye $records, if the names were announced. */
  withdraw records/List -> none:

  /** Called when the data of a service has changed, but not its name. */
  announce-change -> none: become WaitingToProbe

/** A state in which the names don't belong to us yet. */
abstract class UnclaimedState extends ManagerState:
  phase: return StateManager.STATE-PROBING

  process-packet decoded/dns.DecodedPacket --source/net.SocketAddress? -> none:
    // RFC 6762 §8.5: Responses received before the first probe packet is
    // sent MUST be silently ignored.
    if manager.loses-hostname-tiebreak_ decoded: defer_ manager.hostname_

  defer_ name/string -> none:
    log.info "Probe tiebreak lost, deferring" --tags={"name": name}
    manager.record-conflict_
    become Deferring

/** Another host won the tiebreak. Gives it time to claim the name (RFC 6762 §8.2). */
class Deferring extends UnclaimedState:
  enter: after --s=1:: become WaitingToProbe

/** The random delay before the first probe (RFC 6762 §8.1). Longer after many conflicts. */
class WaitingToProbe extends UnclaimedState:
  enter:
    is-limited := manager.is-rate-limited_
    delay-ms := (random 251) + (is-limited ? StateManager.CONFLICT-RATE-LIMIT-DELAY-MS_ : 0)
    after --ms=delay-ms:: become Probing
    // Last, as logging can be interrupted if the client that caused the change is canceled.
    if is-limited:
      log.warn "Rate limiting: too many conflicts" --tags={"count": manager.conflict-count_}

/** Sends three probes. */
class Probing extends UnclaimedState:
  probe-count/int := 0

  enter: send-next_

  send-next_ -> none:
    if probe-count == 3:
      become (Announcing Claim)
      return
    probe-count++
    manager.send-probe_
    after --ms=250:: send-next_

  process-packet decoded/dns.DecodedPacket --source/net.SocketAddress? -> none:
    if manager.loses-hostname-tiebreak_ decoded:
      defer_ manager.hostname_
      return
    if manager.has-hostname-conflict_ decoded:
      manager.handle-hostname-conflict_
      become WaitingToProbe
      return
    manager.services_.size.repeat: | i |
      s/RegisteredService := manager.services_[i]
      if manager.loses-service-tiebreak_ s decoded:
        defer_ s.full-name
        return
      if manager.has-service-conflict_ s decoded:
        manager.handle-service-conflict_ i
        become WaitingToProbe
        return

/** A state inside of a $Claim. */
abstract class ClaimedState extends ManagerState:
  claim/Claim

  constructor .claim: super --outer=claim

  withdraw records/List -> none:
    manager.send-raw_ --queries=[] --records=records --is-response --is-authoritative

  // With a new claim, so that no outdated answers are sent.
  announce-change -> none: become (Announcing Claim)

  process-packet decoded/dns.DecodedPacket --source/net.SocketAddress? -> none:
    // This runs for every packet: look up the manager only once.
    manager := this.manager
    if manager.has-hostname-conflict_ decoded or
        (manager.services_.any: manager.has-service-conflict_ it decoded):
      log.warn "Conflict detected while established; resetting to probing"
          --tags={"hostname": manager.hostname_}
      manager.record-conflict_
      become WaitingToProbe
      return
    if decoded.is-response:
      claim.suppress-duplicates decoded
    else if manager.has-relevant-question_ decoded:
      manager.send-response_ claim decoded --source=source

/** Sends two announcements (RFC 6762 §8.3). */
class Announcing extends ClaimedState:
  constructor claim/Claim: super claim

  phase: return StateManager.STATE-ANNOUNCING

  enter:
    // Not directly, as a client that updates a service might be canceled.
    after::
      manager.send-announcement_
      after --s=1::
        manager.send-announcement_
        become (Established claim)

/** Answers queries. */
class Established extends ClaimedState:
  constructor claim/Claim: super claim

  phase: return StateManager.STATE-ESTABLISHED

  enter:
    log.info "Service established"
        --tags={"hostname": manager.hostname_, "ip": manager.local-ip_}

/**
The outer state of $Announcing and $Established: the names belong to us.

Owns the answers that are multicast later.
*/
class Claim extends State:
  deferred_/Map ::= {:}  // rate-key -> DeferredRecord_
  // Not a timer of the state ($after), since these can't be canceled, and are
  // only released when the state is left. That could take months.
  send-task_/Task? := null
  wakeup-us_/int := 0

  manager -> StateManager: return machine as StateManager

  leave: if send-task_: send-task_.cancel

  /** Drops the deferred answers that another host has just given (RFC 6762 §7.4). */
  suppress-duplicates decoded/dns.DecodedPacket -> none:
    if deferred_.is-empty: return
    check := : | res/dns.Resource |
      if res.type == dns.RECORD-PTR:
        key := manager.record-rate-key_ res
        pending/DeferredRecord_? := deferred_.get key
        if pending and res.ttl >= pending.record.ttl and
            (dns.resource-rdata-matches_ res pending.record):
          deferred_.remove key
    decoded.resources.do check
    decoded.additionals.do check

  enqueue-or-send records/List now/int
      --additionals/List=[]
      --min-interval-us/int
      --delay-us/int=0 -> none:
    last-times := manager.last-multicast-times_
    ready := []
    attached-adds := false
    records.do: | rec/dns.Resource |
      key := manager.record-rate-key_ rec
      last := last-times.get key
      rate-due := last ? (last + min-interval-us) : now
      target-due := max rate-due (now + delay-us)
      if target-due <= now:
        ready.add rec
        last-times[key] = now
      else:
        existing/DeferredRecord_? := deferred_.get key
        if existing:
          effective-due := min existing.due-us target-due
          merged-adds := (not attached-adds and existing.additionals.is-empty) ? additionals : existing.additionals
          if not attached-adds and existing.additionals.is-empty and not additionals.is-empty:
            attached-adds = true
          deferred_[key] = DeferredRecord_ rec key effective-due merged-adds
        else if deferred_.size < StateManager.MAX-DEFERRED-RECORDS_:
          batch-adds := (not attached-adds and not additionals.is-empty) ? additionals : []
          if not batch-adds.is-empty: attached-adds = true
          deferred_[key] = DeferredRecord_ rec key target-due batch-adds

    ready-additionals := []
    if not ready.is-empty:
      // Supplemental additional records are included opportunistically when
      // permitted by the rate limit, and are never deferred into standalone packets.
      additionals.do: | rec/dns.Resource |
        key := manager.record-rate-key_ rec
        last := last-times.get key
        if not last or (now - last) >= min-interval-us:
          ready-additionals.add rec
          last-times[key] = now

    manager.prune-last-multicast-times_ now

    if not ready.is-empty:
      manager.send-raw_
          --queries=[]
          --records=ready
          --additionals=ready-additionals
          --is-response
          --is-authoritative

    schedule_

  schedule_ -> none:
    if deferred_.is-empty: return
    earliest-due := int.MAX
    deferred_.do --values: | item/DeferredRecord_ |
      earliest-due = min earliest-due item.due-us

    // If a task is already scheduled to wake at or before earliest-due, let it run.
    if send-task_:
      if wakeup-us_ <= earliest-due: return
      send-task_.cancel

    wakeup-us_ = earliest-due
    // Entering the event in the task throws, if the task was canceled.
    machine := manager
    send-task_ = task::
      sleep (Duration --us=(max 0 (earliest-due - Time.monotonic-us)))
      machine.event:
        if is-active:
          send-task_ = null
          send-due_
          schedule_

  send-due_ -> none:
    last-times := manager.last-multicast-times_
    now := Time.monotonic-us
    due-records := []
    candidate-additionals := []
    sent-keys := []
    // Coalesce any record due within 5ms into a single UDP packet.
    deferred_.do: | key item/DeferredRecord_ |
      if item.due-us <= now + 5_000:
        due-records.add item.record
        last-times[key] = now
        sent-keys.add key
        item.additionals.do: | add-rec/dns.Resource |
          manager.add-unique-record_ candidate-additionals add-rec
    sent-keys.do: deferred_.remove it

    due-additionals := []
    candidate-additionals.do: | add-rec/dns.Resource |
      if not (due-records.any (: dns.resource-equals it add-rec)):
        add-key := manager.record-rate-key_ add-rec
        last := last-times.get add-key
        if not last or (now - last) >= StateManager.MULTICAST-RATE-LIMIT-WINDOW-US_:
          due-additionals.add add-rec
          last-times[add-key] = now

    if not due-records.is-empty:
      manager.send-raw_
          --queries=[]
          --records=due-records
          --additionals=due-additionals
          --is-response
          --is-authoritative

class RegisteredService:
  type/string
  original-instance-name/string
  /// The current name. Differs from the original name after a conflict.
  instance-name/string
  port/int
  /// The encoded entries of the TXT record.
  txt/List
  full-name/string
  type-domain/string

  constructor .type .original-instance-name .instance-name .port .txt:
    full-name = "$(instance-name).$(type).local"
    type-domain = "$(type).local"

  /** Whether this service has the given $type, and $name as original or current name. */
  matches type/string name/string -> bool:
    return (dns.name-equals this.type type) and
        ((dns.name-equals original-instance-name name) or (dns.name-equals instance-name name))
