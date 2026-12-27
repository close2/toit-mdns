/**
mDNS system service implementation.

Provides $MdnsServiceProvider, a persistent system service that coordinates
multicast socket I/O, caching, query resolution, and per-hostname state
machines across one or more client containers.
*/

import log
import monitor
import net
import net.modules.dns
import system.services

import .api.mdns-service
import .private.dns-helper as dns
import .private.ip-scope as ip-scope
import .private.mdns-socket
import .private.names as names
import .private.cache
import .private.conflict-manager
import .private.query-engine
import .private.state-manager

class RegisteredEntry_:
  service-key/string
  type/string
  instance-name/string
  is-default/bool

  constructor .service-key .type .instance-name .is-default:

/**
mDNS system service provider.

Multiple client applications can share this single service instance,
benefiting from shared caching and reference-counted hostname / service
announcements. Automatically recovers the multicast socket if the
underlying network interface resets while active clients are attached.
*/
class MdnsServiceProvider extends services.ServiceProvider
    implements services.ServiceHandler:
  static MAX-SERVICES-PER-CLIENT_ ::= 8
  static MAX-SERVICES-PER-HOSTNAME_ ::= 16
  static MAX-PENDING-PER-CLIENT_ ::= 4
  static MAX-LOOKUP-TIMEOUT-US_ ::= 60_000_000

  clients_/Set := {}                  // Ids of the open clients.
  managers_/Map := {:}                // lowercased hostname -> StateManager
  manager-refs_/Map := {:}            // lowercased hostname -> int
  client-commitments_/Map := {:}      // client-id -> lowercased hostname
  client-services_/Map := {:}         // client-id -> Map<service-key, RegisteredEntry_>
  service-owners_/Map := {:}          // service-key -> client-id
  client-pending-lookups_/Map := {:}  // client-id -> int

  // Opening a network can take a while. Without the mutex, clients that connect
  // in the meantime would open their own socket.
  socket-mutex_/monitor.Mutex ::= monitor.Mutex
  socket_/MdnsSocket? := null
  cache_/MdnsCache? := null
  query-engine_/QueryEngine? := null
  receive-task_/Task? := null
  ip-refresh-task_/Task? := null

  group/net.IpAddress
  port/int
  local-ip/net.IpAddress?
  cache-max-bytes/int
  local-prefix-length/int?
  resolved-local-ip_/net.IpAddress? := null

  local-client-counter_/int := -1
  closed_/bool := false

  constructor
      --.port/int=MDNS-PORT
      --.group/net.IpAddress=MDNS-MULTICAST-ADDRESS
      --.local-ip/net.IpAddress?=null
      --.cache-max-bytes/int=MdnsCache.DEFAULT-MAX-BYTES
      --.local-prefix-length/int?=null:
    super "mdns" --major=1 --minor=0
    provides MdnsService.SELECTOR --handler=this

  on-opened client/int -> none:
    clients_.add client
    ensure-socket_

  on-closed client/int -> none:
    cleanup-client_ client

  handle index/int arguments/any -> any
      --gid/int
      --client/int:
    if index == MdnsService.LOOKUP-INDEX:
      if arguments is not List: throw "INVALID_ARGUMENT"
      args := arguments as List
      if args.size != 4 or args[0] is not string or args[1] is not bool or
          args[2] is not bool or args[3] is not int:
        throw "INVALID_ARGUMENT"
      timeout := min (max 0 (args[3] as int)) MAX-LOOKUP-TIMEOUT-US_
      return with-client-lookup_ client:
        lookup (args[0] as string)
            --accept-ipv4=(args[1] as bool)
            --accept-ipv6=(args[2] as bool)
            --timeout-us=timeout
    if index == MdnsService.LOOKUP-DETAILED-INDEX:
      if arguments is not List: throw "INVALID_ARGUMENT"
      args := arguments as List
      if args.size != 3 or args[0] is not string or args[2] is not int:
        throw "INVALID_ARGUMENT"
      timeout := min (max 0 (args[2] as int)) MAX-LOOKUP-TIMEOUT-US_
      return with-client-lookup_ client:
        lookup (args[0] as string)
            --record-types=args[1]
            --timeout-us=timeout
    if index == MdnsService.REGISTER-INDEX:
      if arguments is not List: throw "INVALID_ARGUMENT"
      args := arguments as List
      if args.size < 4 or args.size > 5: throw "INVALID_ARGUMENT"
      if args[0] is not string or args[1] is not int: throw "INVALID_ARGUMENT"
      if args[2] != null and args[2] is not Map: throw "INVALID_ARGUMENT"
      if args[3] != null and args[3] is not string: throw "INVALID_ARGUMENT"
      if args.size == 5 and args[4] != null and args[4] is not string:
        throw "INVALID_ARGUMENT"
      target := (args.size == 5 and args[4] != null) ? (args[4] as string) : null
      txt := args[2] != null ? (args[2] as Map) : null
      instance-name := args[3] != null ? (args[3] as string) : null
      return client-register_ client (args[0] as string) (args[1] as int)
          --txt=txt
          --name=instance-name
          --target-hostname=target
    if index == MdnsService.UNREGISTER-INDEX:
      if arguments is not List: throw "INVALID_ARGUMENT"
      args := arguments as List
      if args.size != 2 or args[0] is not string or (args[1] != null and args[1] is not string):
        throw "INVALID_ARGUMENT"
      instance-name := args[1] != null ? (args[1] as string) : null
      return client-unregister_ client (args[0] as string) --name=instance-name
    if index == MdnsService.SET-HOSTNAME-INDEX:
      if arguments is not string: throw "INVALID_ARGUMENT"
      return client-set-hostname_ client (arguments as string)
    if index == MdnsService.GET-HOSTNAME-INDEX:
      return client-get-hostname_ client
    unreachable

  with-client-lookup_ client/int [block] -> any:
    count := client-pending-lookups_.get client --init=(: 0)
    if count >= MAX-PENDING-PER-CLIENT_:
      throw "QUOTA_EXCEEDED: too many concurrent lookups"
    client-pending-lookups_[client] = count + 1
    try:
      return block.call
    finally:
      cur := client-pending-lookups_.get client
      if cur:
        if cur <= 1: client-pending-lookups_.remove client
        else: client-pending-lookups_[client] = cur - 1

  client-register_ client/int type/string svc-port/int -> none
      --txt/Map?=null
      --name/string?=null
      --target-hostname/string?=null:
    if svc-port < 0 or svc-port > 65535:
      throw "INVALID_ARGUMENT: port out of range"
    names.validate-service-type type
    if name: names.validate-instance-name name
    names.validate-txt txt
    ensure-socket_

    with-manager-event_ client:
      committed-key := client-commitments_.get client
      if not committed-key:
        throw "PERMISSION_DENIED: client has not set a hostname"
      if target-hostname != null and target-hostname.to-ascii-lower != committed-key:
        throw "PERMISSION_DENIED: cannot register service on another hostname"

      manager/StateManager? := managers_.get committed-key
      if not manager:
        throw "HOSTNAME_NOT_ACTIVE: '$committed-key' (call set-hostname first)"

      is-default := name == null
      effective-name := effective-instance-name_ client manager type name
      service-key := "$(committed-key)|$(type.to-ascii-lower)|$(effective-name.to-ascii-lower)"

      existing-owner := service-owners_.get service-key
      if existing-owner != null and existing-owner != client:
        throw "PERMISSION_DENIED: service is owned by another client"

      owned := client-services_.get client
      if existing-owner == null:
        if owned and owned.size >= MAX-SERVICES-PER-CLIENT_:
          throw "QUOTA_EXCEEDED: too many services for client"
        if manager.services-count >= MAX-SERVICES-PER-HOSTNAME_:
          throw "QUOTA_EXCEEDED: too many services for hostname"

      manager.register-service type svc-port --txt=txt --name=effective-name
      entry := RegisteredEntry_ service-key type effective-name is-default
      if not owned:
        owned = {:}
        client-services_[client] = owned
      owned[service-key] = entry
      service-owners_[service-key] = client

  /**
  Returns the instance name with which a service is known to the $manager.

  The $name is null if the client uses the default name. That name is derived
    from the hostname when the service is registered for the first time. It
    doesn't change if the hostname is renamed later.
  */
  effective-instance-name_ client/int manager/StateManager type/string name/string? -> string:
    if name: return manager.registered-instance-name type name
    services/Map? := client-services_.get client
    if services:
      services.do --values: | entry/RegisteredEntry_ |
        if entry.is-default and (dns.name-equals entry.type type): return entry.instance-name
    return manager.registered-instance-name type manager.hostname[..manager.hostname.size - 6]

  client-unregister_ client/int type/string --name/string?=null -> bool:
    names.validate-service-type type
    if name: names.validate-instance-name name
    with-manager-event_ client:
      owned/Map? := client-services_.get client
      if not owned or owned.is-empty: return false
      committed-key := client-commitments_.get client
      if not committed-key: return false
      manager/StateManager? := managers_.get committed-key
      if not manager: return false

      effective-name := effective-instance-name_ client manager type name
      key := "$(committed-key)|$(type.to-ascii-lower)|$(effective-name.to-ascii-lower)"
      entry/RegisteredEntry_? := owned.get key
      if not entry: return false
      if (service-owners_.get entry.service-key) != client: return false

      owned.remove entry.service-key
      if owned.is-empty: client-services_.remove client
      service-owners_.remove entry.service-key
      return manager.unregister-service entry.type --name=entry.instance-name
    unreachable

  /**
  Calls the $block as an event of the manager of the $client, if it has one.

  Changing a service can wait for the manager. By then, the client might be gone,
    its hostname renamed, or the service taken by another client. Therefore, wait
    first, and only then look at the maps.
  */
  with-manager-event_ client/int [block] -> none:
    while true:
      manager := manager-of_ client
      if not manager:
        block.call
        return
      manager.event:
        if (manager-of_ client) == manager:
          block.call
          return

  manager-of_ client/int -> StateManager?:
    key := client-commitments_.get client
    return key and managers_.get key

  /**
  Removes the hostname and the services of the $client from all maps.

  Returns a lambda that sends the goodbyes. Sending can yield to other tasks.
    These must neither see a manager that is about to stop, nor release the
    same hostname a second time. The caller must therefore finish its own
    updates of the maps before it calls the lambda.
  */
  release-hostname_ client/int -> Lambda:
    key := client-commitments_.get client
    if not key: return :: null
    client-commitments_.remove client
    services/Map := client-services_.get client --if-absent=: {:}
    client-services_.remove client

    manager/StateManager := managers_[key]
    refs := manager-refs_[key] - 1
    if refs == 0:
      managers_.remove key
      manager-refs_.remove key
      services.do --keys: service-owners_.remove it
      // This also sends the goodbyes of the services.
      return :: manager.stop

    manager-refs_[key] = refs
    return ::
      // One event. Otherwise another client could register a service between the
      // two calls, and it would be unregistered here.
      manager.event:
        services.do: | service-key entry/RegisteredEntry_ |
          service-owners_.remove service-key
          manager.unregister-service entry.type --name=entry.instance-name

  client-set-hostname_ client/int name/string -> none:
    names.validate-hostname name
    ensure-socket_
    // The client might have disappeared while the socket was opened.
    if not clients_.contains client: throw "CLIENT_CLOSED"

    key := name.to-ascii-lower
    if (client-commitments_.get client) == key: return
    send-goodbyes := release-hostname_ client
    client-commitments_[client] = key
    increment-ref_ key name
    send-goodbyes.call

  client-get-hostname_ client/int -> string:
    committed-key := client-commitments_.get client
    if not committed-key: throw "CLIENT_NO_HOSTNAME"
    manager/StateManager? := managers_.get committed-key
    if not manager: throw "MANAGER_NOT_FOUND: $committed-key"
    return manager.hostname

  /**
  Increments the reference count for the lowercased $key, creating a
    manager for $name if needed.

  The manager is created with $name (not $key) so that the advertised
    hostname and derived default service-instance names preserve the
    caller's case (RFC 6762 §16).
  */
  increment-ref_ key/string name/string -> none:
    refs := manager-refs_.get key --init=(: 0)
    manager-refs_[key] = refs + 1

    if not managers_.contains key:
      cm := ConflictManager
      manager/StateManager? := null
      on-rename := :: | old-name/string new-name/string |
        handle-manager-rename_ manager cm old-name new-name
      manager = StateManager socket_ cm name resolved-local-ip_
          --expected-port=port
          --local-prefix-length=local-prefix-length
          --on-rename=on-rename
      managers_[key] = manager
      manager.start

  handle-manager-rename_
      manager/StateManager
      cm/ConflictManager
      old-name/string
      new-name/string -> string:
    old-key := old-name.to-ascii-lower
    // Nothing to update if the manager was already released.
    if (managers_.get old-key) != manager: return new-name
    candidate := new-name
    new-key := candidate.to-ascii-lower
    while new-key != old-key and (managers_.contains new-key):
      candidate = cm.resolve-probing-conflict candidate
      new-key = candidate.to-ascii-lower
    if new-key != old-key:
      managers_.remove old-key
      managers_[new-key] = manager
      refs := manager-refs_.get old-key
      if refs != null:
        manager-refs_.remove old-key
        manager-refs_[new-key] = refs
      client-commitments_.do: | cid committed |
        if committed == old-key:
          client-commitments_[cid] = new-key
      old-prefix := "$old-key|"
      new-prefix := "$new-key|"
      client-services_.do: | cid owned/Map |
        if (client-commitments_.get cid) == new-key:
          rekeyed := {:}
          owned.do: | old-skey entry/RegisteredEntry_ |
            new-skey := (old-skey.starts-with old-prefix)
                ? "$new-prefix$(old-skey[old-prefix.size..])"
                : old-skey
            if new-skey != old-skey:
              service-owners_.remove old-skey
              service-owners_[new-skey] = cid
            rekeyed[new-skey] = RegisteredEntry_ new-skey entry.type entry.instance-name entry.is-default
          client-services_[cid] = rekeyed
    return candidate

  cleanup-client_ client/int -> none:
    clients_.remove client
    client-pending-lookups_.remove client
    // Say goodbye even if the current task is canceled.
    critical-do: (release-hostname_ client).call

  ensure-socket_ -> none:
    if socket_ and not socket_.is-closed: return
    open-socket-and-bind_

    // If the receive loop is still alive (e.g. backing off after a socket
    // error), it picks up the new $socket_ itself; don't start a second one.
    if not receive-task_:
      receive-task_ = task::
        try:
          receive-loop_
        finally:
          if receive-task_ == Task.current: receive-task_ = null

    if local-ip == null and not ip-refresh-task_:
      ip-refresh-task_ = task::
        try:
          ip-refresh-loop_
        finally:
          if ip-refresh-task_ == Task.current: ip-refresh-task_ = null

  ip-refresh-loop_ -> none:
    while not closed_:
      sleep (Duration --s=30)
      if closed_: return
      refresh-local-ip_

  refresh-local-ip_ -> none:
    if local-ip != null or not socket_ or socket_.is-closed or managers_.is-empty:
      return
    new-ip/net.IpAddress? := null
    catch: new-ip = socket_.network-address
    if new-ip and new-ip != resolved-local-ip_:
      log.info "Local IP changed; updating mDNS responders"
          --tags={"old": resolved-local-ip_, "new": new-ip}
      resolved-local-ip_ = new-ip
      // Iterate over a copy, since the managers may send, which can yield.
      socket := socket_
      managers_.values.do: | manager/StateManager |
        manager.update-network socket new-ip

  /**
  Opens the socket, unless another task has already done so.

  Throws if the provider is closed.
  */
  open-socket-and-bind_ -> none:
    socket-mutex_.do:
      if closed_: throw "CLOSED"
      if not socket_ or socket_.is-closed: open-socket_

  open-socket_ -> none:
    network := net.open
    new-socket/MdnsSocket? := null
    ip/net.IpAddress? := null
    successful := false
    try:
      new-socket = MdnsSocket --network=network --group=group --port=port
      ip = local-ip or network.address
      // The provider might have been closed in the meantime.
      if closed_: throw "CLOSED"

      if not cache_: cache_ = MdnsCache --max-bytes=cache-max-bytes
      if query-engine_:
        query-engine_.update-socket new-socket
      else:
        query-engine_ = QueryEngine new-socket cache_
      resolved-local-ip_ = ip
      socket_ = new-socket
      successful = true
    finally:
      if not successful:
        // The socket owns the network, if there is a socket.
        critical-do:
          if new-socket: new-socket.close
          else: network.close

    // Iterate over a copy, since the managers may send, which can yield.
    managers_.values.do: | manager/StateManager |
      manager.update-network new-socket ip

  receive-loop_ -> none:
    while not closed_:
      socket := socket_
      exception := catch:
        datagram := socket.receive
        if closed_: return
        if not datagram: continue

        if not ip-scope.is-local-source datagram.address.ip resolved-local-ip_
            --prefix-length=local-prefix-length:
          continue
        packet-bytes := datagram.data
        // Zero-allocation header & port check before constructing DecodedPacket:
        // - RFC 6762 §18.3 / §18.11: Ignore non-zero OPCODE or RCODE.
        // - RFC 6762 §6 (source port): Ignore responses not originating from port 5353.
        if not dns.is-valid-raw-mdns-header packet-bytes: continue
        is-response := (packet-bytes[2] & 0x80) != 0
        if is-response:
          if datagram.address.port != port: continue
          if managers_.is-empty and (not query-engine_ or not query-engine_.needs-responses):
            continue
        else:
          if managers_.is-empty: continue

        decoded/dns.DecodedPacket? := null
        parse-exception := catch:
          decoded = dns.parse packet-bytes
        if parse-exception or not decoded:
          log.debug "mDNS ignoring malformed packet" --tags={"error": parse-exception}
          continue

        if not dns.is-valid-mdns-message decoded: continue

        // Snapshot manager values in case conflict/client handlers mutate managers_.
        active-managers := managers_.values
        active-managers.do: | manager/StateManager |
          manager-exception := catch:
            manager.process-packet decoded --source=datagram.address
          if manager-exception:
            log.warn "mDNS manager processing error"
                --tags={"error": manager-exception, "hostname": manager.hostname}

        // RFC 6762 §7.3 & §6 (source port): Only cache/resolve from validated port-5353 responses.
        if decoded.is-response and datagram.address.port == port:
          query-exception := catch:
            query-engine_.process-packet decoded
          if query-exception:
            log.warn "mDNS query-engine processing error"
                --tags={"error": query-exception}

      if exception:
        if closed_: return
        log.warn "mDNS receive error; resetting socket" --tags={"error": exception}
        if socket: catch: socket.close
        // Don't touch the socket if $ensure-socket_ has already replaced it.
        if socket_ == socket:
          socket_ = null
          resolved-local-ip_ = null

        // If no managers or active queries remain, exit cleanly and let the
        // next client request re-initialize lazily via ensure-socket_.
        // Re-check $socket_: a concurrent $ensure-socket_ may already have
        // reopened it while we were logging/closing, relying on this loop.
        if not socket_ and managers_.is-empty and
            (not query-engine_ or not query-engine_.has-pending):
          return

        backoff-ms := 1000
        while not closed_ and not socket_:
          sleep (Duration --ms=backoff-ms)
          if closed_: return
          reopen-err := catch:
            open-socket-and-bind_
          if closed_: return
          if reopen-err:
            log.warn "mDNS socket reopen retry failed" --tags={"error": reopen-err}
            backoff-ms = min (backoff-ms * 2) 10_000

  /**
  Stops all responders, wakes all pending lookups, and closes the socket.

  A closed provider can't be used anymore. If it was installed, then it must
    also be uninstalled.
  */
  close -> none:
    if closed_: return
    closed_ = true
    // Say goodbye and release the resources even if the current task is canceled.
    critical-do:
      // Iterate over a copy, since the managers send, which can yield.
      managers_.values.do: | manager/StateManager |
        manager.stop
      if query-engine_:
        query-engine_.close
      if ip-refresh-task_:
        ip-refresh-task_.cancel
        ip-refresh-task_ = null
      if receive-task_:
        receive-task_.cancel
        receive-task_ = null
      if socket_:
        socket_.close
        socket_ = null

  lookup name/string -> List
      --accept-ipv4/bool
      --accept-ipv6/bool
      --timeout-us/int:
    if not dns.is-mdns-lookup-name name:
      throw "INVALID_ARGUMENT: not a .local name: $name"
    ensure-socket_
    types := []
    if accept-ipv4: types.add dns.RECORD-A
    if accept-ipv6: types.add dns.RECORD-AAAA
    return query-engine_.lookup name --record-types=types --timeout-us=timeout-us

  /**
  Looks up records for specific $record-types.

  See $MdnsService.lookup.
  */
  lookup name/string -> List
      --record-types
      --timeout-us/int:
    if not dns.is-mdns-lookup-name name:
      throw "INVALID_ARGUMENT: not a .local name: $name"
    ensure-socket_
    return query-engine_.lookup name --record-types=record-types --timeout-us=timeout-us

  /**
  Returns the hostname of the first active manager (primarily for diagnostics),
  or null when no hostname is active.
  */
  hostname -> string?:
    if managers_.is-empty: return null
    return managers_.values.first.hostname

  connect-locally -> MdnsService:
    id := local-client-counter_--
    successful := false
    try:
      on-opened id
      successful = true
      return DirectMdnsService_ this id
    finally:
      if not successful: clients_.remove id


class DirectMdnsService_ implements MdnsService:
  provider_/MdnsServiceProvider
  client-id_/int
  closed_/bool := false

  constructor .provider_ .client-id_:

  lookup name/string -> List
      --accept-ipv4/bool
      --accept-ipv6/bool
      --timeout-us/int:
    return provider_.lookup name
        --accept-ipv4=accept-ipv4
        --accept-ipv6=accept-ipv6
        --timeout-us=timeout-us

  lookup name/string -> List
      --record-types
      --timeout-us/int:
    return provider_.lookup name
        --record-types=record-types
        --timeout-us=timeout-us

  register type/string port/int -> none
      --txt/Map?=null
      --name/string?=null:
    provider_.client-register_ client-id_ type port --txt=txt --name=name

  unregister type/string --name/string?=null -> bool:
    return provider_.client-unregister_ client-id_ type --name=name

  get-hostname -> string:
    return provider_.client-get-hostname_ client-id_

  set-hostname hostname/string -> none:
    provider_.client-set-hostname_ client-id_ hostname

  close -> none:
    if closed_: return
    closed_ = true
    provider_.on-closed client-id_
