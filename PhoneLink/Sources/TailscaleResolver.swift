import Foundation
import Network
import SystemConfiguration

/// What is known about Tailscale's resolver: the domains macOS sends to it, and how Tailscale resolves
/// names. With MagicDNS on, macOS sends it every name, so being asked for one doesn't mean Tailscale
/// answers it.
public struct TailscaleResolverState {
  /// MagicDNS listens on these addresses in every tailnet.
  private static let addresses = [IPv4Address("100.100.100.100")?.rawValue, IPv6Address("fd7a:115c:a1e0::53")?.rawValue]
  /// Twice the app's refresh interval, so one missed refresh doesn't matter.
  private static let configurationLifetime: Duration = .seconds(120)

  /// Stands for the DNS entries and Wi-Fi network as they are now. The app gets it before it asks Tailscale
  /// and the phone, and sends it back with the answers.
  private var token = UUID().uuidString
  private var matchDomains: [Data: Set<String>] = [:]
  /// The DNS servers of each network service that has any besides Tailscale's, and the service's interface.
  private var networks: [(servers: [String], interface: String?)] = []
  private var wifi: (routers: Set<Data>, interface: String?) = ([], nil)
  private var configuration: (value: TailscaleDNSConfiguration, receivedAt: ContinuousClock.Instant)?

  public init() {}

  /// Takes the DNS, IPv4 and IPv6 entries of the dynamic store's network services. Only the last two name the
  /// service's interface.
  public mutating func storeDidChange(_ services: [String: Any]) {
    forget()
    matchDomains = [:]
    networks = []
    for (key, service) in services where key.hasSuffix("/DNS") {
      guard let service = service as? [String: Any], let servers = service["ServerAddresses"] as? [String] else { continue }
      let domains = (service["SupplementalMatchDomains"] as? [String] ?? []).map(DNS.normalizedDomain)
      for address in servers.compactMap(Self.address) {
        matchDomains[address, default: []].formUnion(domains)
      }
      let networkServers = servers.filter { !Self.addresses.contains(Self.address($0)) }
      guard !networkServers.isEmpty else { continue }
      let interfaces = Set(["IPv4", "IPv6"].compactMap { family in
        (services[key.dropLast("DNS".count) + family] as? [String: Any])?["InterfaceName"] as? String
      })
      networks.append((networkServers, interfaces.count == 1 ? interfaces.first : nil))
    }
  }

  /// Takes any change of the Wi-Fi network, with no routers if it's gone. The next network can have the same
  /// addresses as the phone's hotspot, so nothing learned before a change counts after it.
  public mutating func wifiDidChange(routers: [String], interface: String?) {
    forget()
    wifi = (Set(routers.compactMap(Self.address)), interface)
  }

  private mutating func forget() {
    configuration = nil
    token = UUID().uuidString
  }

  /// Takes a message from the app and returns the current token, which an empty message only asks for. The
  /// configuration is no longer known if the message can't be read, or if it has an older token: the app may
  /// not have seen the change yet.
  @discardableResult
  public mutating func receive(_ message: Data, at now: ContinuousClock.Instant) -> String {
    guard !message.isEmpty else { return token }
    let received = TailscaleDNSConfiguration(message: message)
    configuration = received.flatMap { $0.token == token ? ($0, now) : nil }
    return token
  }

  /// Whether `servers` are all routers of the Wi-Fi network. If a link-local address names its interface, that
  /// has to be the Wi-Fi one.
  func areWiFiRouters(_ servers: [String]) -> Bool {
    !servers.isEmpty && servers.allSatisfy { server in
      guard let address = Self.address(server), wifi.routers.contains(address) else { return false }
      guard let separator = server.firstIndex(of: "%") else { return true }
      return server[separator...].dropFirst() == wifi.interface ?? ""
    }
  }

  /// Whether Wi-Fi is the only network with DNS servers, and they are its routers. Another network can have the
  /// same addresses, so its servers can't be told from the phone, and may know names of their own.
  private var usesOnlyWiFiRouters: Bool {
    guard networks.count == 1, let network = networks.first, let interface = network.interface else { return false }
    return interface == wifi.interface && areWiFiRouters(network.servers)
  }

  /// The raw address, without the interface of a link-local one.
  private static func address(_ server: String) -> Data? {
    IPv4Address(server)?.rawValue ?? IPv6Address(server)?.rawValue
  }

  /// The domains that need Tailscale's answer when `server` is its resolver and all other names only
  /// pass through it to the phone's hotspot, the only network with DNS servers. Nil if that isn't so, or
  /// isn't known.
  public func ownDomains(of server: Data, at now: ContinuousClock.Instant) -> Set<String>? {
    guard Self.addresses.contains(server), let matchDomains = matchDomains[server], matchDomains.contains(""),
      let configuration, now - configuration.receivedAt < Self.configurationLifetime,
      !configuration.value.hasDefaultResolvers, let phone = configuration.value.phone,
      configuration.value.resolvers.contains(phone), areWiFiRouters(configuration.value.resolvers),
      usesOnlyWiFiRouters
    else { return nil }
    return configuration.value.domains.union(matchDomains).subtracting([""])
  }
}

/// Keeps a `TailscaleResolverState` current for this process.
public final class TailscaleResolver: @unchecked Sendable {
  public static let shared = TailscaleResolver()
  private static let servicePattern = "State:/Network/Service/[^/]+/(DNS|IPv4|IPv6)"

  private let queue = DispatchQueue(label: "app.nothering.tailscale-resolver")
  private let wifiMonitor = NWPathMonitor(requiredInterfaceType: .wifi)
  private var wifiInterface: NWInterface?
  private var store: SCDynamicStore?
  private var state = TailscaleResolverState()
  private var onChange: (@Sendable () -> Void)?

  /// Reads the store once and again whenever macOS reports a change, so a lookup never waits for it.
  /// If it can't be watched or read, nothing is known about the resolver. The Wi-Fi network isn't waited
  /// for either: until its first update it has no routers.
  private init() {
    // `shared` lives as long as the process, so the callback can hold it unretained.
    var context = SCDynamicStoreContext(
      version: 0, info: Unmanaged.passUnretained(self).toOpaque(), retain: nil, release: nil, copyDescription: nil
    )
    let store = SCDynamicStoreCreate(nil, "Nothering" as CFString, { _, _, info in
      guard let info else { return }
      Unmanaged<TailscaleResolver>.fromOpaque(info).takeUnretainedValue().refresh()
    }, &context)
    guard let store,
      SCDynamicStoreSetNotificationKeys(store, nil, [Self.servicePattern] as CFArray),
      SCDynamicStoreSetDispatchQueue(store, queue)
    else { return }
    queue.sync {
      self.store = store
      refresh()
    }
    wifiMonitor.pathUpdateHandler = { [weak self] path in
      guard let self else { return }
      let routers = path.status == .satisfied ? path.gateways : []
      wifiInterface = path.availableInterfaces.first { $0.type == .wifi }
      state.wifiDidChange(
        routers: routers.compactMap { if case let .hostPort(host, _) = $0 { "\(host)" } else { nil } },
        interface: wifiInterface?.name
      )
      onChange?()
    }
    wifiMonitor.start(queue: queue)
  }

  /// Calls `handler` on a private queue whenever macOS changes its DNS settings or the Wi-Fi network.
  public func observeChanges(_ handler: @escaping @Sendable () -> Void) {
    queue.sync { onChange = handler }
  }

  /// The Wi-Fi interface if `servers` are all routers of its network, as this process last saw it.
  public func wifiInterface(routingThrough servers: [String]) -> NWInterface? {
    queue.sync { state.areWiFiRouters(servers) ? wifiInterface : nil }
  }

  public func receive(_ message: Data) -> String {
    queue.sync { state.receive(message, at: .now) }
  }

  public func ownDomains(of server: Data) -> Set<String>? {
    queue.sync { state.ownDomains(of: server, at: .now) }
  }

  /// Runs on `queue`.
  private func refresh() {
    guard let store else { return }
    let services = SCDynamicStoreCopyMultiple(store, nil, [Self.servicePattern] as CFArray) as? [String: Any]
    state.storeDidChange(services ?? [:])
    onChange?()
  }
}
