import Foundation
import Network
import SystemConfiguration

/// The servers and match domains of each network service in the dynamic store. The app and the extension
/// hear about changes separately, so comparing these tells whether both saw the same settings.
public struct DNSEntries: Codable, Equatable, Sendable {
  struct Service: Codable, Equatable {
    let servers: Set<String>
    let matchDomains: Set<String>
  }

  let services: [String: Service]

  public init(_ services: [String: Any] = [:]) {
    self.services = services.compactMapValues { service in
      guard let service = service as? [String: Any] else { return nil }
      return Service(
        servers: Set(service["ServerAddresses"] as? [String] ?? []),
        matchDomains: Set((service["SupplementalMatchDomains"] as? [String] ?? []).map(DNS.normalizedDomain))
      )
    }
  }
}

/// What is known about Tailscale's resolver: the domains macOS sends to it, and how Tailscale resolves
/// names. With MagicDNS on, macOS sends it every name, so being asked for one doesn't mean Tailscale
/// answers it.
public struct TailscaleResolverState {
  /// MagicDNS listens on these addresses in every tailnet.
  private static let addresses = [IPv4Address("100.100.100.100")?.rawValue, IPv6Address("fd7a:115c:a1e0::53")?.rawValue]
  /// Twice the app's refresh interval, so one missed refresh doesn't matter.
  private static let configurationLifetime: Duration = .seconds(120)

  private(set) var entries = DNSEntries()
  private var matchDomains: [Data: Set<String>] = [:]
  private var configuration: (value: TailscaleDNSConfiguration, receivedAt: ContinuousClock.Instant)?
  /// The Wi-Fi network's routers and interfaces while macOS marks it as expensive, as it does an iPhone's hotspot.
  private var expensiveWiFi: (gateways: Set<Data>, interfaces: Set<String>)?

  public init() {}

  /// Takes the DNS entries of the dynamic store, and forgets the configuration, which may belong to
  /// the previous ones.
  public mutating func storeDidChange(_ services: [String: Any]) {
    configuration = nil
    entries = DNSEntries(services)
    matchDomains = [:]
    for service in entries.services.values {
      for server in service.servers {
        guard let address = Self.address(server) else { continue }
        matchDomains[address, default: []].formUnion(service.matchDomains)
      }
    }
  }

  /// Takes the state of the Wi-Fi network. It counts from the next lookup on, so leaving a hotspot ends
  /// what it allowed even if the next network has the same DNS entries.
  public mutating func wifiDidChange(isExpensive: Bool, gateways: [String], interfaces: [String]) {
    expensiveWiFi = isExpensive ? (Set(gateways.compactMap(Self.address)), Set(interfaces)) : nil
  }

  /// Takes a message from the app. The configuration is no longer known if the message can't be read, or
  /// if the app asked Tailscale under other DNS entries than these: it may not have seen a change yet.
  public mutating func receive(_ message: Data, at now: ContinuousClock.Instant) {
    configuration = nil
    guard let received = TailscaleDNSConfiguration(message: message), received.entries == entries else { return }
    configuration = (received, now)
  }

  /// The DNS servers of every network service but Tailscale's.
  private var networkServers: [String] {
    entries.services.values.flatMap(\.servers).filter { !Self.addresses.contains(Self.address($0)) }
  }

  /// Whether `servers` are an iPhone's hotspot: one is in its 172.20.10.0/28, and all are routers of the
  /// expensive Wi-Fi network. The address alone isn't enough, since any network can use that range. A
  /// link-local address names its interface, which has to be the Wi-Fi one if it's there.
  private func isHotspot(_ servers: [String]) -> Bool {
    guard let expensiveWiFi else { return false }
    let hasHotspotAddress = servers.contains { server in
      guard let address = IPv4Address(server)?.rawValue else { return false }
      return address.starts(with: [172, 20, 10]) && address[address.startIndex + 3] < 16
    }
    return hasHotspotAddress && servers.allSatisfy { server in
      guard let address = Self.address(server), expensiveWiFi.gateways.contains(address) else { return false }
      guard let separator = server.firstIndex(of: "%") else { return true }
      return expensiveWiFi.interfaces.contains(String(server[separator...].dropFirst()))
    }
  }

  /// The raw address, without the interface of a link-local one.
  private static func address(_ server: String) -> Data? {
    IPv4Address(server)?.rawValue ?? IPv6Address(server)?.rawValue
  }

  /// The domains that need Tailscale's answer when `server` is its resolver and all other names only
  /// pass through it to an iPhone's hotspot, the only network with DNS servers. Nil if that isn't so, or
  /// isn't known.
  public func ownDomains(of server: Data, at now: ContinuousClock.Instant) -> Set<String>? {
    guard Self.addresses.contains(server), let matchDomains = matchDomains[server], matchDomains.contains(""),
      let configuration, now - configuration.receivedAt < Self.configurationLifetime,
      !configuration.value.hasDefaultResolvers, isHotspot(configuration.value.resolvers), isHotspot(networkServers)
    else { return nil }
    return configuration.value.domains.union(matchDomains).subtracting([""])
  }
}

/// Keeps a `TailscaleResolverState` current for this process.
public final class TailscaleResolver: @unchecked Sendable {
  public static let shared = TailscaleResolver()
  private static let servicePattern = "State:/Network/Service/[^/]+/DNS"

  private let queue = DispatchQueue(label: "app.nothering.tailscale-resolver")
  private let wifiMonitor = NWPathMonitor(requiredInterfaceType: .wifi)
  private var store: SCDynamicStore?
  private var state = TailscaleResolverState()
  private var onChange: (@Sendable () -> Void)?

  /// Reads the store once and again whenever macOS reports a change, so a lookup never waits for it.
  /// If it can't be watched or read, nothing is known about the resolver. The Wi-Fi network isn't waited
  /// for either: until its first update it doesn't count as a hotspot.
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
      self?.state.wifiDidChange(
        isExpensive: path.status == .satisfied && path.isExpensive,
        gateways: path.gateways.compactMap { if case let .hostPort(host, _) = $0 { "\(host)" } else { nil } },
        interfaces: path.availableInterfaces.map(\.name)
      )
    }
    wifiMonitor.start(queue: queue)
  }

  /// Calls `handler` on a private queue whenever macOS changes its DNS settings.
  public func observeChanges(_ handler: @escaping @Sendable () -> Void) {
    queue.sync { onChange = handler }
  }

  /// The DNS entries as this process last saw them.
  public var entries: DNSEntries {
    queue.sync { state.entries }
  }

  public func receive(_ message: Data) {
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
