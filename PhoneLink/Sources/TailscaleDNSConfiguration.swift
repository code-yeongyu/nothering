import Foundation

/// How Tailscale resolves names, as far as it decides whether a public name may skip it. macOS is told
/// the same thing whether Tailscale forwards other names to the network's own resolver or to ones an
/// admin chose, so this comes from Tailscale's command line tool. The menu bar app runs that and sends
/// the result to the sandboxed extension, which can't.
public struct TailscaleDNSConfiguration: Codable, Equatable, Sendable {
  private static let currentVersion = 5

  private let version: Int
  /// Whether Tailscale sends names outside `domains` to resolvers set for the tailnet.
  let hasDefaultResolvers: Bool
  /// Where Tailscale passes the names it doesn't handle on to.
  let resolvers: [String]
  /// The domains Tailscale answers or routes itself, normalized.
  let domains: Set<String>
  /// The one of `resolvers` where Nothering on the phone answered, if any did.
  let phone: String?
  /// The extension's token from before the app asked Tailscale and the phone.
  let token: String

  /// The message for a configuration that isn't known.
  public static let unknownMessage = Data("null".utf8)

  /// Reads the output of `tailscale dns status --json`, `tailscale debug localapi dns-config`,
  /// `tailscale dns query --json` for a name without a route, and `tailscale status --json`. Returns nil
  /// for anything that isn't fully understood, including a new DNS field, which could be a new way to
  /// route names. `findPhone` returns which of the resolvers is the phone.
  public init?(
    dnsStatus: Data, dnsConfig: Data, dnsQuery: Data, status: Data, token: String, findPhone: ([String]) -> String?
  ) {
    guard Self.fields(of: dnsStatus, areIn: DNSStatus.knownFields), Self.fields(of: dnsConfig, areIn: DNSConfig.knownFields),
      let dns = try? JSONDecoder().decode(DNSStatus.self, from: dnsStatus),
      let config = try? JSONDecoder().decode(DNSConfig.self, from: dnsConfig),
      let query = try? JSONDecoder().decode(DNSQuery.self, from: dnsQuery),
      let status = try? JSONDecoder().decode(Status.self, from: status),
      dns.TailscaleDNS, let tailnet = dns.CurrentTailnet,
      // App connectors in any other mode add split routes on this Mac that `dns status` doesn't list.
      status.node.CapMap?.connectors?.allSatisfy({ ["", "subnet"].contains($0.mode ?? "") }) ?? true
    else { return nil }

    // `dns status` leaves out routes without resolvers, whose names Tailscale answers itself.
    let routes = (Array((dns.SplitDNSRoutes ?? [:]).keys) + Array((config.Routes ?? [:]).keys)).map(DNS.normalizedDomain)
    let others = [tailnet.MagicDNSSuffix ?? ""] + (dns.SearchDomains ?? []) + (dns.CertDomains ?? [])
      + (dns.ExtraRecords ?? []).map(\.Name)
    version = Self.currentVersion
    self.token = token
    // A split route for the root takes every name, just like a default resolver.
    hasDefaultResolvers = !(dns.Resolvers ?? []).isEmpty || routes.contains("")
    resolvers = (query.Resolvers ?? []).map(\.Addr)
    phone = findPhone(resolvers)
    domains = Set(routes + others.map(DNS.normalizedDomain)).subtracting([""])
  }

  /// Reads what `message` wrote, or nil if another version of the app wrote it.
  init?(message: Data) {
    guard let configuration = try? JSONDecoder().decode(Self.self, from: message),
      configuration.version == Self.currentVersion
    else { return nil }
    self = configuration
  }

  public var message: Data? { try? JSONEncoder().encode(self) }

  private static func fields(of json: Data, areIn known: Set<String>) -> Bool {
    guard let object = try? JSONSerialization.jsonObject(with: json) as? [String: Any] else { return false }
    return known.isSuperset(of: object.keys)
  }
}

private struct Resolver: Decodable { let Addr: String }

/// The parts of `tailscale dns status --json` that matter here, named as Tailscale names them.
private struct DNSStatus: Decodable {
  static let knownFields: Set<String> = [
    "TailscaleDNS", "CurrentTailnet", "Resolvers", "SplitDNSRoutes", "FallbackResolvers", "SearchDomains",
    "Nameservers", "CertDomains", "ExtraRecords", "ExitNodeFilteredSet", "SystemDNS", "SystemDNSError",
  ]

  struct Tailnet: Decodable { let MagicDNSSuffix: String? }
  struct Record: Decodable { let Name: String }

  let TailscaleDNS: Bool
  let CurrentTailnet: Tailnet?
  let Resolvers: [Resolver]?
  let SplitDNSRoutes: [String: [Resolver]?]?
  let SearchDomains: [String]?
  let CertDomains: [String]?
  let ExtraRecords: [Record]?
}

/// The parts of `tailscale debug localapi dns-config` that matter here: the settings `dns status` prints,
/// as Tailscale got them.
private struct DNSConfig: Decodable {
  static let knownFields: Set<String> = [
    "Resolvers", "Routes", "FallbackResolvers", "Domains", "Proxied", "Nameservers", "CertDomains",
    "ExtraRecords", "ExitNodeFilteredSet", "TempCorpIssue13969",
  ]

  let Routes: [String: [Resolver]?]?
}

/// The parts of `tailscale dns query --json` that matter here.
private struct DNSQuery: Decodable {
  /// Where Tailscale's forwarder sends the name.
  let Resolvers: [Resolver]?
}

/// The parts of `tailscale status --json` that matter here.
private struct Status: Decodable {
  struct Node: Decodable { let CapMap: Capabilities? }
  struct Connector: Decodable { let mode: String? }
  struct Capabilities: Decodable {
    enum CodingKeys: String, CodingKey { case connectors = "tailscale.com/app-connectors" }
    let connectors: [Connector]?
  }

  let node: Node
  enum CodingKeys: String, CodingKey { case node = "Self" }
}
