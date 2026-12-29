import Darwin
import Foundation
import PhoneLink
import ProxyCore
import Testing

private func query(_ name: String) -> Data {
  var message: [UInt8] = [0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]
  for label in name.split(separator: ".") {
    message.append(UInt8(label.utf8.count))
    message += Array(label.utf8)
  }
  return Data(message + [0, 0x00, 0x01, 0x00, 0x01])
}

private let tailscaleResolver = Data([100, 100, 100, 100])
private let reportedAt = ContinuousClock.now

private let hotspot = ["172.20.10.1", "fe80::1%en0"]

/// What the extension knows on a Wi-Fi network with these routers, or before it knows the network if nil.
private func resolverState(services: [String: Any] = tailscaleServices, routers: [String]? = hotspot) -> TailscaleResolverState {
  var state = TailscaleResolverState()
  state.storeDidChange(services)
  if let routers { state.wifiDidChange(routers: routers, interface: "en0") }
  return state
}

/// What the app learned. Its message also carries the extension's token.
struct Report: Sendable {
  let message: @Sendable (_ token: String) -> Data
}

private extension TailscaleResolverState {
  mutating func receive(_ report: Report) {
    receive(report.message(receive(Data(), at: reportedAt)), at: reportedAt)
  }
}

/// What macOS lists for Tailscale's resolver, whichever way Tailscale resolves the names it gets, next to
/// a network with these `resolvers`.
private func services(resolvers: [String] = hotspot) -> [String: Any] {
  [
    "State:/Network/Service/A/DNS": [
      "ServerAddresses": ["100.100.100.100", "fd7a:115c:a1e0::53"],
      "SupplementalMatchDomains": ["", "tail1234.ts.net."],
    ],
    "State:/Network/Service/B/DNS": ["ServerAddresses": resolvers],
    "State:/Network/Service/B/IPv4": ["InterfaceName": "en0"],
  ]
}

private let tailscaleServices = services()

/// The output of `tailscale dns query --json` when Tailscale forwards to `resolvers`.
private func dnsQuery(_ resolvers: [String]) -> String {
  #"{"Name": "nothering.onion", "Resolvers": [\#(resolvers.map { #"{"Addr": "\#($0)"}"# }.joined(separator: ","))]}"#
}

/// The app's message for Tailscale's default output plus `routes` and `fields` in `dns status` and
/// `configFields` in `dns-config`, with `query` from `dns query` and Nothering answering at `phone`. Empty if
/// that output isn't understood.
private func report(
  routes: String = "", fields: String = "", configFields: String = #""Routes": {"ts.net": [{"Addr": "199.247.155.53"}]},"#,
  query: String = dnsQuery(hotspot), status: String = #"{"Self": {}}"#, phone: String? = hotspot[0]
) -> Report {
  let dnsStatus = """
    {
      "TailscaleDNS": true,
      "CurrentTailnet": {"MagicDNSEnabled": true, "MagicDNSSuffix": "tail1234.ts.net", "SelfDNSName": "mac.tail1234.ts.net."},
      "SplitDNSRoutes": {\(routes) "ts.net.": [{"Addr": "199.247.155.53"}]},
      \(fields)
      "SearchDomains": ["tail1234.ts.net"]
    }
    """
  let dnsConfig = #"{\#(configFields) "Domains": ["tail1234.ts.net"], "Proxied": true}"#
  return Report { token in
    TailscaleDNSConfiguration(
      dnsStatus: Data(dnsStatus.utf8), dnsConfig: Data(dnsConfig.utf8), dnsQuery: Data(query.utf8),
      status: Data(status.utf8), token: token
    ) { _ in phone }?.message ?? Data()
  }
}

private func resolvesThroughPhone(
  _ name: String, report: Report?, after age: Duration = .zero, services: [String: Any] = tailscaleServices,
  routers: [String]? = hotspot, tunneled: [Data] = [tailscaleResolver]
) -> Bool {
  var state = resolverState(services: services, routers: routers)
  if let report { state.receive(report) }
  return DNS.resolvesThroughPhone(name, server: tailscaleResolver, phoneReachable: true) {
    tunneled.contains($0)
  } tailscaleDomains: {
    state.ownDomains(of: $0, at: reportedAt + age)
  }
}

/// A socket listening on a free loopback port.
private func listeningSocket() throws -> (fd: Int32, port: UInt16) {
  let fd = socket(AF_INET, SOCK_STREAM, 0)
  var address = sockaddr_in()
  address.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
  address.sin_family = sa_family_t(AF_INET)
  address.sin_addr.s_addr = inet_addr("127.0.0.1")
  var length = socklen_t(MemoryLayout<sockaddr_in>.size)
  let result = withUnsafeMutablePointer(to: &address) {
    $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
      bind(fd, $0, length) == 0 && listen(fd, 1) == 0 && getsockname(fd, $0, &length) == 0
    }
  }
  try #require(result)
  return (fd, UInt16(bigEndian: address.sin_port))
}

@Suite struct DNSTests {
  @Test func readsQueryName() {
    #expect(DNS.queryName(query("WWW.Example.com")) == "www.example.com")
    #expect(DNS.queryName(Data([0x12, 0x34])) == nil)
  }

  @Test func readsAnswerAddresses() {
    var response = [UInt8](query("example.com"))
    response[2] = 0x81
    response[3] = 0x80
    response[7] = 3
    let cname: [UInt8] = [3] + Array("cdn".utf8) + [3] + Array("net".utf8) + [0]
    response += [0xC0, 0x0C, 0x00, 0x05, 0x00, 0x01, 0, 0, 0, 60, 0, UInt8(cname.count)] + cname
    response += [0xC0, 0x29, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4, 93, 184, 216, 34]
    let ipv6: [UInt8] = [0x26, 0x06, 0x28, 0x00] + [UInt8](repeating: 0, count: 11) + [1]
    response += [0xC0, 0x29, 0x00, 0x1C, 0x00, 0x01, 0, 0, 0, 60, 0, 16] + ipv6

    #expect(DNS.answerAddresses(Data(response)) == [Data([93, 184, 216, 34]), Data(ipv6)])
    #expect(DNS.answerAddresses(Data(response.dropLast(8))) == [Data([93, 184, 216, 34])])
    #expect(DNS.answerAddresses(Data([0x12, 0x34])) == [])
  }

  @Test func answersServerFailureToTheQuery() throws {
    var request = [UInt8](query("example.com"))
    request[11] = 1
    let question = request[12...]
    let opt: [UInt8] = [0, 0x00, 0x29, 0x10, 0x00, 0, 0, 0, 0, 0, 0]

    let response = [UInt8](try #require(DNS.serverFailure(for: Data(request + opt))))
    #expect(response[0...1] == [0x12, 0x34])
    #expect(response[2...3] == [0x81, 0x82])
    #expect(response[4...11] == [0, 1, 0, 0, 0, 0, 0, 0])
    #expect(response[12...] == question)
    #expect(DNS.serverFailure(for: Data([0x12, 0x34])) == nil)
    #expect(DNS.serverFailure(for: query("example.com").dropLast(2)) == nil)
  }

  @Test(arguments: [
    ("my-mac", true),
    ("my-mac.tail1234.ts.net", true),
    ("github.com", false),
    ("tsnet.example.com", false),
  ])
  func classifiesTailscaleNames(name: String, isTailscale: Bool) {
    #expect(DNS.isTailscaleName(name) == isTailscale)
  }

  @Test(arguments: [
    (Data([127, 0, 2, 2]), false),
    (Data([UInt8](repeating: 0, count: 15) + [1]), false),
    (Data([162, 159, 36, 1]), false),
    (Data([1, 1, 1, 1]), true),
  ])
  func resolvesThroughPhoneOnlyForPublicResolvers(server: Data, viaPhone: Bool) {
    let tunneled = Data([162, 159, 36, 1])
    #expect(DNS.resolvesThroughPhone("github.com", server: server, phoneReachable: true) { $0 == tunneled } == viaPhone)
  }

  @Test func sendsPublicNamesPastTailscalesDefaultConfiguration() {
    #expect(resolvesThroughPhone("github.com", report: report()))
    #expect(resolvesThroughPhone("github.com", report: report(), after: .seconds(119)))
    #expect(!resolvesThroughPhone("my-mac.tail1234.ts.net", report: report()))
  }

  @Test(arguments: [
    report(fields: #""Resolvers": [{"Addr": "10.0.0.53"}],"#),
    report(routes: #"".": [{"Addr": "10.0.0.53"}],"#),
  ])
  func keepsNamesOnTheTailnetsOwnResolvers(report: Report) {
    #expect(!report.message("").isEmpty)
    #expect(!resolvesThroughPhone("github.com", report: report))
  }

  @Test(arguments: [
    (report(routes: #""Split.Example.": [{"Addr": "10.0.0.53"}],"#), "git.split.example"),
    (report(configFields: #""Routes": {"empty.example": [], "null.example.": null},"#), "a.empty.example"),
    (report(configFields: #""Routes": {"empty.example": [], "null.example.": null},"#), "null.example"),
    (report(fields: #""ExtraRecords": [{"Name": "db.example.com.", "Value": "100.64.0.9"}],"#), "db.example.com"),
    (report(fields: #""CertDomains": ["mac.example.com"],"#), "mac.example.com"),
  ])
  func keepsNamesTailscaleAnswersWithoutTellingMacOS(report: Report, name: String) {
    #expect(!resolvesThroughPhone(name, report: report))
    #expect(resolvesThroughPhone("notsplit.example", report: report))
  }

  @Test(arguments: [
    "9.0.64.100.in-addr.arpa", "3.5.0.0.0.e.1.a.c.5.1.1.a.7.d.f.ip6.arpa", "8.8.8.8.in-addr.arpa",
    "magicdns.localhost-tailscale-daemon", "onion", "abc.onion", "www.abc.onion",
    "10-0-0-1-via-7.tailscale.net", "lb._dns-sd._udp.example.com",
  ])
  func keepsNamesTailscaleAlwaysHandlesItself(name: String) {
    #expect(!resolvesThroughPhone(name, report: report()))
  }

  @Test(arguments: ["onion.example.com", "notonion.example", "local.example.com", "notinternal.example", "x._dns-sd._udp.example.com", "_dns-sd._udp.example.com"])
  func sendsNamesThatOnlyLookAlikeThroughThePhone(name: String) {
    #expect(resolvesThroughPhone(name, report: report()))
  }

  @Test func keepsNamesOnTailscaleWhenItsConfigurationIsUnknown() throws {
    #expect(!resolvesThroughPhone("github.com", report: nil))
    #expect(!resolvesThroughPhone("github.com", report: Report { _ in Data("{}".utf8) }))
    #expect(!resolvesThroughPhone("github.com", report: report(), after: .seconds(120)))

    var state = resolverState()
    let token = state.receive(Data(), at: reportedAt)
    var fields = try #require(try JSONSerialization.jsonObject(with: report().message(token)) as? [String: Any])
    fields["version"] = 6
    state.receive(try JSONSerialization.data(withJSONObject: fields), at: reportedAt)
    #expect(state.ownDomains(of: tailscaleResolver, at: reportedAt) == nil)
  }

  @Test func forgetsTheConfigurationWhenItIsNoLongerValid() {
    var state = resolverState()
    state.receive(report())
    #expect(state.ownDomains(of: tailscaleResolver, at: reportedAt) == ["ts.net", "tail1234.ts.net"])
    #expect(state.ownDomains(of: Data([1, 1, 1, 1]), at: reportedAt) == nil)

    // Asking for the token changes nothing.
    state.receive(Data(), at: reportedAt)
    #expect(state.ownDomains(of: tailscaleResolver, at: reportedAt) != nil)

    state.receive(TailscaleDNSConfiguration.unknownMessage, at: reportedAt)
    #expect(state.ownDomains(of: tailscaleResolver, at: reportedAt) == nil)
  }

  @Test(arguments: [true, false]) func countsNothingLearnedBeforeAChange(ofWiFi: Bool) {
    var state = resolverState()
    state.receive(report())
    let oldToken = state.receive(Data(), at: reportedAt)
    #expect(state.ownDomains(of: tailscaleResolver, at: reportedAt) != nil)

    // The next network has the same addresses as the hotspot.
    if ofWiFi {
      state.wifiDidChange(routers: hotspot, interface: "en0")
    } else {
      state.storeDidChange(tailscaleServices)
    }
    #expect(state.ownDomains(of: tailscaleResolver, at: reportedAt) == nil)

    // The app hears about the change later, and still sends what it learned before.
    #expect(state.receive(report().message(oldToken), at: reportedAt) != oldToken)
    #expect(state.ownDomains(of: tailscaleResolver, at: reportedAt) == nil)

    state.receive(report())
    #expect(state.ownDomains(of: tailscaleResolver, at: reportedAt) != nil)
  }

  @Test func understandsOnlyKnownTailscaleOutput() {
    let connector = { (mode: String) in #"{"Self": {"CapMap": {"tailscale.com/app-connectors": [{"name": "a", "mode": "\#(mode)"}]}}}"# }
    #expect(!report(status: connector("subnet")).message("").isEmpty)
    #expect(report(status: connector("magicip")).message("").isEmpty)
    #expect(report(status: "").message("").isEmpty)
    #expect(report(fields: #""NewPolicy": true,"#).message("").isEmpty)
    #expect(report(configFields: #""NewPolicy": true,"#).message("").isEmpty)
    #expect(report(configFields: "not JSON").message("").isEmpty)
    let empty = Data(#"{"Self": {}}"#.utf8)
    #expect(TailscaleDNSConfiguration(
      dnsStatus: Data(#"{"TailscaleDNS": false}"#.utf8), dnsConfig: Data("{}".utf8), dnsQuery: Data("{}".utf8),
      status: empty, token: ""
    ) { _ in nil } == nil)
  }

  @Test func keepsNamesOnTailscaleWithoutTheCatchAll() {
    var services = tailscaleServices
    services["State:/Network/Service/A/DNS"] = [
      "ServerAddresses": ["100.100.100.100"], "SupplementalMatchDomains": ["tail1234.ts.net."],
    ]
    #expect(!resolvesThroughPhone("github.com", report: report(), services: services))
  }

  @Test(arguments: [
    ["192.168.1.1"], ["192.168.1.1", "172.20.10.1"], ["172.20.10.1", "2001:db8::1"], ["172.20.10.2"],
    ["172.20.10.1", "fe80::1%en5"], ["https://dns.example/dns-query"], [],
  ])
  func keepsNamesOnTailscaleUnlessItForwardsToAHotspot(resolvers: [String]) {
    for name in ["github.com", "nas.home.arpa"] {
      // On such a network, and when Tailscale forwards there although macOS lists a hotspot.
      let network = services(resolvers: resolvers)
      #expect(!resolvesThroughPhone(name, report: report(query: dnsQuery(resolvers), phone: resolvers.last), services: network))
      #expect(!resolvesThroughPhone(name, report: report(query: dnsQuery(resolvers), phone: resolvers.last)))
      // Right after leaving a hotspot that Tailscale still forwards to.
      #expect(!resolvesThroughPhone(name, report: report(), services: network))
    }
  }

  @Test(arguments: ["github.com", "git.office.example.com"])
  func keepsNamesOnTailscaleUnlessThePhoneAnswersAtAResolver(name: String) {
    // Any network, metered or not, can use the hotspot's address for its router and resolver.
    let lan = ["172.20.10.1"]
    let report = { report(query: dnsQuery(lan), phone: $0) }
    #expect(!resolvesThroughPhone(name, report: report(nil), services: services(resolvers: lan), routers: lan))
    #expect(!resolvesThroughPhone(name, report: report("172.20.10.2"), services: services(resolvers: lan), routers: lan))
    #expect(resolvesThroughPhone(name, report: report(lan[0]), services: services(resolvers: lan), routers: lan))
  }

  @Test func recognizesAnIPv6OnlyHotspot() {
    let hotspot = ["fe80::1%en0"]
    let report = report(query: dnsQuery(hotspot), phone: hotspot[0])
    #expect(resolvesThroughPhone("github.com", report: report, services: services(resolvers: hotspot), routers: hotspot))
  }

  @Test func keepsNamesOnTailscaleUnlessTheWiFiRoutersAreItsResolvers() {
    #expect(!resolvesThroughPhone("github.com", report: report(), routers: nil))
    #expect(!resolvesThroughPhone("github.com", report: report(), routers: ["172.20.10.2", "fe80::1"]))
    #expect(!resolvesThroughPhone("github.com", report: report(), routers: ["172.20.10.1"]))
    #expect(resolvesThroughPhone("github.com", report: report(), routers: ["172.20.10.1", "FE80:0:0::0001%en0"]))
  }

  @Test func recognizesThePhoneByItsReply() async throws {
    let phone = ProxyServer(configuration: .init(port: .any, requiredInterfaceType: nil))
    let port = try await phone.start().rawValue
    defer { phone.stop() }
    #expect(PhoneProof.isPhone(at: "127.0.0.1", port: port, over: nil))
    #expect(phone.currentStats().bytesUp == 0 && phone.currentStats().bytesDown == 0)

    // A phone that isn't the hotspot of this network.
    let client = ProxyServer(configuration: .init(port: .any, requiredInterfaceType: nil) { _ in false })
    let clientPort = try await client.start().rawValue
    defer { client.stop() }
    #expect(!PhoneProof.isPhone(at: "127.0.0.1", port: clientPort, over: nil))
  }

  @Test(arguments: [
    [0x05, 0x00, 0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0], // another SOCKS5 server: command not supported
    [0x05, 0x00], [0x05, 0xFF], Array("HTTP/1.1 400 Bad Request\r\n".utf8), [],
  ] as [[UInt8]])
  func takesNoOtherReplyForThePhone(reply: [UInt8]) throws {
    let listener = try listeningSocket()
    defer { close(listener.fd) }
    Thread.detachNewThread {
      let client = accept(listener.fd, nil, nil)
      var request = [UInt8](repeating: 0, count: 13)
      _ = recv(client, &request, request.count, MSG_WAITALL)
      _ = write(client, reply, reply.count)
      close(client)
    }
    #expect(!PhoneProof.isPhone(at: "127.0.0.1", port: listener.port, over: nil))
  }

  @Test func stopsWaitingForARouterThatNeverReplies() throws {
    // The kernel completes the connection, and nobody reads from it.
    let listener = try listeningSocket()
    defer { close(listener.fd) }
    #expect(!PhoneProof.isPhone(at: "127.0.0.1", port: listener.port, over: nil, timeout: 0.1))
  }

  @Test(arguments: ["{}", #"{"Resolvers": null}"#, #"{"Resolvers": ["172.20.10.1"]}"#, "not JSON"])
  func keepsNamesOnTailscaleWhenItsResolversAreUnreadable(query: String) {
    #expect(!resolvesThroughPhone("github.com", report: report(query: query)))
  }

  /// Ethernet's router can have the same address as the phone's hotspot on Wi-Fi.
  @Test(arguments: ["192.168.1.1", "172.20.10.1"])
  func keepsNamesOnTailscaleWhenAnotherNetworkHasDNSServers(server: String) {
    let hotspot = ["172.20.10.1"]
    let report = report(query: dnsQuery(hotspot))
    var services = services(resolvers: hotspot)
    #expect(resolvesThroughPhone("git.office.example.com", report: report, services: services, routers: hotspot))

    services["State:/Network/Service/C/DNS"] = ["ServerAddresses": [server]]
    services["State:/Network/Service/C/IPv4"] = ["InterfaceName": "en5"]
    #expect(!resolvesThroughPhone("git.office.example.com", report: report, services: services, routers: hotspot))

    services["State:/Network/Service/B/DNS"] = nil
    #expect(!resolvesThroughPhone("git.office.example.com", report: report, services: services, routers: hotspot))
  }

  @Test func keepsNamesOnTailscaleUnlessTheServicesInterfaceIsKnown() {
    var services = tailscaleServices
    services["State:/Network/Service/B/IPv4"] = nil
    #expect(!resolvesThroughPhone("github.com", report: report(), services: services))

    services["State:/Network/Service/B/IPv6"] = ["InterfaceName": "en0"]
    #expect(resolvesThroughPhone("github.com", report: report(), services: services))

    services["State:/Network/Service/B/IPv4"] = ["InterfaceName": "en5"]
    #expect(!resolvesThroughPhone("github.com", report: report(), services: services))
  }

  @Test(arguments: [
    "home.arpa", "nas.home.arpa", "_dns.resolver.arpa", "printer.local", "app.localhost", "www.test", "www.invalid",
    "wiki.corp.internal",
  ])
  func keepsLocalNamesOnTailscaleOnAHotspot(name: String) {
    #expect(!resolvesThroughPhone(name, report: report()))
  }

  @Test func leavesNamesToAnExitNode() {
    #expect(!resolvesThroughPhone("github.com", report: report(), tunneled: [tailscaleResolver, Data([1, 1, 1, 1])]))
  }

  @Test func resolvesDirectlyWhenThePhoneIsUnreachable() {
    #expect(!DNS.resolvesThroughPhone("github.com", server: Data([1, 1, 1, 1]), phoneReachable: false) { _ in false })
  }

  @Test func exchangesOverTCPFraming() throws {
    var fds: [Int32] = [0, 0]
    #expect(socketpair(AF_UNIX, SOCK_STREAM, 0, &fds) == 0)
    defer { fds.forEach { close($0) } }
    let request = query("example.com")
    let response = Data([0xAB, 0xCD, 0xEF])

    Thread.detachNewThread {
      var header = [UInt8](repeating: 0, count: 2)
      _ = read(fds[1], &header, 2)
      var body = [UInt8](repeating: 0, count: Int(header[0]) << 8 | Int(header[1]))
      _ = read(fds[1], &body, body.count)
      if Data(body) == request {
        let reply: [UInt8] = [0x00, 0x03, 0xAB, 0xCD, 0xEF]
        _ = write(fds[1], reply, reply.count)
      }
    }
    #expect(try DNS.exchangeOverTCP(fds[0], query: request) == response)
  }
}
