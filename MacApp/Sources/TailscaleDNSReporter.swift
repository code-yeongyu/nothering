import Foundation
import NetworkExtension
import PhoneLink

/// Tells the proxy extension how Tailscale resolves names, which the extension can't find out from its
/// sandbox. While capture is on, it asks Tailscale's command line tool once a minute and whenever macOS
/// changes its DNS settings or the Wi-Fi network. If this stops, the extension soon treats the configuration
/// as unknown.
@MainActor
final class TailscaleDNSReporter {
  static let shared = TailscaleDNSReporter()
  private static let interval: Duration = .seconds(60)
  /// Lets a burst of changes end, and the extension handle them, before it gets the new configuration.
  private static let settlingTime: Duration = .seconds(1)

  private var isCapturing = false
  private var mayAskPhone: @MainActor () -> Bool = { false }
  private var reporting: Task<Void, Never>?

  /// While `mayAskPhone` returns false, the configuration counts as unknown.
  func start(mayAskPhone: @escaping @MainActor () -> Bool) {
    self.mayAskPhone = mayAskPhone
    NotificationCenter.default.addObserver(forName: .NEVPNStatusDidChange, object: nil, queue: .main) { [weak self] note in
      let status = (note.object as? NEVPNConnection)?.status
      MainActor.assumeIsolated { self?.statusDidChange(status) }
    }
    TailscaleResolver.shared.observeChanges { [weak self] in
      Task { @MainActor in self?.report(after: Self.settlingTime) }
    }
    Task { statusDidChange(await Self.session()?.status) }
  }

  /// Loading the configurations in `session()` can post the status again, so only a change counts.
  private func statusDidChange(_ status: NEVPNStatus?) {
    switch status {
    case .connected where !isCapturing:
      isCapturing = true
      report(after: .zero)
    case .disconnecting, .disconnected:
      isCapturing = false
      reporting?.cancel()
    default:
      break
    }
  }

  private func report(after delay: Duration) {
    guard isCapturing else { return }
    reporting?.cancel()
    reporting = Task {
      try? await Task.sleep(for: delay)
      while !Task.isCancelled {
        var wasRefused = false
        // The token comes first, so if anything changes while the tool runs, the extension refuses the result.
        if let session = await Self.session(), let token = await Self.send(Data(), to: session) {
          let configuration = mayAskPhone() ? await TailscaleCLI.dnsConfiguration(token: token) : nil
          guard !Task.isCancelled else { return }
          let message = configuration?.message ?? TailscaleDNSConfiguration.unknownMessage
          let currentToken = await Self.send(message, to: session)
          wasRefused = currentToken != nil && currentToken != token
        }
        try? await Task.sleep(for: wasRefused ? Self.settlingTime : Self.interval)
      }
    }
  }

  /// Returns the extension's token, or nil if it can't be reached or is too old to have one.
  private static func send(_ message: Data, to session: NETunnelProviderSession) async -> String? {
    await withCheckedContinuation { continuation in
      do {
        try session.sendProviderMessage(message) { reply in
          continuation.resume(returning: reply.map { String(decoding: $0, as: UTF8.self) })
        }
      } catch {
        continuation.resume(returning: nil)
      }
    }
  }

  private static func session() async -> NETunnelProviderSession? {
    let managers = (try? await NETransparentProxyManager.loadAllFromPreferences()) ?? []
    let manager = managers.first {
      ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == ExtensionController.extensionIdentifier
    }
    return manager?.connection as? NETunnelProviderSession
  }
}

private enum TailscaleCLI {
  private static let paths = [
    "/Applications/Tailscale.app/Contents/MacOS/Tailscale", "/opt/homebrew/bin/tailscale", "/usr/local/bin/tailscale",
  ]
  private static let timeout: TimeInterval = 5

  static func dnsConfiguration(token: String) async -> TailscaleDNSConfiguration? {
    await withCheckedContinuation { continuation in
      DispatchQueue.global(qos: .utility).async {
        // The debug command prints only the DNS settings, not the whole network map.
        guard let dnsStatus = output(of: ["dns", "status", "--json"]),
          let dnsConfig = output(of: ["debug", "localapi", "dns-config"]),
          // Tailscale refuses `.onion` names itself, so this sends nothing. It still prints the resolvers
          // a name without a route goes to.
          let dnsQuery = output(of: ["dns", "query", "--json", "nothering.onion"]),
          let status = output(of: ["status", "--json", "--peers=false"])
        else { return continuation.resume(returning: nil) }
        continuation.resume(
          returning: TailscaleDNSConfiguration(
            dnsStatus: dnsStatus, dnsConfig: dnsConfig, dnsQuery: dnsQuery, status: status, token: token
          ) { resolvers in
            // Any other resolver may be out on the internet, and isn't the phone.
            guard let wifi = TailscaleResolver.shared.wifiInterface(routingThrough: resolvers) else { return nil }
            return resolvers.first { PhoneProof.isPhone(at: $0, over: wifi) }
          }
        )
      }
    }
  }

  /// What the tool prints, or nil if it's missing, fails or takes too long.
  private static func output(of arguments: [String]) -> Data? {
    guard let path = paths.first(where: FileManager.default.isExecutableFile) else { return nil }
    let process = Process()
    let pipe = Pipe()
    process.executableURL = URL(filePath: path)
    process.arguments = arguments
    // Without this, the app's executable opens the app instead of acting as the command line tool.
    process.environment = ProcessInfo.processInfo.environment.merging(["TAILSCALE_BE_CLI": "1"]) { $1 }
    process.standardInput = FileHandle.nullDevice
    process.standardOutput = pipe
    process.standardError = FileHandle.nullDevice
    guard (try? process.run()) != nil else { return nil }
    let deadline = DispatchWorkItem { if process.isRunning { kill(process.processIdentifier, SIGKILL) } }
    DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout, execute: deadline)
    let data = try? pipe.fileHandleForReading.readToEnd()
    process.waitUntilExit()
    deadline.cancel()
    return process.terminationReason == .exit && process.terminationStatus == 0 ? data : nil
  }
}
