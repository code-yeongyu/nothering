import Foundation
import NetworkExtension
import PhoneLink

/// Tells the proxy extension how Tailscale resolves names, which the extension can't find out from its
/// sandbox. While capture is on, it asks Tailscale's command line tool once a minute and whenever macOS
/// changes its DNS settings. If this stops, the extension soon treats the configuration as unknown.
@MainActor
final class TailscaleDNSReporter {
  static let shared = TailscaleDNSReporter()
  private static let interval: Duration = .seconds(60)
  /// Lets a burst of changes end, and the extension handle them, before it gets the new configuration.
  private static let settlingTime: Duration = .seconds(1)

  private var isCapturing = false
  private var reporting: Task<Void, Never>?

  func start() {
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
        // Taken first, so if they change while the tool runs, the extension refuses the result.
        let entries = TailscaleResolver.shared.entries
        let configuration = await TailscaleCLI.dnsConfiguration(under: entries)
        let session = await Self.session()
        // A change since then started a new report, and this one may describe the old settings.
        guard !Task.isCancelled else { return }
        // An empty message makes the extension forget what it knew.
        try? session?.sendProviderMessage(configuration?.message ?? Data(), responseHandler: nil)
        try? await Task.sleep(for: Self.interval)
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

  static func dnsConfiguration(under entries: DNSEntries) async -> TailscaleDNSConfiguration? {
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
            dnsStatus: dnsStatus, dnsConfig: dnsConfig, dnsQuery: dnsQuery, status: status, entries: entries
          )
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
