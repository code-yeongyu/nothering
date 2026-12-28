import Foundation
import PhoneLink

/// Points macOS's SOCKS proxy setting at the local forwarder and restores the previous settings.
///
/// Applied to every enabled network service: the effective global proxy can come from a service
/// other than the one holding the default route (e.g. an active VPN such as Tailscale).
struct SystemProxy {
  private struct Setting {
    let service: String
    let enabled: Bool
    let server: String
    let port: String
  }

  private let previous: [Setting]

  var services: [String] { previous.map(\.service) }

  init() throws {
    let list = try run("/usr/sbin/networksetup", ["-listallnetworkservices"])
    let services = list.split(separator: "\n").dropFirst().map(String.init).filter { !$0.hasPrefix("*") }
    previous = try services.map { service in
      let current = try run("/usr/sbin/networksetup", ["-getsocksfirewallproxy", service])
      let fields = Dictionary(uniqueKeysWithValues: current.split(separator: "\n").compactMap { line -> (String, String)? in
        let parts = line.split(separator: ":", maxSplits: 1).map { $0.trimmingCharacters(in: .whitespaces) }
        return parts.count == 2 ? (parts[0], parts[1]) : nil
      })
      return Setting(service: service, enabled: fields["Enabled"] == "Yes", server: fields["Server"] ?? "", port: fields["Port"] ?? "0")
    }
  }

  func enable(port: UInt16) throws {
    var attempted: [Setting] = []
    do {
      for setting in previous {
        // Recorded before the first command, since a failed command may still have changed something.
        attempted.append(setting)
        try run("/usr/sbin/networksetup", ["-setsocksfirewallproxy", setting.service, "127.0.0.1", String(port)])
        try run("/usr/sbin/networksetup", ["-setsocksfirewallproxystate", setting.service, "on"])
      }
    } catch {
      // The caller exits on failure, so services already changed would point at a dead port.
      // Services after the failed one are untouched and must stay that way.
      let failures = restore(attempted)
      if failures.isEmpty { throw error }
      throw LinkError("\(error.localizedDescription)\ncannot restore system proxy:\n\(failures.joined(separator: "\n"))")
    }
  }

  /// Restores every service even if some fail, and returns the error of each failed command.
  func restore() -> [String] {
    restore(previous)
  }

  private func restore(_ settings: [Setting]) -> [String] {
    var failures: [String] = []
    func succeeds(_ arguments: [String]) -> Bool {
      do {
        try run("/usr/sbin/networksetup", arguments)
        return true
      } catch {
        let message = error.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
        // If networksetup can't be launched, the error doesn't say which command failed.
        let command = arguments.joined(separator: " ")
        failures.append(message.contains(command) ? message : "/usr/sbin/networksetup \(command) failed: \(message)")
        return false
      }
    }
    for setting in settings {
      let serverRestored = !setting.server.isEmpty
        && succeeds(["-setsocksfirewallproxy", setting.service, setting.server, setting.port])
      // Setting the server also turns the proxy on, so a proxy that was off is switched off afterwards.
      // Without its old server, a service must be off too, or it keeps pointing at the stopped forwarder.
      if !setting.enabled || !serverRestored {
        _ = succeeds(["-setsocksfirewallproxystate", setting.service, "off"])
      }
    }
    return failures
  }
}
