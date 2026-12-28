import Foundation
import Network
import Synchronization

/// Tells the phone's hotspot from any other router by asking it for something only Nothering provides.
public enum PhoneProof {
  /// Asks for no authentication, then for an event stream (ProxyCore's `ProxyEvent`). The phone opens no
  /// connection for it and counts no traffic.
  private static let request = Data([0x05, 0x01, 0x00] + [0x05, 0x84, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
  /// Other SOCKS5 servers have to refuse the command, since the standard doesn't define it.
  private static let reply = Data([0x05, 0x00] + [0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])

  /// Whether Nothering on the phone answers at `address`, a router of the network behind `interface`. It only
  /// accepts clients of its own hotspot there, so a phone that merely joined the same network doesn't answer.
  /// The connection is bound to the interface, since a router of another network can have the same address.
  /// Blocks for up to `timeout`.
  public static func isPhone(
    at address: String, port: UInt16 = 11080, over interface: NWInterface?, timeout: TimeInterval = 2
  ) -> Bool {
    guard let port = NWEndpoint.Port(rawValue: port) else { return false }
    let parameters = NWParameters.tcp
    parameters.requiredInterface = interface
    parameters.preferNoProxies = true
    let connection = NWConnection(host: NWEndpoint.Host(address), port: port, using: parameters)
    defer { connection.cancel() }
    let isPhone = Mutex(false)
    let finished = DispatchSemaphore(value: 0)
    connection.stateUpdateHandler = { state in
      switch state {
      case .waiting, .failed: finished.signal()
      default: break
      }
    }
    connection.send(content: request, completion: .idempotent)
    connection.receive(minimumIncompleteLength: reply.count, maximumLength: reply.count) { data, _, _, _ in
      isPhone.withLock { $0 = data == reply }
      finished.signal()
    }
    // Not a global queue: its threads can all be blocked, like this one, and the reply would then come too late.
    connection.start(queue: DispatchQueue(label: "app.nothering.phone-proof", qos: .utility))
    _ = finished.wait(timeout: .now() + timeout)
    return isPhone.withLock { $0 }
  }
}
