import Darwin
import Foundation
import Network
import NetworkExtension
import os
import PhoneLink

/// Tracks whether the app's forwarder can currently reach the phone, by periodically completing a
/// SOCKS5 greeting through it (the forwarder only answers once its upstream link is connected), and
/// whether the phone's app is new enough to relay UDP.
final class PhoneReachability {
  /// Shared by both providers, so lookups go around a failing phone together with connections.
  static let upstream = UpstreamHealth()

  private let forwarderPort: UInt16
  private let queue = DispatchQueue(label: "app.nothering.reachability", qos: .userInitiated)
  private let lock = NSLock()
  private var reachable = false
  private var datagramsSupported = false
  private var consecutiveFailures = 0
  private var isRechecking = false
  private var timer: DispatchSourceTimer?

  init(forwarderPort: UInt16) {
    self.forwarderPort = forwarderPort
  }

  var isReachable: Bool {
    !Self.upstream.shouldBypass && lock.withLock { reachable }
  }

  var supportsDatagrams: Bool {
    !Self.upstream.shouldBypass && lock.withLock { reachable && datagramsSupported }
  }

  func start() {
    let timer = DispatchSource.makeTimerSource(queue: queue)
    timer.schedule(deadline: .now(), repeating: 1)
    timer.setEventHandler { [weak self] in self?.probe() }
    timer.resume()
    self.timer = timer
  }

  func stop() {
    timer?.cancel()
    timer = nil
  }

  /// Call when a relay found the link closed. That counts as one missed probe and starts another right away,
  /// so a dead link is noticed without waiting for the timer, and a single dropped connection isn't enough.
  func linkDidClose() {
    let shouldProbe = lock.withLock {
      guard reachable, !isRechecking else { return false }
      isRechecking = true
      consecutiveFailures = max(consecutiveFailures, 1)
      return true
    }
    guard shouldProbe else { return }
    queue.async { [self] in
      probe()
      lock.withLock { isRechecking = false }
    }
  }

  private func probe() {
    var result = false
    var datagrams = false
    if let fd = try? TCP.connect(host: "127.0.0.1", port: forwarderPort, timeout: 2) {
      var timeout = timeval(tv_sec: 3, tv_usec: 0)
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
      result = (try? SOCKS5.greet(fd)) != nil
      datagrams = result && (try? SOCKS5.requestDatagramSession(fd)) != nil
      close(fd)
    }
    // Hysteresis: one slow probe under load shouldn't send every new connection around the phone.
    lock.withLock {
      consecutiveFailures = result ? 0 : consecutiveFailures + 1
      if result { datagramsSupported = datagrams }
      reachable = result || (reachable && consecutiveFailures < 2)
    }
  }
}
