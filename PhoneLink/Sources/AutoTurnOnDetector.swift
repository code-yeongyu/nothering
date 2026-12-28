import Foundation

/// Decides when the Mac should turn capture on or off with the phone's proxy. Losing the proxy takes
/// two checks in a row, since one slow probe shouldn't send every new connection around the phone.
/// Times are seconds on any clock that only moves forward.
public struct AutoTurnOnDetector: Sendable {
  public enum Action: Sendable {
    case turnOn
    case turnOff
    /// The proxy didn't answer once; refresh again after `recheckDelay`.
    case checkAgain
  }

  public static let recheckDelay: TimeInterval = 1

  private var isEnabled = false
  private var isReachable = false
  private var missedAt: TimeInterval?
  /// When the option or the connection mode last changed. A miss from a refresh that began earlier
  /// says nothing about the current settings.
  private var changedAt = -TimeInterval.infinity
  private var newestStartedAt = -TimeInterval.infinity

  public init() {}

  /// Follows the user's option. While it's off, refreshes only update what turning it on starts from.
  public mutating func setEnabled(_ isEnabled: Bool, now: TimeInterval) {
    guard isEnabled != self.isEnabled else { return }
    self.isEnabled = isEnabled
    changedAt = now
    // The proxy was already missing when last seen, so turning the option on again isn't a loss.
    if missedAt != nil { isReachable = false }
    missedAt = nil
  }

  /// Makes a new connection mode miss twice on its own before the proxy counts as gone.
  public mutating func modeChanged(now: TimeInterval) {
    changedAt = now
    missedAt = nil
  }

  /// Returns whether to use the result of a refresh that began at `startedAt`. Refreshes overlap, so a
  /// slow miss can end after a newer refresh got an answer, and must not replace that answer.
  public mutating func accept(startedAt: TimeInterval) -> Bool {
    guard startedAt >= newestStartedAt else { return false }
    newestStartedAt = startedAt
    return true
  }

  /// Returns what to do about a link refresh that began at `startedAt` and ended at `now`.
  public mutating func refreshed(isReachable: Bool, startedAt: TimeInterval, now: TimeInterval) -> Action? {
    guard isEnabled else {
      self.isReachable = isReachable
      return nil
    }
    if isReachable {
      missedAt = nil
      guard !self.isReachable else { return nil }
      self.isReachable = true
      return .turnOn
    }
    guard self.isReachable, startedAt >= changedAt else { return nil }
    guard let missedAt else {
      missedAt = now
      return .checkAgain
    }
    // Refreshes can overlap, and losing the link closes the event stream, which refreshes at once.
    // Those see the same hiccup as the first miss, so they don't count as the second one.
    guard startedAt - missedAt >= Self.recheckDelay else { return .checkAgain }
    self.missedAt = nil
    self.isReachable = false
    return .turnOff
  }
}
