/// Carries out requests to turn capture on, turn it off, or remove its configurations one at a time, and lets
/// the last one win even when an earlier turn-on is still saving.
@MainActor
public final class CaptureRequests {
  private enum Removal { case running, waitingForRestart }

  private var removal: Removal?
  /// Identifies the newest request. It changes as soon as a request is made, before any of its work runs.
  private var latest = 0
  private var unfinishedTurnOn: Int?
  private let changes = SerialChanges()
  private var isRemoved = false
  private var isLookedUp = false
  private var heldTurnOn: CheckedContinuation<Void, Never>?

  public init() {}

  /// Whether a removal was requested and `removalFinished` hasn't been called for it yet.
  public var isRemoving: Bool { removal == .running }

  /// Whether the newest request is a turn-on that hasn't finished, so capture may be about to start.
  public var isTurningOn: Bool { unfinishedTurnOn == latest }

  /// Runs `start` only if `configure` returned something to start and no newer request came in meanwhile.
  /// A replaced turn-on reports no error. During a removal, or while one waits for a restart, it does nothing,
  /// since the extension is going away.
  ///
  /// An automatic turn-on is held until the launch's first extension lookup completes, since an uninstall from an
  /// earlier launch may still wait for a restart. It's held before the queue, so other requests don't wait for it.
  public func turnOn<Configuration>(
    isAutomatic: Bool = false,
    configure: @escaping @MainActor () async throws -> Configuration?,
    start: @escaping @MainActor (Configuration) async throws -> Void
  ) -> Task<Void, Error> {
    guard removal == nil else { return Task {} }
    let request = next()
    unfinishedTurnOn = request
    let turnOn: @MainActor () async throws -> Void = {
      defer { if self.unfinishedTurnOn == request { self.unfinishedTurnOn = nil } }
      guard request == self.latest else { return }
      do {
        guard let configuration = try await configure(), request == self.latest else { return }
        self.isRemoved = false
        try await start(configuration)
      } catch where request != self.latest {}
    }
    guard isAutomatic, !isLookedUp else { return changes.enqueue(turnOn) }
    return Task {
      if !self.isLookedUp, request == self.latest {
        await withCheckedContinuation { self.heldTurnOn = $0 }
      }
      try await self.changes.enqueue(turnOn).value
    }
  }

  /// Lets a held turn-on go ahead, unless a newer request replaced it. Later lookups don't hold anything.
  public func lookupCompleted() {
    isLookedUp = true
    releaseHeldTurnOn()
  }

  /// Skips `disable` after a removal, since saving a disabled configuration would create it again.
  @discardableResult
  public func turnOff(disable: @escaping @MainActor () async throws -> Void) -> Task<Void, Error> {
    _ = next()
    return changes.enqueue {
      guard !self.isRemoved else { return }
      try await disable()
    }
  }

  /// Deletes the configurations. The removal lasts until `removalFinished`, once the extension's uninstall ended.
  public func remove(_ remove: @escaping @MainActor () async throws -> Void) -> Task<Void, Error> {
    removal = .running
    return discard(remove)
  }

  /// Deletes the configurations without waiting for an uninstall: one from an earlier launch already deleted them,
  /// so they can only come from a turn-on before `extensionFound`.
  @discardableResult
  public func discard(_ delete: @escaping @MainActor () async throws -> Void) -> Task<Void, Error> {
    _ = next()
    return changes.enqueue {
      try await delete()
      self.isRemoved = true
    }
  }

  /// Lets capture turn on again, whether or not the uninstall succeeded. An uninstall that needs a restart can
  /// leave the extension working until then, so capture stays off unless the extension is activated again.
  public func removalFinished(needsRestart: Bool = false) {
    removal = needsRestart ? .waitingForRestart : nil
  }

  /// Picks up an uninstall from an earlier launch that still waits for a restart: every version macOS lists is
  /// uninstalling. After an update, only the old one is, next to the version in use. Returns whether this is news,
  /// and capture must be stopped and its configurations discarded in case it was turned on before macOS answered.
  public func extensionFound(isUninstalling versions: [Bool]) -> Bool {
    defer { lookupCompleted() }
    guard removal == nil, !versions.isEmpty, versions.allSatisfy({ $0 }) else { return false }
    removal = .waitingForRestart
    // Replaces a turn-on that is still saving.
    _ = next()
    return true
  }

  /// Ends the wait for a restart, and for a lookup macOS hasn't answered. A removal that is still running goes on.
  public func extensionActivated() {
    lookupCompleted()
    if removal == .waitingForRestart { removal = nil }
  }

  private func next() -> Int {
    latest += 1
    // The held turn-on is no longer the latest, so it ends without doing anything.
    releaseHeldTurnOn()
    return latest
  }

  private func releaseHeldTurnOn() {
    heldTurnOn?.resume()
    heldTurnOn = nil
  }
}
