/// Runs changes to shared state one at a time, in the order they were enqueued, so the last one always wins.
@MainActor
public final class SerialChanges {
  private var last: Task<Void, Error>?

  public init() {}

  /// Takes its place in line before returning. The task reports only its own change's error; an earlier
  /// change that failed doesn't stop it.
  @discardableResult
  public func enqueue(_ change: @escaping @MainActor () async throws -> Void) -> Task<Void, Error> {
    let previous = last
    let task = Task {
      _ = await previous?.result
      try await change()
    }
    last = task
    return task
  }
}
