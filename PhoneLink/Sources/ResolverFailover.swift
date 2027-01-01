import Foundation

/// Tries resolvers in order, starting with the last one that answered, so one a network blocks only
/// costs the lookups that find it out.
public final class ResolverFailover: @unchecked Sendable {
  private let resolvers: [String]
  private let lock = NSLock()
  private var preferred = 0

  public init(_ resolvers: [String]) {
    self.resolvers = resolvers
  }

  /// Asks the resolvers through the phone. While connections go around the phone, only one is asked before
  /// `directly`, so a phone that can't resolve either doesn't use up the asker's patience.
  public func answer<Answer>(
    isBypassing: Bool, viaPhone: (String) -> Answer?, directly: () -> Answer?
  ) -> Answer? {
    guard isBypassing else { return firstAnswer(viaPhone) }
    return firstAnswer(attempts: 1, viaPhone) ?? directly()
  }

  /// The first answer `attempt` gives, or nil when none of the first `attempts` resolvers gave one.
  public func firstAnswer<Answer>(attempts: Int = .max, _ attempt: (String) -> Answer?) -> Answer? {
    let start = lock.withLock { preferred }
    for offset in resolvers.indices.prefix(attempts) {
      let index = (start + offset) % resolvers.count
      if let answer = attempt(resolvers[index]) {
        lock.withLock { preferred = index }
        return answer
      }
    }
    return nil
  }
}
