import PhoneLink
import Testing

@MainActor
@Suite struct SerialChangesTests {
  private struct SaveError: Error {}

  @Test func aChangeWaitsForTheOneBeforeIt() async throws {
    let changes = SerialChanges()
    let (started, didStart) = AsyncStream.makeStream(of: Void.self)
    var release: CheckedContinuation<Void, Never>?
    var saved: [String] = []
    let off = changes.enqueue {
      await withCheckedContinuation {
        release = $0
        didStart.finish()
      }
      saved.append("off")
    }
    for await _ in started {}
    let on = changes.enqueue { saved.append("on") }
    try #require(release).resume()
    try await off.value
    try await on.value
    #expect(saved == ["off", "on"])
  }

  @Test func aFailedChangeKeepsItsErrorAndLetsTheNextOneRun() async throws {
    let changes = SerialChanges()
    let (started, didStart) = AsyncStream.makeStream(of: Void.self)
    var release: CheckedContinuation<Void, Never>?
    var finished: [String] = []
    let off = changes.enqueue {
      await withCheckedContinuation {
        release = $0
        didStart.finish()
      }
      finished.append("off")
      throw SaveError()
    }
    for await _ in started {}
    let on = changes.enqueue { finished.append("on") }
    try #require(release).resume()
    await #expect(throws: SaveError.self) { try await off.value }
    try await on.value
    #expect(finished == ["off", "on"])
  }
}
