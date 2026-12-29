import PhoneLink
import Testing

@MainActor
@Suite struct CaptureRequestsTests {
  private struct SaveError: Error {}

  @Test func turningOffAfterARemovalDoesNotRecreateTheConfiguration() async throws {
    let requests = CaptureRequests()
    let save = HeldSave()
    var dnsProxy: String?
    let on = requests.turnOn(configure: {}, start: {
      await save.hold()
      dnsProxy = "on"
    })
    await save.started()
    var disables = 0
    let removal = requests.remove { dnsProxy = nil }
    let off = requests.turnOff {
      disables += 1
      dnsProxy = "off"
    }
    try save.finish()
    try await on.value
    try await removal.value
    try await off.value
    #expect(disables == 0)
    #expect(dnsProxy == nil)

    requests.removalFinished()
    try await requests.turnOn(configure: {}, start: { dnsProxy = "on" }).value
    try await requests.turnOff { dnsProxy = "off" }.value
    #expect(dnsProxy == "off")
  }

  @Test func turningOffWhileATurnOnIsSavingKeepsCaptureOff() async throws {
    let requests = CaptureRequests()
    let save = HeldSave()
    var isStarted = false
    var dnsProxy = "on"
    let on = requests.turnOn(configure: { await save.hold() }, start: {
      isStarted = true
      dnsProxy = "on"
    })
    await save.started()
    let off = requests.turnOff { dnsProxy = "off" }
    try save.finish()
    try await on.value
    try await off.value
    #expect(!isStarted)
    #expect(dnsProxy == "off")
  }

  @Test func removingWhileATurnOnIsSavingLeavesNoConfiguration() async throws {
    let requests = CaptureRequests()
    let save = HeldSave()
    var isStarted = false
    var isConfigured = false
    let on = requests.turnOn(configure: {
      await save.hold()
      isConfigured = true
    }, start: { isStarted = true })
    await save.started()
    let removal = requests.remove { isConfigured = false }
    try save.finish()
    try await on.value
    try await removal.value
    #expect(!isStarted)
    #expect(!isConfigured)
  }

  @Test func turningOnDoesNothingUntilARemovalHasFinished() async throws {
    let requests = CaptureRequests()
    let deletion = HeldSave()
    var configures = 0
    let configure: @MainActor () -> Void? = { configures += 1 }
    let removal = requests.remove { await deletion.hold() }
    await deletion.started()
    let duringDeletion = requests.turnOn(configure: configure, start: {})
    try deletion.finish()
    try await removal.value
    try await duringDeletion.value
    try await requests.turnOn(configure: configure, start: {}).value
    #expect(configures == 0)
    #expect(!requests.isTurningOn)

    requests.removalFinished()
    try await requests.turnOn(configure: configure, start: {}).value
    #expect(configures == 1)
  }

  @Test func turningOnDoesNothingWhileARemovalWaitsForARestart() async throws {
    let requests = CaptureRequests()
    var configures = 0
    let configure: @MainActor () -> Void? = { configures += 1 }
    try await requests.remove {}.value
    requests.extensionActivated()
    #expect(requests.isRemoving)

    requests.removalFinished(needsRestart: true)
    #expect(!requests.isRemoving)
    try await requests.turnOn(configure: configure, start: {}).value
    #expect(configures == 0)

    requests.extensionActivated()
    try await requests.turnOn(configure: configure, start: {}).value
    #expect(configures == 1)
  }

  @Test func findingOnlyAnUninstallingExtensionBlocksTurningOn() async throws {
    let requests = CaptureRequests()
    let save = HeldSave()
    var starts = 0
    let beforeTheAnswer = requests.turnOn(configure: { await save.hold() }, start: { starts += 1 })
    await save.started()
    #expect(requests.extensionFound(isUninstalling: [true]))
    try save.finish()
    try await beforeTheAnswer.value
    try await requests.turnOn(configure: {}, start: { starts += 1 }).value
    #expect(starts == 0)

    requests.extensionActivated()
    try await requests.turnOn(configure: {}, start: { starts += 1 }).value
    #expect(starts == 1)
  }

  @Test func findingOnlyAnUninstallingExtensionDiscardsCaptureThatAlreadyStarted() async throws {
    let requests = CaptureRequests()
    var configuration: String?
    var discards = 0
    let discard: @MainActor () -> Void = {
      discards += 1
      configuration = nil
    }
    try await requests.turnOn(configure: {}, start: { configuration = "on" }).value
    for _ in 1...2 where requests.extensionFound(isUninstalling: [true]) {
      try await requests.discard(discard).value
    }
    #expect(discards == 1)
    // Saving a disabled configuration would create it again.
    try await requests.turnOff { configuration = "off" }.value
    #expect(configuration == nil)
    // The uninstall already ended for this app, so nothing would ever end a removal started here.
    #expect(!requests.isRemoving)
  }

  @Test func findingOnlyAnUninstallingExtensionDiscardsWhatATurnOnIsStillSaving() async throws {
    let requests = CaptureRequests()
    let save = HeldSave()
    var isConfigured = false
    var starts = 0
    let on = requests.turnOn(configure: {
      await save.hold()
      isConfigured = true
    }, start: { starts += 1 })
    await save.started()
    #expect(requests.extensionFound(isUninstalling: [true]))
    let discarding = requests.discard { isConfigured = false }
    try save.finish()
    try await on.value
    try await discarding.value
    #expect(starts == 0)
    #expect(!isConfigured)
  }

  @Test(arguments: [[], [false], [true, false]])
  func findingNoUninstallOrAnotherVersionLeavesCaptureAlone(isUninstalling: [Bool]) async throws {
    let requests = CaptureRequests()
    var starts = 0
    #expect(!requests.extensionFound(isUninstalling: isUninstalling))
    try await requests.turnOn(configure: {}, start: { starts += 1 }).value
    #expect(starts == 1)
  }

  @Test func anAutomaticTurnOnBeforeTheLookupNeverConfiguresAnUninstallingExtension() async throws {
    let requests = CaptureRequests()
    var configures = 0
    let held = requests.turnOn(isAutomatic: true, configure: { configures += 1 }, start: {})
    await runPendingTasks()
    #expect(requests.extensionFound(isUninstalling: [true]))
    try await held.value
    #expect(configures == 0)
  }

  @Test func anAutomaticTurnOnRunsOnceTheLookupFindsNoUninstall() async throws {
    let requests = CaptureRequests()
    var starts = 0
    let held = requests.turnOn(isAutomatic: true, configure: {}, start: { starts += 1 })
    await runPendingTasks()
    #expect(starts == 0)
    #expect(requests.isTurningOn)
    #expect(!requests.extensionFound(isUninstalling: [false]))
    try await held.value
    #expect(starts == 1)
    #expect(!requests.isTurningOn)

    try await requests.turnOn(isAutomatic: true, configure: {}, start: { starts += 1 }).value
    #expect(starts == 2)
  }

  @Test func anAutomaticTurnOnRunsWhenTheLookupFails() async throws {
    let requests = CaptureRequests()
    var starts = 0
    let held = requests.turnOn(isAutomatic: true, configure: {}, start: { starts += 1 })
    await runPendingTasks()
    #expect(starts == 0)
    requests.lookupCompleted()
    try await held.value
    #expect(starts == 1)
  }

  @Test func losingThePhoneReplacesAHeldTurnOn() async throws {
    let requests = CaptureRequests()
    var configures = 0
    let held = requests.turnOn(isAutomatic: true, configure: { configures += 1 }, start: {})
    await runPendingTasks()
    let off = requests.isTurningOn ? requests.turnOff {} : nil
    #expect(off != nil)
    #expect(!requests.isTurningOn)
    try await held.value
    try await off?.value
    requests.lookupCompleted()
    #expect(configures == 0)
  }

  @Test func turningOnByHandDoesNotWaitForTheLookupAndReplacesAHeldTurnOn() async throws {
    let requests = CaptureRequests()
    var started: [String] = []
    let held = requests.turnOn(isAutomatic: true, configure: {}, start: { started.append("automatic") })
    await runPendingTasks()
    try await requests.turnOn(configure: {}, start: { started.append("by hand") }).value
    try await held.value
    #expect(started == ["by hand"])
  }

  @Test func losingThePhoneReplacesATurnOnThatIsStillPending() async throws {
    let requests = CaptureRequests()
    let save = HeldSave()
    let enable = HeldSave()
    var starts = 0
    #expect(!requests.isTurningOn)

    let replaced = requests.turnOn(configure: { await save.hold() }, start: { starts += 1 })
    await save.started()
    let off = requests.isTurningOn ? requests.turnOff {} : nil
    #expect(!requests.isTurningOn)
    try save.finish()
    try await replaced.value
    try await off?.value
    #expect(starts == 0)

    let starting = requests.turnOn(configure: {}, start: { await enable.hold() })
    await enable.started()
    #expect(requests.isTurningOn)
    try enable.finish()
    try await starting.value
    #expect(!requests.isTurningOn)
  }

  @Test func onlyTheLatestTurnOnReportsItsError() async throws {
    let requests = CaptureRequests()
    let save = HeldSave()
    let replaced = requests.turnOn(configure: {
      await save.hold()
      throw SaveError()
    }, start: {})
    await save.started()
    let latest = requests.turnOn(configure: { throw SaveError() }, start: {})
    try save.finish()
    await #expect(throws: Never.self) { try await replaced.value }
    await #expect(throws: SaveError.self) { try await latest.value }
  }
}

/// Gives a turn-on that wrongly isn't held the chance to run. One that is held passes however long this takes.
@MainActor
private func runPendingTasks() async {
  await Task {}.value
}

/// A save that stays in progress until the test finishes it.
@MainActor
private final class HeldSave {
  private let (starts, didStart) = AsyncStream.makeStream(of: Void.self)
  private var continuation: CheckedContinuation<Void, Never>?

  func hold() async {
    await withCheckedContinuation {
      continuation = $0
      didStart.finish()
    }
  }

  func started() async {
    for await _ in starts {}
  }

  func finish() throws {
    try #require(continuation).resume()
  }
}
