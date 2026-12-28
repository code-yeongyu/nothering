@testable import PhoneLink
import Testing

@Suite struct USBMuxTests {
  @Test func picksTheSecondDeviceWhenOnlyItAnswers() throws {
    let choice = try USBMux.chooseDevice(from: [3, 7]) { $0 == 7 }
    #expect(choice.deviceID == 7)
    #expect(choice.answers)
  }

  @Test func keepsTheFirstDeviceWhenNoneAnswers() throws {
    let choice = try USBMux.chooseDevice(from: [3, 7]) { _ in false }
    #expect(choice.deviceID == 3)
    #expect(!choice.answers)
  }

  @Test func reportsNoUSBDeviceWhenNothingIsAttached() {
    let error = #expect(throws: LinkError.self) {
      try USBMux.chooseDevice(from: []) { _ in true }
    }
    #expect(error?.kind == .noUSBDevice)
  }
}
