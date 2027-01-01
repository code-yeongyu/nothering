import Foundation
@testable import PhoneLink
import Testing

/// Answers like a resolver: `/ok` echoes the query with its ID zeroed, `/error` fails.
private final class StubResolver: URLProtocol {
  override class func canInit(with request: URLRequest) -> Bool { true }
  override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
  override func stopLoading() {}

  override func startLoading() {
    let isValid = request.httpMethod == "POST"
      && request.value(forHTTPHeaderField: "Content-Type") == "application/dns-message"
    let status = isValid && request.url?.path == "/ok" ? 200 : 503
    let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: nil)!
    client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
    client?.urlProtocol(self, didLoad: Data([0, 0]) + body().dropFirst(2))
    client?.urlProtocolDidFinishLoading(self)
  }

  /// URLSession hands a protocol the body as a stream.
  private func body() -> Data {
    guard let stream = request.httpBodyStream else { return Data() }
    stream.open()
    defer { stream.close() }
    var buffer = [UInt8](repeating: 0, count: 512)
    let count = stream.read(&buffer, maxLength: buffer.count)
    return Data(buffer.prefix(max(count, 0)))
  }
}

@Suite struct DNSOverHTTPSTests {
  private let query = Data([0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 1, 97, 0, 0, 1, 0, 1])

  private func client() -> DNSOverHTTPS {
    let configuration = URLSessionConfiguration.ephemeral
    configuration.protocolClasses = [StubResolver.self]
    return DNSOverHTTPS(configuration: configuration)
  }

  @Test func postsTheQueryAndRestoresItsID() throws {
    #expect(try client().exchange(query, resolver: #require(URL(string: "https://192.0.2.1/ok"))) == query)
  }

  @Test func worksAgainAfterAFailure() throws {
    let client = client()
    #expect(throws: LinkError.self) {
      try client.exchange(query, resolver: #require(URL(string: "https://192.0.2.1/error")))
    }
    #expect(try client.exchange(query, resolver: #require(URL(string: "https://192.0.2.1/ok"))) == query)
  }
}
