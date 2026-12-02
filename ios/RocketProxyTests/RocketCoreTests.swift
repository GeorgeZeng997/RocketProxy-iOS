import XCTest
import RocketCore
@testable import RocketProxy

final class RocketCoreTests: XCTestCase {
    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("RocketCoreTests-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
    }

    func testCAAndMobileConfigGeneration() throws {
        var err: NSError?
        guard let ctrl = RocketcoreNewController(tempDir.path, &err) else {
            XCTFail("RocketcoreNewController failed: \(String(describing: err))")
            return
        }

        let caInfoJSON = ctrl.getCAInfoJSON()
        let caInfo = try JSONDecoder().decode(CAInfo.self, from: Data(caInfoJSON.utf8))
        XCTAssertEqual(caInfo.commonName, "RocketProxy Local Root CA")
        XCTAssertFalse(caInfo.fingerprint.isEmpty)

        guard let mcData = ctrl.getMobileConfig(),
              let mcStr = String(data: mcData, encoding: .utf8) else {
            XCTFail("Expected non-empty mobileconfig")
            return
        }
        XCTAssertTrue(mcStr.contains("com.apple.security.root"))
        XCTAssertTrue(mcStr.contains("RocketProxy Local Root CA"))
    }

    func testBodyRewriteAndJSScriptInSimulator() throws {
        var err: NSError?
        guard let ctrl = RocketcoreNewController(tempDir.path, &err) else {
            XCTFail("RocketcoreNewController failed: \(String(describing: err))")
            return
        }

        // Import Shadowrocket/Surge .conf rules
        let conf = """
        [MITM]
        enable = true
        hostname = %APPEND% api.example.com, *.demo.io, -skip.demo.io

        [Body Rewrite]
        http-response ^https://api\\.example\\.com/user "free" "pro"
        """
        try ctrl.importConf(conf, replace: false)

        // Verify body rewrite rule works
        let dryRunJSON = ctrl.evalResponseDryRun("https://api.example.com/user", body: #"{"tier":"free"}"#)
        let result = try JSONDecoder().decode(DryRunResult.self, from: Data(dryRunJSON.utf8))
        XCTAssertTrue(result.modified)
        XCTAssertEqual(result.body, #"{"tier":"pro"}"#)

        // Verify built-in JS script ($response.body -> $done) works on httpbin.org/get
        let jsDryRun = ctrl.evalResponseDryRun("https://httpbin.org/get", body: #"{"origin":"1.1.1.1"}"#)
        let jsRes = try JSONDecoder().decode(DryRunResult.self, from: Data(jsDryRun.utf8))
        XCTAssertTrue(jsRes.modified)
        XCTAssertTrue(jsRes.body?.contains("rocket_proxy") == true)
    }

    func testLocalLoopbackProxyAndWebAPIInSimulator() async throws {
        var err: NSError?
        guard let ctrl = RocketcoreNewController(tempDir.path, &err) else {
            XCTFail("RocketcoreNewController failed: \(String(describing: err))")
            return
        }

        try ctrl.start(withHost: "127.0.0.1", proxyPort: 0, uiPort: 0)
        defer { try? ctrl.stop() }

        XCTAssertTrue(ctrl.isRunning())
        let uiPort = ctrl.uiPort()
        XCTAssertGreaterThan(uiPort, 0)

        let statusURL = URL(string: "http://127.0.0.1:\(uiPort)/api/status")!
        let (data, response) = try await URLSession.shared.data(from: statusURL)
        let httpResp = try XCTUnwrap(response as? HTTPURLResponse)
        XCTAssertEqual(httpResp.statusCode, 200)

        let status = try JSONDecoder().decode(CoreStatus.self, from: data)
        XCTAssertTrue(status.mitmEnabled)
        XCTAssertEqual(status.ca.commonName, "RocketProxy Local Root CA")

        let mcURL = URL(string: "http://127.0.0.1:\(uiPort)/ca.mobileconfig")!
        let (_, mcResp) = try await URLSession.shared.data(from: mcURL)
        let mcHTTP = try XCTUnwrap(mcResp as? HTTPURLResponse)
        XCTAssertEqual(mcHTTP.statusCode, 200)
    }
}
