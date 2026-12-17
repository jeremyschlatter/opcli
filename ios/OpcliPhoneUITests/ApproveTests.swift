import XCTest

/// Drives the app against a real daemon, which scripts/ios-sim-test sets
/// up: it passes the pairing in (TEST_RUNNER_OPCLI_PAIRING and
/// TEST_RUNNER_OPCLI_IDENTITY_SEED), and sends requests for the test to
/// approve or decline.
final class ApproveTests: XCTestCase {
    @MainActor
    func testAnswerRequests() throws {
        let env = ProcessInfo.processInfo.environment
        guard let pairing = env["OPCLI_PAIRING"], let seed = env["OPCLI_IDENTITY_SEED"] else {
            throw XCTSkip("run by scripts/ios-sim-test")
        }
        let app = XCUIApplication()
        app.launchEnvironment["OPCLI_PAIRING"] = pairing
        app.launchEnvironment["OPCLI_IDENTITY_SEED"] = seed
        app.launch()

        // The script sends one request to approve, then one to decline.
        for (n, button) in ["Approve", "Decline"].enumerated() {
            let b = app.buttons[button].firstMatch
            XCTAssertTrue(b.waitForExistence(timeout: 60), "no request \(n + 1)")
            let shot = XCTAttachment(screenshot: app.screenshot())
            shot.name = "request \(n + 1)"
            shot.lifetime = .keepAlways
            add(shot)
            b.tap()
            XCTAssertTrue(app.staticTexts["No requests"].waitForExistence(timeout: 30))
        }
        let shot = XCTAttachment(screenshot: app.screenshot())
        shot.name = "settled"
        shot.lifetime = .keepAlways
        add(shot)
    }
}
