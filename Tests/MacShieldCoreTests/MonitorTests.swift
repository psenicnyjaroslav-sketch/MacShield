import XCTest
@testable import MacShieldCore

final class MonitorTests: XCTestCase {
    func item(_ path: String, label: String, prog: String = "/Applications/A.app/Contents/MacOS/A") -> LaunchItem {
        LaunchItem(plistPath: path, label: label, program: prog, arguments: [prog], runAtLoad: true, keepAlive: false, domain: .userAgent)
    }

    func testFirstRunIsBaselineOnly() {
        let m = Monitor(runner: FakeRunner())
        let (s, alerts) = m.evaluate(state: MonitorState(), items: [item("/L/a.plist", label: "a")], tools: [], listening: [],
                                     inbound: [], profiles: 0, sshLog: "")
        XCTAssertTrue(alerts.isEmpty)
        XCTAssertTrue(s.initialized)
        XCTAssertEqual(s.plists, ["/L/a.plist"])
    }

    func testNewPlistToolPortProfile() {
        let m = Monitor(runner: FakeRunner())
        var old = MonitorState(); old.initialized = true; old.plists = ["/L/a.plist"]
        var tool = RemoteToolInfo(name: "AnyDesk"); tool.pids = [42]
        let (s, alerts) = m.evaluate(state: old,
                                     items: [item("/L/a.plist", label: "a"), item("/L/evil.plist", label: "com.apple.fake", prog: "/bin/bash")],
                                     tools: [tool], listening: [22, 631], inbound: [], profiles: 1, sshLog: "")
        let titles = alerts.map(\.title)
        XCTAssertTrue(titles.contains { $0.contains("автозапуск") })
        XCTAssertTrue(titles.contains { $0.contains("удалённого доступа") })
        XCTAssertTrue(titles.contains { $0.contains("порт") })
        XCTAssertTrue(titles.contains { $0.contains("профиль") })
        XCTAssertEqual(s.openPorts, [22])
        // повтор той же картины — без новых тревог
        let (_, again) = m.evaluate(state: s, items: [item("/L/a.plist", label: "a"), item("/L/evil.plist", label: "com.apple.fake", prog: "/bin/bash")],
                                    tools: [tool], listening: [22], inbound: [], profiles: 1, sshLog: "")
        XCTAssertTrue(again.isEmpty)
    }

    func testOwnAgentIgnored() {
        let m = Monitor(runner: FakeRunner())
        var old = MonitorState(); old.initialized = true
        let own = item("/Users/a/Library/LaunchAgents/\(Monitor.label).plist", label: Monitor.label)
        let (_, alerts) = m.evaluate(state: old, items: [own], tools: [], listening: [], inbound: [], profiles: 0, sshLog: "")
        XCTAssertTrue(alerts.isEmpty)
    }

    func testInboundAndSSHDedup() {
        let m = Monitor(runner: FakeRunner())
        let c = NetConnection(command: "sshd", pid: 1, user: "root", localAddr: "192.168.1.5", localPort: 22, remoteAddr: "5.6.7.8", remotePort: 5000, state: "ESTABLISHED")
        let log = """
        2026-11-10 12:00:01 sshd[1]: Accepted password for alice from 5.6.7.8 port 5000 ssh2
        2026-11-10 12:00:02 sshd[1]: Failed password for root from 9.9.9.9 port 1 ssh2
        """
        let now = Date()
        let (s, alerts) = m.evaluate(state: MonitorState(), items: [], tools: [], listening: [22], inbound: [c], profiles: 0, sshLog: log, now: now)
        XCTAssertTrue(alerts.contains { $0.title.contains("интернета") && $0.critical })
        XCTAssertTrue(alerts.contains { $0.text.contains("alice") && $0.text.contains("5.6.7.8") })
        XCTAssertFalse(alerts.contains { $0.key == "ssh-fail" })
        let (_, again) = m.evaluate(state: s, items: [], tools: [], listening: [22], inbound: [c], profiles: 0, sshLog: log, now: now.addingTimeInterval(120))
        XCTAssertTrue(again.isEmpty, "одна и та же тревога — не чаще раза в час")
        let (_, later) = m.evaluate(state: s, items: [], tools: [], listening: [22], inbound: [c], profiles: 0, sshLog: log, now: now.addingTimeInterval(3700))
        XCTAssertFalse(later.isEmpty)
    }

    func testAgentPlist() throws {
        let d = Monitor.agentPlist(executable: "/Applications/MacShield.app/Contents/MacOS/MacShield")
        let p = try XCTUnwrap(PropertyListSerialization.propertyList(from: d, options: [], format: nil) as? [String: Any])
        XCTAssertEqual(p["ProgramArguments"] as? [String], ["/Applications/MacShield.app/Contents/MacOS/MacShield", "--monitor"])
        XCTAssertEqual(p["StartInterval"] as? Int, 60)
    }
}
