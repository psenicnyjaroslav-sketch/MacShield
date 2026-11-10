import Foundation

/// Режимы командной строки — для проверки без окна (в том числе при сборке на GitHub):
///   MacShield --audit | --connections | --hunt [дни] | --diagnose | --version
public enum CLI {
    public static let modes = ["--audit", "--connections", "--hunt", "--diagnose", "--version"]

    public static func wants(_ args: [String]) -> Bool { args.contains { modes.contains($0) } }

    @discardableResult
    public static func run(_ args: [String], runner r: CommandRunner = SystemRunner(), out: @escaping (String) -> Void = { print($0) }) -> Int32 {
        let rep = Reporter { out($0.plain) }
        if args.contains("--version") { out("MacShield \(MacShieldVersion)"); return 0 }
        if args.contains("--audit") { Auditor(runner: r).run(rep) }
        if args.contains("--connections") { ConnectionsReport(runner: r).run(rep) }
        if let i = args.firstIndex(of: "--hunt") {
            let days = (i + 1 < args.count ? Int(args[i + 1]) : nil) ?? 7
            let res = Hunter(runner: r).run(HuntOptions(days: days, scanFiles: true, deep: false), rep)
            out("Находок: \(res.findings.count) (высоких \(res.high)), низких: \(res.low.count)")
        }
        if args.contains("--diagnose") { diagnose(r, out: out) }
        return rep.bad > 0 ? 2 : 0
    }

    /// Сырые ответы системных команд — чтобы сверить разбор с настоящей macOS.
    public static func diagnose(_ r: CommandRunner, out: (String) -> Void) {
        let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        let cmds: [(String, [String])] = [
            ("/usr/bin/sw_vers", []), ("/usr/bin/csrutil", ["status"]), ("/usr/bin/fdesetup", ["status"]),
            (fw, ["--getglobalstate"]), (fw, ["--getstealthmode"]), ("/usr/sbin/spctl", ["--status"]),
            ("/bin/launchctl", ["print-disabled", "system"]), ("/usr/sbin/sysadminctl", ["-screenLock", "status"]),
            ("/usr/bin/dscl", [".", "-read", "/Groups/admin", "GroupMembership"]),
            ("/usr/bin/profiles", ["status", "-type", "enrollment"]), ("/usr/bin/profiles", ["list"]),
            ("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.SoftwareUpdate"]),
            ("/usr/sbin/netstat", ["-anv", "-p", "tcp"]), ("/usr/sbin/lsof", ["+c", "0", "-nP", "-iTCP", "-sTCP:ESTABLISHED,LISTEN"]),
            ("/bin/ps", ["-axww", "-o", "pid=,ppid=,user=,comm="]),
            ("/usr/bin/codesign", ["-dv", "--verbose=2", "/System/Applications/Calculator.app"]),
            ("/usr/bin/codesign", ["-dv", "--verbose=2", "/bin/ls"]),
            ("/usr/sbin/spctl", ["-a", "-vv", "-t", "exec", "/System/Applications/Calculator.app"]),
            ("/usr/bin/sqlite3", ["-readonly", TCC.systemDB, "SELECT count(*) FROM access;"]),
            ("/usr/bin/crontab", ["-l"]),
        ]
        for (p, a) in cmds {
            let res = r.run(p, a, timeout: 60)
            out("\n##### \(p) \(a.joined(separator: " "))  [код \(res.status)]")
            let text = res.all
            let lines = text.split(separator: "\n", omittingEmptySubsequences: false)
            out(lines.prefix(60).joined(separator: "\n") + (lines.count > 60 ? "\n… (ещё \(lines.count - 60) строк)" : ""))
        }
        let st = Auditor(runner: r).readState()
        out("\n##### Разобранное состояние:")
        out(String(describing: st))
    }
}
