import Foundation

// MARK: - Подпись программ

public struct CodeSignature: Sendable, Equatable {
    public enum Kind: String, Sendable { case apple, appStore, developerID, adhoc, unsigned, invalid, missing }
    public var kind: Kind
    public var signer: String = ""
    public var teamID: String = ""
    public var notarized: Bool? = nil

    public var isTrusted: Bool { kind == .apple || kind == .appStore || (kind == .developerID && notarized != false) }
    public var describe: String {
        switch kind {
        case .apple: return "подпись Apple"
        case .appStore: return "из App Store"
        case .developerID:
            let n = notarized == false ? ", не проверена Apple (нет нотаризации)" : ""
            return "подписано: \(signer.isEmpty ? teamID : signer)\(n)"
        case .adhoc: return "самодельная подпись (ad-hoc), разработчик неизвестен"
        case .unsigned: return "без подписи"
        case .invalid: return "подпись повреждена или файл изменён после подписи"
        case .missing: return "файл не найден"
        }
    }
}

public enum Signatures {
    /// Разбор вывода `codesign -dv --verbose=2` (он пишет в stderr).
    public static func parse(codesignOutput out: String, status: Int32) -> CodeSignature {
        let low = out.lowercased()
        if low.contains("not signed at all") { return CodeSignature(kind: .unsigned) }
        if low.contains("no such file") { return CodeSignature(kind: .missing) }
        var authorities: [String] = []
        var team = ""
        var adhoc = false
        for raw in out.split(whereSeparator: \.isNewline) {
            let line = String(raw)
            if line.hasPrefix("Authority=") { authorities.append(String(line.dropFirst(10))) }
            if line.hasPrefix("TeamIdentifier=") { team = String(line.dropFirst(15)) }
            if line.hasPrefix("Signature=adhoc") { adhoc = true }
            if line.contains("flags=") && line.contains("adhoc") { adhoc = true }
        }
        if team == "not set" { team = "" }
        if status != 0 && authorities.isEmpty && !adhoc { return CodeSignature(kind: .invalid) }
        if adhoc && authorities.isEmpty { return CodeSignature(kind: .adhoc) }
        let first = authorities.first ?? ""
        if first == "Software Signing" || first.hasPrefix("Apple Code Signing") || first == "Apple iPhone OS Application Signing" {
            return CodeSignature(kind: .apple, signer: "Apple")
        }
        if first.hasPrefix("Apple Mac OS Application Signing") { return CodeSignature(kind: .appStore, signer: "App Store", teamID: team) }
        if first.hasPrefix("Developer ID Application:") || first.hasPrefix("Apple Development:") || first.hasPrefix("Mac Developer:") {
            let name = first.components(separatedBy: ": ").dropFirst().joined(separator: ": ")
            return CodeSignature(kind: .developerID, signer: name, teamID: team)
        }
        if !first.isEmpty { return CodeSignature(kind: .developerID, signer: first, teamID: team) }
        return CodeSignature(kind: adhoc ? .adhoc : .unsigned)
    }

    /// Системные места, которые защищены SIP: подпись там не проверяем.
    public static func isSystemPath(_ p: String) -> Bool {
        ["/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/bin/", "/sbin/", "/Library/Apple/"].contains { p.hasPrefix($0) }
    }
}

/// Кэш проверок подписи — один файл проверяется один раз за поиск.
public final class SignatureChecker {
    private let runner: CommandRunner
    private var cache: [String: CodeSignature] = [:]
    public init(runner: CommandRunner) { self.runner = runner }

    public func check(_ path: String, notarization: Bool = true) -> CodeSignature {
        if let c = cache[path] { return c }
        guard FileManager.default.fileExists(atPath: path) else { return CodeSignature(kind: .missing) }
        if Signatures.isSystemPath(path) { cache[path] = CodeSignature(kind: .apple, signer: "Apple"); return cache[path]! }
        let r = runner.run("/usr/bin/codesign", ["-dv", "--verbose=2", path], timeout: 30)
        var sig = Signatures.parse(codesignOutput: r.all, status: r.status)
        if sig.kind == .developerID && notarization {
            // spctl для исполняемого файла внутри .app проверяем по самому .app
            let target = Self.bundleRoot(of: path) ?? path
            let s = runner.run("/usr/sbin/spctl", ["-a", "-vv", "-t", "exec", target], timeout: 30).all.lowercased()
            if s.contains("notarized") { sig.notarized = true }
            else if s.contains("rejected") { sig.notarized = false }
        }
        cache[path] = sig
        return sig
    }

    /// /Applications/X.app/Contents/MacOS/x → /Applications/X.app
    public static func bundleRoot(of path: String) -> String? {
        guard let r = path.range(of: ".app/", options: .backwards) else { return nil }
        return String(path[..<r.lowerBound]) + ".app"
    }
}

// MARK: - Автозапуск launchd

public struct LaunchItem: Sendable, Equatable {
    public var plistPath: String
    public var label: String
    public var program: String          // исполняемый файл
    public var arguments: [String]
    public var runAtLoad: Bool
    public var keepAlive: Bool
    public var domain: Domain
    public enum Domain: String, Sendable { case userAgent = "агент пользователя", globalAgent = "агент для всех", daemon = "служба (root)" }
    public var commandLine: String { ([program] + arguments.dropFirst()).joined(separator: " ") }
}

public enum LaunchItems {
    public static func directories(home: URL = Paths.home) -> [(String, LaunchItem.Domain)] {
        [(home.appendingPathComponent("Library/LaunchAgents").path, .userAgent),
         ("/Library/LaunchAgents", .globalAgent),
         ("/Library/LaunchDaemons", .daemon)]
    }

    public static func parse(data: Data, plistPath: String, domain: LaunchItem.Domain) -> LaunchItem? {
        guard let obj = try? PropertyListSerialization.propertyList(from: data, options: [], format: nil),
              let d = obj as? [String: Any] else { return nil }
        let label = d["Label"] as? String ?? (plistPath as NSString).lastPathComponent
        let args = (d["ProgramArguments"] as? [Any])?.compactMap { $0 as? String } ?? []
        let program = (d["Program"] as? String) ?? args.first ?? ""
        let runAtLoad = d["RunAtLoad"] as? Bool ?? false
        var keep = false
        if let k = d["KeepAlive"] as? Bool { keep = k } else if d["KeepAlive"] is [String: Any] { keep = true }
        return LaunchItem(plistPath: plistPath, label: label, program: program, arguments: args.isEmpty ? [program] : args,
                          runAtLoad: runAtLoad, keepAlive: keep, domain: domain)
    }

    public static func scan(home: URL = Paths.home) -> [LaunchItem] {
        var out: [LaunchItem] = []
        for (dir, dom) in directories(home: home) {
            guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir) else { continue }
            for n in names where n.hasSuffix(".plist") {
                let p = dir + "/" + n
                guard let data = FileManager.default.contents(atPath: p) else { continue }
                if let it = parse(data: data, plistPath: p, domain: dom) { out.append(it) }
            }
        }
        return out
    }
}

// MARK: - Сетевые соединения

public struct NetConnection: Sendable, Equatable, Hashable {
    public var command: String
    public var pid: Int
    public var user: String
    public var localAddr: String
    public var localPort: Int
    public var remoteAddr: String
    public var remotePort: Int
    public var state: String
}

public enum Network {
    /// Разбор `lsof -nP -iTCP` (колонка NAME: 192.168.1.5:50000->1.2.3.4:443 (ESTABLISHED), [::1]:22 (LISTEN), *:5900 (LISTEN)).
    public static func parseLsof(_ out: String) -> [NetConnection] {
        var res: [NetConnection] = []
        for raw in out.split(whereSeparator: \.isNewline) {
            let line = String(raw)
            if line.hasPrefix("COMMAND") { continue }
            let cols = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard cols.count >= 9, let pid = Int(cols[1]) else { continue }
            guard let tcpIdx = cols.lastIndex(where: { $0 == "TCP" || $0 == "UDP" }), tcpIdx + 1 < cols.count else { continue }
            let name = cols[tcpIdx + 1]
            var state = ""
            if tcpIdx + 2 < cols.count { state = cols[tcpIdx + 2].trimmingCharacters(in: CharacterSet(charactersIn: "()")) }
            let parts = name.components(separatedBy: "->")
            let (la, lp) = splitHostPort(parts[0])
            var ra = "", rp = 0
            if parts.count > 1 { (ra, rp) = splitHostPort(parts[1]) }
            // в lsof имя команды с пробелами экранируется \x20
            let cmd = cols[0].replacingOccurrences(of: "\\x20", with: " ")
            res.append(NetConnection(command: cmd, pid: pid, user: cols[2], localAddr: la, localPort: lp, remoteAddr: ra, remotePort: rp, state: state))
        }
        return res
    }

    /// "1.2.3.4:443" / "[2a00::1]:443" / "*:22"
    public static func splitHostPort(_ s: String) -> (String, Int) {
        if s.hasPrefix("["), let close = s.firstIndex(of: "]") {
            let host = String(s[s.index(after: s.startIndex)..<close])
            let rest = s[s.index(after: close)...]
            return (host, Int(rest.dropFirst()) ?? 0)
        }
        guard let colon = s.lastIndex(of: ":") else { return (s, 0) }
        return (String(s[..<colon]), Int(s[s.index(after: colon)...]) ?? 0)
    }

    /// Порты, которые слушаются не только на этом компьютере (по `netstat -anv -p tcp` — видны все процессы, без пароля).
    public static func parseNetstatListening(_ out: String) -> Set<Int> {
        var ports = Set<Int>()
        for raw in out.split(whereSeparator: \.isNewline) {
            let line = String(raw)
            guard line.contains("LISTEN") else { continue }
            let cols = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard cols.count >= 4 else { continue }
            let local = cols[3]                                   // *.22  127.0.0.1.631  ::1.631  *.5900
            guard let dot = local.lastIndex(of: "."), let port = Int(local[local.index(after: dot)...]) else { continue }
            let host = String(local[..<dot])
            if host == "127.0.0.1" || host == "::1" || host.hasPrefix("127.") || host == "localhost" { continue }
            ports.insert(port)
        }
        return ports
    }

    /// Входящие установленные соединения: локальный порт = слушающий порт.
    public static func inbound(_ conns: [NetConnection], listening: Set<Int>) -> [NetConnection] {
        conns.filter { $0.state == "ESTABLISHED" && listening.contains($0.localPort) && !$0.remoteAddr.isEmpty }
    }
}

// MARK: - Программы удалённого доступа

public struct RemoteToolInfo: Sendable, Equatable {
    public var name: String
    public var apps: [String] = []          // .app
    public var plists: [String] = []        // автозапуск
    public var pids: [Int] = []             // запущенные процессы
    public var processPaths: [String] = []
    public var permissions: [String] = []   // доступ к экрану/управлению (TCC)
    public var running: Bool { !pids.isEmpty }
}

public enum RemoteTools {
    /// Имя для показа + шаблон (без учёта регистра) для имён программ, plist и процессов.
    public static let known: [(String, String)] = [
        ("AnyDesk", "anydesk"), ("TeamViewer", "teamviewer"), ("RustDesk", "rustdesk"), ("RuDesktop", "rudesktop"),
        ("Splashtop", "splashtop"), ("Chrome Remote Desktop", "chromoting|chrome remote desktop|remotedesktop\\.chrome"),
        ("AnyViewer", "anyviewer"), ("Parsec", "parsec"), ("RealVNC", "realvnc|vncserver|vnc server"),
        ("Jump Desktop", "jump desktop|jumpdesktop"), ("Screens Connect", "screens connect|screensconnect"),
        ("LogMeIn / GoTo", "logmein|gotoassist|goto resolve|gotoopener"), ("ScreenConnect", "screenconnect|connectwise"),
        ("Atera", "atera"), ("NoMachine", "nomachine|nxserver|nxnode"), ("Remote Utilities", "remote utilities|rutserv"),
        ("Getscreen", "getscreen"), ("HopToDesk", "hoptodesk"), ("DWService", "dwagent|dwservice"),
        ("Zoho Assist", "zoho assist|zohoassist"), ("Supremo", "supremo"), ("RemotePC", "remotepc"),
        ("Mesh Agent", "meshagent"), ("Ассистент", "^ассистент|assistant\\.app"), ("BeyondTrust", "bomgar|beyondtrust"),
        ("Kaseya", "kaseya"), ("NinjaRMM", "ninjarmm"), ("Tailscale", "tailscale"), ("ZeroTier", "zerotier"), ("ngrok", "ngrok")
    ]

    public static func match(_ text: String) -> String? {
        let low = text.lowercased()
        for (name, pattern) in known {
            if low.range(of: pattern, options: .regularExpression) != nil { return name }
        }
        return nil
    }

    /// Порты служб удалённого управления: SSH, Telnet, VNC/общий экран, ARD, RDP, TeamViewer, AnyDesk.
    public static let remotePorts: Set<Int> = [22, 23, 3283, 3389, 5800, 5900, 5901, 5902, 5938, 6568, 7070, 21118, 21119]
}
