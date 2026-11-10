import Foundation

public let MacShieldVersion = "1.0.0"
public let MacShieldBundleID = "ru.macshield.app"

// MARK: - Строки отчёта

public enum Level: String, Codable, Sendable {
    case head, ok, info, warn, bad
    public var prefix: String {
        switch self {
        case .head: return "==="
        case .ok:   return "[OK] "
        case .info: return "     "
        case .warn: return "[!]  "
        case .bad:  return "[!!!]"
        }
    }
}

public struct ReportLine: Identifiable, Sendable {
    public let id = UUID()
    public let level: Level
    public let text: String
    public init(_ level: Level, _ text: String) { self.level = level; self.text = text }
    public var plain: String { level == .head ? "\n=== \(text) ===" : "\(level.prefix) \(text)" }
}

/// Собирает строки отчёта и отдаёт их интерфейсу по мере появления.
public final class Reporter: @unchecked Sendable {
    public private(set) var lines: [ReportLine] = []
    public private(set) var bad = 0
    public private(set) var warn = 0
    private let sink: (ReportLine) -> Void
    private let lock = NSLock()

    public init(sink: @escaping (ReportLine) -> Void = { _ in }) { self.sink = sink }

    public func say(_ text: String, _ level: Level = .info) {
        let l = ReportLine(level, text)
        lock.lock()
        lines.append(l)
        if level == .bad { bad += 1 }
        if level == .warn { warn += 1 }
        lock.unlock()
        sink(l)
    }
    public func head(_ text: String) { say(text, .head) }

    public var text: String { lock.lock(); defer { lock.unlock() }; return lines.map(\.plain).joined(separator: "\n") }

    /// Сохраняет отчёт в папку отчётов и возвращает путь.
    @discardableResult
    public func save(_ name: String) -> URL? {
        let url = Paths.reports.appendingPathComponent("\(Paths.stamp())_\(name).txt")
        let header = "MacShield \(MacShieldVersion) — \(name)\nКомпьютер: \(MacHost.name)\nДата: \(Paths.humanDate())\n"
        try? Paths.ensure(Paths.reports)
        do { try (header + text + "\n").write(to: url, atomically: true, encoding: .utf8); return url } catch { return nil }
    }
}

// MARK: - Папки программы

public enum Paths {
    public static var home: URL { FileManager.default.homeDirectoryForCurrentUser }
    /// ~/Library/Application Support/MacShield — данные пользователя (не защищены TCC, запись без запросов)
    public static var support: URL { home.appendingPathComponent("Library/Application Support/MacShield", isDirectory: true) }
    public static var reports: URL { support.appendingPathComponent("Reports", isDirectory: true) }
    public static var evidence: URL { support.appendingPathComponent("Evidence", isDirectory: true) }
    public static var backupFile: URL { support.appendingPathComponent("backup.json") }
    public static var notifyFile: URL { support.appendingPathComponent("notify.json") }
    public static var monitorState: URL { support.appendingPathComponent("monitor-state.json") }
    public static var monitorLog: URL { support.appendingPathComponent("monitor.log") }
    /// Карантин — в системной папке, принадлежит root: вредоносная программа пользователя не сможет его подменить.
    public static let quarantine = "/Library/Application Support/MacShield/Quarantine"
    /// Журнал карантина — рядом с папкой карантина, читается программой без пароля (меняет его только root).
    public static let quarantineManifest = "/Library/Application Support/MacShield/quarantine.json"
    public static var launchAgent: URL { home.appendingPathComponent("Library/LaunchAgents/\(MacShieldBundleID).monitor.plist") }

    public static func ensure(_ url: URL) throws {
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
    }
    public static func stamp(_ d: Date = Date()) -> String {
        let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.dateFormat = "yyyy-MM-dd_HH-mm"
        return f.string(from: d)
    }
    public static func humanDate(_ d: Date = Date()) -> String {
        let f = DateFormatter(); f.locale = Locale(identifier: "ru_RU"); f.dateFormat = "dd.MM.yyyy HH:mm"
        return f.string(from: d)
    }
}

public enum MacHost {
    /// Имя компьютера без обращения к сети: ProcessInfo.hostName опрашивает Bonjour,
    /// и macOS 15+ из-за этого спрашивает разрешение на доступ к локальной сети.
    public static var name: String {
        var buf = [CChar](repeating: 0, count: 256)
        guard gethostname(&buf, buf.count) == 0 else { return "Mac" }
        let n = String(cString: buf)
        return n.hasSuffix(".local") ? String(n.dropLast(6)) : n
    }
    public static var user: String { NSUserName() }
    public static var uid: Int { Int(getuid()) }
}

// MARK: - JSON на диске

public enum JSONStore {
    public static func load<T: Decodable>(_ type: T.Type, from url: URL) -> T? {
        guard let d = try? Data(contentsOf: url) else { return nil }
        return try? JSONDecoder().decode(T.self, from: d)
    }
    public static func save<T: Encodable>(_ value: T, to url: URL) throws {
        try Paths.ensure(url.deletingLastPathComponent())
        let e = JSONEncoder(); e.outputFormatting = [.prettyPrinted, .sortedKeys]
        try e.encode(value).write(to: url, options: .atomic)
    }
}

// MARK: - IP-адреса

public enum IPAddr {
    /// Внутренний (локальный) адрес: частные сети, CGNAT, link-local, loopback, multicast.
    public static func isPrivate(_ ip: String) -> Bool {
        var s = ip.lowercased()
        if s.hasPrefix("[") { s = String(s.dropFirst().prefix { $0 != "]" }) }
        if let pct = s.firstIndex(of: "%") { s = String(s[..<pct]) }
        if s.hasPrefix("::ffff:") { s = String(s.dropFirst(7)) }
        if s.contains(":") {
            return s == "::1" || s == "::" || s.hasPrefix("fe8") || s.hasPrefix("fe9") || s.hasPrefix("fea") || s.hasPrefix("feb")
                || s.hasPrefix("fc") || s.hasPrefix("fd") || s.hasPrefix("ff")
        }
        let p = s.split(separator: ".").compactMap { Int($0) }
        guard p.count == 4 else { return true }   // непонятный адрес не считаем внешним
        switch (p[0], p[1]) {
        case (0, _), (10, _), (127, _): return true
        case (172, 16...31), (192, 168), (169, 254): return true
        case (100, 64...127): return true
        case (224...255, _): return true
        default: return false
        }
    }
    public static func isExternal(_ ip: String) -> Bool { !ip.isEmpty && ip != "*" && !isPrivate(ip) }
}

// MARK: - Находки поиска следов взлома

public enum FindingKind: String, Codable, Sendable, CaseIterable {
    case launchItem = "Автозапуск"
    case loginItem = "Объект входа"
    case process = "Процесс"
    case tool = "Удал. доступ"
    case connection = "Соединение"
    case file = "Файл"
    case profile = "Профиль"
    case shell = "Настройки оболочки"
    case sshKey = "Ключ SSH"
    case cron = "Расписание cron"
    case permission = "Разрешение"
    case setting = "Настройка"
}

public enum Severity: String, Codable, Sendable, Comparable {
    case low = "НИЗКАЯ", medium = "СРЕДНЯЯ", high = "ВЫСОКАЯ"
    public static func from(score: Int) -> Severity { score >= 60 ? .high : (score >= 30 ? .medium : .low) }
    private var rank: Int { self == .high ? 2 : (self == .medium ? 1 : 0) }
    public static func < (a: Severity, b: Severity) -> Bool { a.rank < b.rank }
}

public struct Finding: Identifiable, Codable, Sendable, Hashable {
    public var id: String              // устойчивый ключ: вид + объект
    public var kind: FindingKind
    public var target: String          // что показывать в колонке «Объект»
    public var score: Int
    public var reasons: [String]
    public var path: String?           // файл на диске — для «Показать в Finder»
    public var details: [String: String] = [:]
    /// Что можно сделать: убрать в карантин (файлы/plist), остановить процесс.
    public var quarantinePaths: [String] = []
    public var launchPlists: [String] = []
    public var pids: [Int] = []

    public init(kind: FindingKind, target: String, score: Int = 0, reasons: [String] = [], path: String? = nil) {
        self.id = kind.rawValue + "|" + target
        self.kind = kind; self.target = target; self.score = score; self.reasons = reasons; self.path = path
    }
    public var severity: Severity { Severity.from(score: score) }
    public var canQuarantine: Bool { !quarantinePaths.isEmpty || !launchPlists.isEmpty || !pids.isEmpty }

    public mutating func add(_ points: Int, _ why: String) {
        score += points
        if !reasons.contains(why) { reasons.append(why) }
    }
}
