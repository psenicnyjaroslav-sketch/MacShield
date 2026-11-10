import Foundation

/// Запомненное состояние Mac между проверками фонового слежения.
public struct MonitorState: Codable, Sendable {
    public var initialized = false
    public var plists: [String] = []
    public var runningTools: [String] = []
    public var openPorts: [Int] = []
    public var profiles = 0
    public var alerted: [String: Date] = [:]
    public var lastRun: Date?
    public init() {}
}

public struct MonitorAlert: Sendable, Equatable {
    public var key: String
    public var title: String
    public var text: String
    public var critical: Bool
}

/// Фоновое слежение: macOS запускает `MacShield --monitor` раз в минуту (LaunchAgent пользователя).
public final class Monitor {
    let r: CommandRunner
    public static let label = "\(MacShieldBundleID).monitor"
    public init(runner: CommandRunner) { r = runner }

    /// Сравнивает новое состояние с запомненным и возвращает тревоги. Без побочных эффектов — удобно тестировать.
    public func evaluate(state old: MonitorState, items: [LaunchItem], tools: [RemoteToolInfo], listening: Set<Int>,
                         inbound: [NetConnection], profiles: Int, sshLog: String, now: Date = Date()) -> (MonitorState, [MonitorAlert]) {
        var s = old
        var alerts: [MonitorAlert] = []
        let hunter = Hunter(runner: r)
        let plists = items.map(\.plistPath).filter { !$0.hasSuffix("/\(Monitor.label).plist") }
        let running = tools.filter(\.running).map(\.name)
        let remoteOpen = listening.filter { RemoteTools.remotePorts.contains($0) }

        if old.initialized {
            for it in items where !old.plists.contains(it.plistPath) && plists.contains(it.plistPath) {
                let f = hunter.scoreLaunchItem(it, since: now.addingTimeInterval(-86400))
                let why = f.reasons.isEmpty ? "" : "\nПочему подозрительно: " + f.reasons.joined(separator: "; ")
                alerts.append(MonitorAlert(key: "plist|\(it.plistPath)", title: f.severity == .low ? "Новый автозапуск" : "⚠️ Подозрительный новый автозапуск",
                                           text: "\(it.label)\nФайл: \(it.plistPath)\nКоманда: \(String(it.commandLine.prefix(200)))\(why)",
                                           critical: f.severity != .low))
            }
            for t in running where !old.runningTools.contains(t) {
                alerts.append(MonitorAlert(key: "tool|\(t)", title: "⚠️ Запущена программа удалённого доступа",
                                           text: "\(t) работает. Если вы её не запускали — кто-то может подключаться к Mac. Откройте MacShield → «Кто подключён сейчас».",
                                           critical: true))
            }
            for p in remoteOpen.subtracting(old.openPorts).sorted() {
                alerts.append(MonitorAlert(key: "port|\(p)", title: "⚠️ Открыт порт удалённого доступа",
                                           text: "Порт \(p) (\(Auditor.portName(p))) теперь принимает подключения из сети.", critical: true))
            }
            if profiles > old.profiles {
                alerts.append(MonitorAlert(key: "profiles|\(profiles)", title: "⚠️ Установлен профиль конфигурации",
                                           text: "Профилей было \(old.profiles), стало \(profiles). Проверьте: Настройки → Основные → Управление устройством.", critical: true))
            }
        }
        // входящие подключения и входы по SSH — тревога и в первый запуск
        for c in inbound where IPAddr.isExternal(c.remoteAddr) || RemoteTools.remotePorts.contains(c.localPort) {
            let ext = IPAddr.isExternal(c.remoteAddr)
            alerts.append(MonitorAlert(key: "in|\(c.remoteAddr)|\(c.localPort)",
                                       title: ext ? "🚨 Подключение к Mac из интернета" : "Подключение к Mac из локальной сети",
                                       text: "\(c.remoteAddr) → порт \(c.localPort) (\(Auditor.portName(c.localPort)), \(c.command)).",
                                       critical: ext))
        }
        let ssh = Self.parseSSH(sshLog)
        for (user, ip) in ssh.accepted {
            alerts.append(MonitorAlert(key: "ssh-ok|\(user)|\(ip)", title: "🚨 Вход в Mac по SSH",
                                       text: "Пользователь \(user) вошёл по SSH с адреса \(ip).", critical: true))
        }
        if ssh.failed >= 5 {
            alerts.append(MonitorAlert(key: "ssh-fail", title: "⚠️ Подбор пароля по SSH",
                                       text: "Неудачных попыток входа по SSH за 2 минуты: \(ssh.failed). Выключите вход по SSH: MacShield → «Включить защиту», шаг 2.",
                                       critical: true))
        }

        // не повторяем одну и ту же тревогу чаще раза в час
        let fresh = alerts.filter { a in (s.alerted[a.key].map { now.timeIntervalSince($0) > 3600 }) ?? true }
        for a in fresh { s.alerted[a.key] = now }
        s.alerted = s.alerted.filter { now.timeIntervalSince($0.value) < 7 * 86400 }
        s.initialized = true
        s.plists = plists
        s.runningTools = running
        s.openPorts = remoteOpen.sorted()
        s.profiles = profiles
        s.lastRun = now
        return (s, fresh)
    }

    /// Разбор журнала sshd: "Accepted password for alice from 1.2.3.4 port 5000 ssh2", "Failed password for …", "Invalid user …".
    public static func parseSSH(_ log: String) -> (accepted: [(String, String)], failed: Int) {
        var acc: [(String, String)] = []
        var failed = 0
        for raw in log.split(whereSeparator: \.isNewline) {
            let line = String(raw)
            if let r = line.range(of: #"Accepted \S+ for (\S+) from (\S+)"#, options: .regularExpression) {
                let parts = line[r].split(separator: " ")
                if parts.count >= 6 { acc.append((String(parts[3]), String(parts[5]))) }
            } else if line.contains("Failed password") || line.contains("Invalid user") || line.contains("authentication failure") {
                failed += 1
            }
        }
        return (acc, failed)
    }

    /// Одна проверка (её вызывает LaunchAgent). Возвращает отправленные тревоги.
    @discardableResult
    public func runOnce() -> [MonitorAlert] {
        let old = JSONStore.load(MonitorState.self, from: Paths.monitorState) ?? MonitorState()
        let items = LaunchItems.scan()
        let procs = Processes.list(r)
        let tools = RemoteToolsScanner(runner: r).scan(processes: procs, launchItems: items, permissions: [])
        let listening = Network.parseNetstatListening(r.run("/usr/sbin/netstat", ["-anv", "-p", "tcp"]).stdout)
        let conns = Network.parseLsof(r.run("/usr/sbin/lsof", ["+c", "0", "-nP", "-iTCP", "-sTCP:ESTABLISHED"], timeout: 40).stdout)
        let profiles = Parse.profilesCount(r.run("/usr/bin/profiles", ["list"]).all)
        let sshLog = r.run("/usr/bin/log", ["show", "--last", "2m", "--style", "compact",
                                            "--predicate", "process == \"sshd\" OR process == \"sshd-session\""], timeout: 40).stdout
        let (state, alerts) = evaluate(state: old, items: items, tools: tools, listening: listening,
                                       inbound: Network.inbound(conns, listening: listening), profiles: profiles, sshLog: sshLog)
        try? JSONStore.save(state, to: Paths.monitorState)
        for a in alerts {
            let errs = Notifier.send(title: a.title, text: a.text, runner: r)
            log("\(a.title): \(a.text.replacingOccurrences(of: "\n", with: " | "))" + (errs.isEmpty ? "" : " [не отправлено: \(errs.joined(separator: "; "))]"))
        }
        if !old.initialized { log("Слежение запущено, исходное состояние запомнено") }
        return alerts
    }

    func log(_ s: String) {
        let line = "\(Paths.humanDate()) \(s)\n"
        try? Paths.ensure(Paths.support)
        if let h = try? FileHandle(forWritingTo: Paths.monitorLog) {
            h.seekToEndOfFile(); h.write(Data(line.utf8)); try? h.close()
            // не даём журналу расти бесконечно
            if let size = (try? FileManager.default.attributesOfItem(atPath: Paths.monitorLog.path))?[.size] as? Int, size > 2_000_000 {
                let old = Paths.support.appendingPathComponent("monitor.log.old")
                try? FileManager.default.removeItem(at: old)
                try? FileManager.default.moveItem(at: Paths.monitorLog, to: old)
            }
        } else { try? line.write(to: Paths.monitorLog, atomically: true, encoding: .utf8) }
    }

    // MARK: установка LaunchAgent

    public static func agentPlist(executable: String) -> Data {
        let d: [String: Any] = [
            "Label": label,
            "ProgramArguments": [executable, "--monitor"],
            "StartInterval": 60,
            "RunAtLoad": true,
            "ProcessType": "Background",
            "LowPriorityIO": true,
            "Nice": 10,
            "StandardErrorPath": Paths.support.appendingPathComponent("monitor-error.log").path
        ]
        return (try? PropertyListSerialization.data(fromPropertyList: d, format: .xml, options: 0)) ?? Data()
    }

    public var isInstalled: Bool {
        FileManager.default.fileExists(atPath: Paths.launchAgent.path)
            && r.run("/bin/launchctl", ["print", "gui/\(MacHost.uid)/\(Self.label)"]).ok
    }

    /// Записанный в plist путь к программе — чтобы обновить его, если приложение перенесли.
    public static func installedExecutable() -> String? {
        guard let d = FileManager.default.contents(atPath: Paths.launchAgent.path),
              let p = try? PropertyListSerialization.propertyList(from: d, options: [], format: nil) as? [String: Any],
              let args = p["ProgramArguments"] as? [String] else { return nil }
        return args.first
    }

    public func install(executable: String) throws {
        try Paths.ensure(Paths.support)
        try Paths.ensure(Paths.launchAgent.deletingLastPathComponent())
        let domain = "gui/\(MacHost.uid)"
        _ = r.run("/bin/launchctl", ["bootout", domain, Paths.launchAgent.path])
        try Self.agentPlist(executable: executable).write(to: Paths.launchAgent, options: .atomic)
        let res = r.run("/bin/launchctl", ["bootstrap", domain, Paths.launchAgent.path])
        if !res.ok && !res.all.contains("already") {
            throw NSError(domain: "MacShield", code: Int(res.status), userInfo: [NSLocalizedDescriptionKey: "macOS не запустил слежение: \(res.all.trimmingCharacters(in: .whitespacesAndNewlines))"])
        }
    }

    public func uninstall() {
        _ = r.run("/bin/launchctl", ["bootout", "gui/\(MacHost.uid)", Paths.launchAgent.path])
        try? FileManager.default.removeItem(at: Paths.launchAgent)
    }

    /// При запуске приложения: если слежение включено, но приложение перенесли — обновить путь.
    public func refreshIfMoved(executable: String) {
        guard let old = Self.installedExecutable(), old != executable else { return }
        try? install(executable: executable)
    }
}
