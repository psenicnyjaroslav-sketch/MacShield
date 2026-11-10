import Foundation

public struct ProcessInfoLite: Sendable, Equatable {
    public var pid: Int
    public var ppid: Int
    public var user: String
    public var path: String     // исполняемый файл
    public var args: String     // полная командная строка
    public var name: String { (path as NSString).lastPathComponent }
}

public enum Processes {
    /// `ps -axww -o pid=,ppid=,user=,comm=` и отдельно `-o pid=,args=` (comm — путь к файлу, args — командная строка).
    public static func parse(comm: String, args: String) -> [ProcessInfoLite] {
        var argMap: [Int: String] = [:]
        for raw in args.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard let sp = line.firstIndex(of: " "), let pid = Int(line[..<sp]) else { continue }
            argMap[pid] = String(line[line.index(after: sp)...]).trimmingCharacters(in: .whitespaces)
        }
        var res: [ProcessInfoLite] = []
        for raw in comm.split(whereSeparator: \.isNewline) {
            let cols = raw.split(separator: " ", maxSplits: 3, omittingEmptySubsequences: true).map(String.init)
            guard cols.count == 4, let pid = Int(cols[0]), let ppid = Int(cols[1]) else { continue }
            res.append(ProcessInfoLite(pid: pid, ppid: ppid, user: cols[2], path: cols[3], args: argMap[pid] ?? cols[3]))
        }
        return res
    }

    public static func list(_ r: CommandRunner) -> [ProcessInfoLite] {
        let c = r.run("/bin/ps", ["-axww", "-o", "pid=,ppid=,user=,comm="]).stdout
        let a = r.run("/bin/ps", ["-axww", "-o", "pid=,args="]).stdout
        return parse(comm: c, args: a)
    }
}

/// Поиск программ удалённого доступа: установленные .app, автозапуск, процессы, разрешения.
public final class RemoteToolsScanner {
    let r: CommandRunner
    public init(runner: CommandRunner) { r = runner }

    public static func appDirectories(home: URL = Paths.home) -> [String] {
        ["/Applications", "/Applications/Utilities", home.appendingPathComponent("Applications").path,
         "/Library/Application Support", home.appendingPathComponent("Downloads").path]
    }

    public func scan(processes: [ProcessInfoLite]? = nil, launchItems: [LaunchItem]? = nil, permissions: [TCCGrant]? = nil) -> [RemoteToolInfo] {
        var tools: [String: RemoteToolInfo] = [:]
        func get(_ n: String) -> RemoteToolInfo { tools[n] ?? RemoteToolInfo(name: n) }

        for dir in Self.appDirectories() {
            guard let names = try? FileManager.default.contentsOfDirectory(atPath: dir) else { continue }
            for n in names {
                // в Application Support ищем папки самих программ, в остальных местах — .app
                let isApp = n.hasSuffix(".app")
                if !isApp && !dir.hasSuffix("Application Support") { continue }
                guard let t = RemoteTools.match(n) else { continue }
                var info = get(t)
                let p = dir + "/" + n
                if isApp, !info.apps.contains(p) { info.apps.append(p) }
                tools[t] = info
            }
        }
        for it in launchItems ?? LaunchItems.scan() {
            let text = it.label + " " + it.program + " " + (it.plistPath as NSString).lastPathComponent
            guard let t = RemoteTools.match(text) else { continue }
            var info = get(t)
            if !info.plists.contains(it.plistPath) { info.plists.append(it.plistPath) }
            tools[t] = info
        }
        for p in processes ?? Processes.list(r) {
            // системные службы Apple (например, parsecd — подсказки Spotlight) — не программы удалённого доступа
            if Signatures.isSystemPath(p.path) || !p.path.hasPrefix("/") { continue }
            guard let t = RemoteTools.match(p.path) else { continue }
            var info = get(t)
            if !info.pids.contains(p.pid) { info.pids.append(p.pid) }
            if !info.processPaths.contains(p.path) { info.processPaths.append(p.path) }
            tools[t] = info
        }
        for g in permissions ?? [] {
            guard let t = RemoteTools.match(g.client) else { continue }
            // только для уже найденных программ: разрешение без программы — остаток после удаления
            guard var info = tools[t] else { continue }
            if !info.permissions.contains(g.serviceName) { info.permissions.append(g.serviceName) }
            tools[t] = info
        }
        return tools.values.sorted { $0.name < $1.name }
    }
}

/// «Кто подключён сейчас»: соединения программ с интернетом и входящие подключения.
public final class ConnectionsReport {
    let r: CommandRunner
    public init(runner: CommandRunner) { r = runner }

    public func run(_ rep: Reporter) {
        rep.head("Кто подключён сейчас")
        let lsof = r.run("/usr/sbin/lsof", ["+c", "0", "-nP", "-iTCP", "-sTCP:ESTABLISHED,LISTEN"], timeout: 60).stdout
        let conns = Network.parseLsof(lsof)
        let listening = Network.parseNetstatListening(r.run("/usr/sbin/netstat", ["-anv", "-p", "tcp"]).stdout)
        let est = conns.filter { $0.state == "ESTABLISHED" }
        let inbound = Network.inbound(est, listening: listening)
        var lines: [String: (Level, Int)] = [:]
        var normal: [String: Int] = [:]
        for c in est {
            let ext = IPAddr.isExternal(c.remoteAddr)
            let isIn = inbound.contains(c)
            let key: String
            let lvl: Level
            if isIn && ext { key = "ВХОДЯЩЕЕ из интернета: \(c.remoteAddr) → порт \(c.localPort) (\(c.command))"; lvl = .bad }
            else if isIn && RemoteTools.remotePorts.contains(c.localPort) { key = "Входящее из локальной сети: \(c.remoteAddr) → порт \(c.localPort) (\(c.command))"; lvl = .warn }
            else if ext, let t = RemoteTools.match(c.command) { key = "Программа удалённого доступа \(t) подключена к \(c.remoteAddr)"; lvl = .bad }
            else if ext && Hunter.shellNames.contains(c.command.lowercased()) { key = "Командная оболочка \(c.command) (PID \(c.pid)) подключена к \(c.remoteAddr):\(c.remotePort)"; lvl = .bad }
            else { if ext { normal[c.command, default: 0] += 1 }; continue }
            let prev = lines[key]
            lines[key] = (lvl, (prev?.1 ?? 0) + 1)
        }
        for (k, v) in lines.sorted(by: { $0.key < $1.key }) {
            rep.say(v.1 > 1 ? "\(k) — соединений: \(v.1)" : k, v.0)
        }
        if lines.isEmpty { rep.say("Входящих подключений и программ удалённого доступа в сети нет", .ok) }
        if !normal.isEmpty {
            let list = normal.sorted { $0.value > $1.value }.prefix(15).map { "\($0.key) (\($0.value))" }.joined(separator: ", ")
            rep.say("Обычные соединения с интернетом: \(list)", .info)
        }
        let remoteOpen = listening.filter { RemoteTools.remotePorts.contains($0) }.sorted()
        if !remoteOpen.isEmpty {
            rep.say("Ожидают подключений порты удалённого доступа: \(remoteOpen.map { "\($0) (\(Auditor.portName($0)))" }.joined(separator: ", "))", .warn)
        }
        rep.say("Видны соединения программ текущего пользователя. Полный список (всех пользователей) — в «Сохранить улики».", .info)
    }
}
