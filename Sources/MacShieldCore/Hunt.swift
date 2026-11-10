import Foundation

public struct HuntOptions: Sendable {
    public var days: Int = 7
    public var scanFiles: Bool = true
    /// Глубокий поиск (нужен пароль): объекты входа и фоновые задачи (sfltool), cron root, соединения всех пользователей.
    public var deep: Bool = false
    public init(days: Int = 7, scanFiles: Bool = true, deep: Bool = false) { self.days = days; self.scanFiles = scanFiles; self.deep = deep }
}

public struct HuntResult: Sendable {
    public var findings: [Finding] = []      // СРЕДНЯЯ и ВЫСОКАЯ — в таблицу
    public var low: [Finding] = []           // НИЗКАЯ — только в отчёт
    public var permissionsReadable = false
    public var reportURL: URL?
    public var high: Int { findings.filter { $0.severity == .high }.count }
}

public final class Hunter {
    let r: CommandRunner
    let sigs: SignatureChecker
    public init(runner: CommandRunner) { r = runner; sigs = SignatureChecker(runner: runner) }

    // MARK: правила

    public static let shellNames: Set<String> = ["bash", "sh", "zsh", "dash", "ksh", "tcsh", "csh", "fish", "python", "python3", "python2",
                                                 "perl", "ruby", "node", "osascript", "nc", "ncat", "socat", "php", "tclsh", "pwsh", "lua", "expect"]
    public static let suspiciousCmd = #"(curl|wget)\s|base64|\beval\b|/dev/tcp|\bnc\s+-|ncat|socat|osascript\s+-e|python[0-9.]*\s+-c|perl\s+-e|ruby\s+-e|(ba|z)?sh\s+-c|chmod\s+\+x|mkfifo|openssl\s+enc|xattr\s+-[dc].*quarantine|launchctl\s+load|\|\s*(ba|z)?sh\b"#
    public static let oddDirs = ["/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/", "/private/var/folders/", "/var/folders/"]

    /// Подозрительное место: временные папки, общая папка, скрытые папки.
    public static func oddLocation(_ path: String) -> String? {
        if oddDirs.contains(where: { path.hasPrefix($0) }) { return "лежит во временной или общей папке" }
        let comps = path.split(separator: "/").dropLast()
        if comps.contains(where: { $0.hasPrefix(".") && $0 != ".." && $0 != "." }) { return "лежит в скрытой папке" }
        return nil
    }
    public static func isInterpreter(_ path: String) -> Bool {
        let leaf = (path as NSString).lastPathComponent.lowercased()
        return shellNames.contains(leaf) || leaf.hasPrefix("python3.")
    }
    public static func isSuspiciousCommand(_ s: String) -> Bool {
        s.range(of: suspiciousCmd, options: [.regularExpression, .caseInsensitive]) != nil
    }
    /// Пакетные менеджеры собирают программы с самодельной подписью — это норма.
    public static func isPackageManagerPath(_ p: String) -> Bool {
        ["/opt/homebrew/", "/usr/local/Cellar/", "/usr/local/opt/", "/usr/local/Homebrew/", "/opt/local/", "/nix/"].contains { p.hasPrefix($0) }
    }
    static func isOwnApp(_ p: String) -> Bool { p.contains("/MacShield.app/") }

    func modified(_ path: String) -> Date? {
        (try? FileManager.default.attributesOfItem(atPath: path))?[.modificationDate] as? Date
    }

    func signaturePoints(_ sig: CodeSignature, path: String, strong: Bool) -> (Int, String)? {
        let pm = Self.isPackageManagerPath(path)
        switch sig.kind {
        case .unsigned: return (pm ? 10 : (strong ? 40 : 30), "программа без подписи разработчика")
        case .adhoc: return pm ? nil : ((strong ? 35 : 20), "самодельная подпись — разработчик неизвестен")
        case .invalid: return (45, "подпись повреждена: файл изменён после подписи")
        case .developerID where sig.notarized == false: return (15, "подпись не проверена Apple (нет нотаризации)")
        default: return nil
        }
    }

    // MARK: автозапуск

    public func scoreLaunchItem(_ it: LaunchItem, since: Date) -> Finding {
        var f = Finding(kind: .launchItem, target: it.label, path: it.plistPath)
        f.launchPlists = [it.plistPath]
        f.details["Файл автозапуска"] = it.plistPath
        f.details["Тип"] = it.domain.rawValue
        f.details["Команда"] = it.commandLine
        let exe = it.program
        let cmd = it.arguments.joined(separator: " ")
        if exe.isEmpty {
            f.add(20, "в автозапуске не указана программа")
        } else if Self.isInterpreter(exe) {
            if Self.isSuspiciousCommand(cmd) { f.add(55, "запускает команду через интерпретатор: \(String(cmd.prefix(160)))") }
            else { f.add(20, "запускает сценарий через интерпретатор \((exe as NSString).lastPathComponent)") }
            if let script = it.arguments.dropFirst().first(where: { $0.hasPrefix("/") }) {
                if let odd = Self.oddLocation(script) { f.add(30, "сценарий \(odd): \(script)") }
                f.path = FileManager.default.fileExists(atPath: script) ? script : f.path
                if !Signatures.isSystemPath(script) && !script.hasPrefix("/Applications/") { f.quarantinePaths.append(script) }
            }
        } else if !FileManager.default.fileExists(atPath: exe) {
            f.add(15, "программа автозапуска не найдена — возможно, остаток удалённой программы")
        } else {
            let sig = sigs.check(exe)
            f.details["Подпись"] = sig.describe
            if let (p, why) = signaturePoints(sig, path: exe, strong: true) { f.add(p, why) }
            if let odd = Self.oddLocation(exe) { f.add(30, "программа \(odd)") }
            if it.label.hasPrefix("com.apple.") && sig.kind != .apple { f.add(45, "называется как программа Apple, но подписана не Apple") }
            if !Signatures.isSystemPath(exe) && !exe.contains(".app/") && Self.oddLocation(exe) != nil { f.quarantinePaths.append(exe) }
        }
        if let t = RemoteTools.match(it.label + " " + exe) { f.add(30, "программа удалённого доступа (\(t))") }
        if let m = modified(it.plistPath), m >= since { f.add(15, "добавлен недавно: \(Paths.humanDate(m))") }
        if f.score > 0 && (it.runAtLoad || it.keepAlive) { f.add(5, "запускается автоматически и перезапускается") }
        return f
    }

    // MARK: процессы

    public func scoreProcesses(_ procs: [ProcessInfoLite]) -> [Finding] {
        var byPath: [String: [ProcessInfoLite]] = [:]
        for p in procs where p.path.hasPrefix("/") && !Signatures.isSystemPath(p.path) && !Self.isOwnApp(p.path) {
            byPath[p.path, default: []].append(p)
        }
        var res: [Finding] = []
        for (path, group) in byPath.prefix(400) {
            let first = group[0]
            var f = Finding(kind: .process, target: "\(first.name) (PID \(group.map { String($0.pid) }.joined(separator: ", ")))", path: path)
            f.pids = group.map(\.pid)
            f.details["Файл"] = path
            f.details["Командная строка"] = String(first.args.prefix(400))
            f.details["Пользователь"] = first.user
            if Self.isInterpreter(path) {
                if let p = group.first(where: { Self.isSuspiciousCommand($0.args) }) {
                    f.add(50, "интерпретатор выполняет подозрительную команду: \(String(p.args.prefix(160)))")
                }
            } else {
                if let odd = Self.oddLocation(path) { f.add(40, "запущен из места, где программ быть не должно: \(odd)"); f.quarantinePaths = [path] }
                let sig = sigs.check(path)
                f.details["Подпись"] = sig.describe
                if let (p, why) = signaturePoints(sig, path: path, strong: false) { f.add(p, why) }
            }
            if f.score > 0 { res.append(f) }
        }
        // интерпретаторы из системных путей (/bin/bash и т. п.) с подозрительной командой
        for p in procs where Signatures.isSystemPath(p.path) && Self.isInterpreter(p.path) && Self.isSuspiciousCommand(p.args) {
            var f = Finding(kind: .process, target: "\(p.name) (PID \(p.pid))", path: nil)
            f.pids = [p.pid]
            f.details["Командная строка"] = String(p.args.prefix(400))
            f.add(50, "командная оболочка выполняет подозрительную команду: \(String(p.args.prefix(160)))")
            res.append(f)
        }
        return res
    }

    // MARK: соединения

    public func scoreConnections(_ conns: [NetConnection], listening: Set<Int>) -> [Finding] {
        var res: [String: Finding] = [:]
        let est = conns.filter { $0.state == "ESTABLISHED" }
        for c in Network.inbound(est, listening: listening) where IPAddr.isExternal(c.remoteAddr) {
            let key = "in|\(c.localPort)"
            var f = res[key] ?? Finding(kind: .connection, target: "Входящее подключение на порт \(c.localPort) (\(c.command))")
            f.add(RemoteTools.remotePorts.contains(c.localPort) ? 70 : 40, "подключение из интернета: \(c.remoteAddr)")
            if !f.pids.contains(c.pid) { f.pids.append(c.pid) }
            f.details["Адреса"] = ((f.details["Адреса"].map { $0 + ", " }) ?? "") + c.remoteAddr
            res[key] = f
        }
        for c in est where IPAddr.isExternal(c.remoteAddr) && Self.shellNames.contains(c.command.lowercased()) {
            let key = "sh|\(c.pid)"
            var f = res[key] ?? Finding(kind: .connection, target: "\(c.command) (PID \(c.pid)) → \(c.remoteAddr):\(c.remotePort)")
            f.add(65, "командная оболочка держит соединение с интернетом — так работает удалённое управление злоумышленника")
            f.pids = [c.pid]
            res[key] = f
        }
        return Array(res.values)
    }

    // MARK: программы удалённого доступа

    public func scoreTools(_ tools: [RemoteToolInfo]) -> [Finding] {
        tools.map { t in
            var f = Finding(kind: .tool, target: t.name, path: t.apps.first ?? t.processPaths.first ?? t.plists.first)
            f.add(40, "установлена программа удалённого доступа — если вы её не ставили, через неё могут управлять Mac")
            if t.running { f.add(20, "работает сейчас") }
            if !t.permissions.isEmpty { f.add(15, "есть разрешения: \(t.permissions.joined(separator: ", "))") }
            if !t.plists.isEmpty { f.add(10, "запускается сама при включении Mac") }
            f.quarantinePaths = t.apps
            f.launchPlists = t.plists
            f.pids = t.pids
            if !t.apps.isEmpty { f.details["Программа"] = t.apps.joined(separator: "\n") }
            if !t.plists.isEmpty { f.details["Автозапуск"] = t.plists.joined(separator: "\n") }
            if !t.processPaths.isEmpty { f.details["Процессы"] = t.processPaths.joined(separator: "\n") }
            return f
        }
    }

    // MARK: разрешения

    public func scorePermissions(_ grants: [TCCGrant]) -> [Finding] {
        var byClient: [String: [TCCGrant]] = [:]
        for g in grants where !TCC.isApple(g.client) { byClient[g.client, default: []].append(g) }
        return byClient.map { client, gs in
            var f = Finding(kind: .permission, target: client, path: client.hasPrefix("/") ? client : nil)
            let names = gs.map(\.serviceName).joined(separator: ", ")
            f.details["Разрешения"] = names
            f.add(10, "имеет разрешения: \(names)")
            if client.hasPrefix("/") {
                if Self.isInterpreter(client) { f.add(45, "командной оболочке разрешено \(names) — так часто делают вредоносные сценарии") }
                if let odd = Self.oddLocation(client) { f.add(40, "программа \(odd)") }
                if FileManager.default.fileExists(atPath: client), !Self.isInterpreter(client),
                   let (p, why) = signaturePoints(sigs.check(client), path: client, strong: true) { f.add(p, why) }
            }
            if let t = RemoteTools.match(client) { f.add(20, "это программа удалённого доступа (\(t))") }
            return f
        }
    }

    // MARK: файлы настроек и прочее

    public func scoreShellProfiles(home: URL = Paths.home) -> [Finding] {
        var res: [Finding] = []
        for n in [".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bash_profile", ".bashrc", ".profile"] {
            let p = home.appendingPathComponent(n).path
            guard let txt = try? String(contentsOfFile: p, encoding: .utf8) else { continue }
            let bad = txt.split(whereSeparator: \.isNewline).map(String.init)
                .filter { !$0.trimmingCharacters(in: .whitespaces).hasPrefix("#") && Self.isSuspiciousCommand($0) }
            guard !bad.isEmpty else { continue }
            var f = Finding(kind: .shell, target: "~/\(n)", path: p)
            f.add(40, "при открытии Терминала выполняется подозрительная команда")
            f.details["Строки"] = bad.prefix(10).joined(separator: "\n")
            res.append(f)
        }
        return res
    }

    public func scoreSSHKeys(home: URL = Paths.home, sshOpen: Bool) -> Finding? {
        let p = home.appendingPathComponent(".ssh/authorized_keys").path
        guard let txt = try? String(contentsOfFile: p, encoding: .utf8) else { return nil }
        let keys = txt.split(whereSeparator: \.isNewline).filter { $0.contains("ssh-") || $0.contains("ecdsa-") }
        guard !keys.isEmpty else { return nil }
        var f = Finding(kind: .sshKey, target: "~/.ssh/authorized_keys (\(keys.count) шт.)", path: p)
        f.add(30, "кто-то может входить по SSH без пароля с этими ключами")
        if sshOpen { f.add(30, "вход по SSH включён — ключи работают прямо сейчас") }
        f.details["Ключи"] = keys.map { k in String(k.split(separator: " ").suffix(1).first ?? "") }.joined(separator: ", ")
        return f
    }

    public func scoreCron(_ text: String, owner: String) -> Finding? {
        let lines = text.split(whereSeparator: \.isNewline).map(String.init)
            .filter { let t = $0.trimmingCharacters(in: .whitespaces); return !t.isEmpty && !t.hasPrefix("#") && !t.contains("=") || t.hasPrefix("@") }
        guard !lines.isEmpty, !text.lowercased().contains("no crontab") else { return nil }
        var f = Finding(kind: .cron, target: "расписание cron (\(owner))")
        f.add(30, "по расписанию выполняются команды — на Mac так обычно делают только вредоносные программы и администраторы")
        if lines.contains(where: Self.isSuspiciousCommand) { f.add(30, "команды подозрительные") }
        f.details["Строки"] = lines.prefix(10).joined(separator: "\n")
        return f
    }

    // MARK: недавние файлы

    public func scoreRecentFiles(dirs: [String], since: Date, limit: Int = 6000) -> [Finding] {
        var res: [Finding] = []
        var count = 0
        let fm = FileManager.default
        for dir in dirs {
            guard let en = fm.enumerator(at: URL(fileURLWithPath: dir), includingPropertiesForKeys: [.contentModificationDateKey, .isRegularFileKey, .isDirectoryKey],
                                         options: [.skipsPackageDescendants]) else { continue }
            for case let url as URL in en {
                count += 1
                if count > limit { break }
                if en.level > 4 { en.skipDescendants(); continue }
                let v = try? url.resourceValues(forKeys: [.contentModificationDateKey, .isRegularFileKey, .isDirectoryKey])
                guard let m = v?.contentModificationDate, m >= since else { continue }
                let p = url.path
                let isApp = p.hasSuffix(".app") && v?.isDirectory == true
                guard isApp || v?.isRegularFile == true else { continue }
                let macho = !isApp && Self.isMachO(p)
                let script = !isApp && !macho && fm.isExecutableFile(atPath: p) && Self.isScript(p)
                guard isApp || macho || script else { continue }
                var f = Finding(kind: .file, target: p, path: p)
                f.details["Изменён"] = Paths.humanDate(m)
                if isApp || macho {
                    let sig = sigs.check(p)
                    f.details["Подпись"] = sig.describe
                    if let (pt, why) = signaturePoints(sig, path: p, strong: false) { f.add(pt + 5, "новая \(isApp ? "программа" : "исполняемая программа"): \(why)") }
                } else {
                    if let txt = try? String(contentsOfFile: p, encoding: .utf8), Self.isSuspiciousCommand(txt) { f.add(35, "новый исполняемый сценарий с подозрительными командами") }
                }
                if let odd = Self.oddLocation(p), f.score > 0 { f.add(20, odd) }
                if f.score > 0 { f.quarantinePaths = [p]; res.append(f) }
            }
        }
        return res
    }

    static func isMachO(_ p: String) -> Bool {
        guard let h = FileHandle(forReadingAtPath: p) else { return false }
        defer { try? h.close() }
        let d = h.readData(ofLength: 4)
        guard d.count == 4 else { return false }
        let magic = [UInt8](d)
        let known: [[UInt8]] = [[0xcf, 0xfa, 0xed, 0xfe], [0xce, 0xfa, 0xed, 0xfe], [0xca, 0xfe, 0xba, 0xbe], [0xfe, 0xed, 0xfa, 0xcf]]
        return known.contains(magic)
    }
    static func isScript(_ p: String) -> Bool {
        guard let h = FileHandle(forReadingAtPath: p) else { return false }
        defer { try? h.close() }
        return h.readData(ofLength: 2) == Data("#!".utf8)
    }

    // MARK: объекты входа и фоновые задачи (sfltool dumpbtm, нужен root)

    public struct BTMItem: Equatable { public var name = "", developer = "", type = "", disposition = "", url = "", exe = "", identifier = "" }

    public static func parseBTM(_ s: String) -> [BTMItem] {
        var items: [BTMItem] = []
        var cur: BTMItem? = nil
        for raw in s.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("#") && line.hasSuffix(":") { if let c = cur { items.append(c) }; cur = BTMItem(); continue }
            guard cur != nil, let colon = line.firstIndex(of: ":") else { continue }
            let key = line[..<colon].trimmingCharacters(in: .whitespaces)
            let val = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            switch key {
            case "Name": cur!.name = val
            case "Developer Name": cur!.developer = val
            case "Type": cur!.type = val
            case "Disposition": cur!.disposition = val
            case "URL": cur!.url = val
            case "Executable Path": cur!.exe = val
            case "Identifier": cur!.identifier = val
            default: break
            }
        }
        if let c = cur { items.append(c) }
        return items
    }

    public func scoreBTM(_ items: [BTMItem], knownPlists: Set<String>) -> [Finding] {
        var res: [Finding] = []
        for it in items where it.disposition.contains("enabled") {
            var urlPath = it.url
            if urlPath.hasPrefix("file://") { urlPath = URL(string: urlPath)?.path ?? String(urlPath.dropFirst(7)) }
            if knownPlists.contains(urlPath) { continue }                  // уже проверено как автозапуск
            if urlPath.hasPrefix("/System/") || it.developer.lowercased().contains("apple") { continue }
            let exe = it.exe.isEmpty ? urlPath : it.exe
            var f = Finding(kind: .loginItem, target: it.name.isEmpty ? (it.identifier.isEmpty ? exe : it.identifier) : it.name, path: exe.isEmpty ? nil : exe)
            f.details["Тип"] = it.type
            f.details["Разработчик"] = it.developer.isEmpty ? "не указан" : it.developer
            f.details["Файл"] = exe
            if it.developer.isEmpty || it.developer == "(null)" { f.add(25, "разработчик не указан") }
            if let odd = Self.oddLocation(exe) { f.add(35, "программа \(odd)") }
            if FileManager.default.fileExists(atPath: exe), !exe.hasSuffix(".plist"),
               let (p, why) = signaturePoints(sigs.check(exe), path: exe, strong: true) { f.add(p, why) }
            if let t = RemoteTools.match(it.name + " " + exe + " " + it.identifier) { f.add(30, "программа удалённого доступа (\(t))") }
            if urlPath.hasSuffix(".plist") { f.launchPlists = [urlPath] }
            if f.score > 0 { res.append(f) }
        }
        return res
    }

    // MARK: весь поиск

    public func run(_ opt: HuntOptions, _ rep: Reporter) -> HuntResult {
        var result = HuntResult()
        let since = Date().addingTimeInterval(-Double(opt.days) * 86400)
        rep.head("Поиск следов взлома, глубина \(opt.days) дн.")
        rep.say("Ничего не меняется до вашего подтверждения.", .info)
        var all: [Finding] = []

        rep.say("Автозапуск (LaunchAgents, LaunchDaemons)…", .info)
        let items = LaunchItems.scan()
        // собственное слежение MacShield — не угроза
        for it in items where !it.plistPath.hasSuffix("/\(Monitor.label).plist") {
            let f = scoreLaunchItem(it, since: since)
            if f.score > 0 { all.append(f) }
        }

        rep.say("Процессы и сетевые соединения…", .info)
        let procs = Processes.list(r)
        all += scoreProcesses(procs)
        let listening = Network.parseNetstatListening(r.run("/usr/sbin/netstat", ["-anv", "-p", "tcp"]).stdout)
        var conns = Network.parseLsof(r.run("/usr/sbin/lsof", ["+c", "0", "-nP", "-iTCP", "-sTCP:ESTABLISHED"], timeout: 60).stdout)

        rep.say("Разрешения на запись экрана и управление Mac…", .info)
        let grants = TCC.read(r)
        result.permissionsReadable = grants != nil
        if let g = grants { all += scorePermissions(g) }
        else { rep.say("Разрешения не проверены: дайте MacShield «Полный доступ к диску» (Настройки → Конфиденциальность и безопасность).", .warn) }

        rep.say("Программы удалённого доступа…", .info)
        let tools = RemoteToolsScanner(runner: r).scan(processes: procs, launchItems: items, permissions: grants)
        all += scoreTools(tools)

        rep.say("Профили, ключи SSH, настройки Терминала, расписание…", .info)
        if Parse.mdm(r.run("/usr/bin/profiles", ["status", "-type", "enrollment"]).all) == true {
            var f = Finding(kind: .profile, target: "Mac подключён к системе управления (MDM)")
            f.add(35, "через MDM можно устанавливать программы и менять настройки — на личном Mac это подозрительно")
            all.append(f)
        }
        let pl = r.run("/usr/bin/profiles", ["list"]).all
        let pc = Parse.profilesCount(pl)
        if pc > 0 {
            var f = Finding(kind: .profile, target: "Профили конфигурации: \(pc)")
            f.add(35, "профиль может перенаправить интернет через чужой прокси, добавить сертификат или изменить настройки")
            f.details["Список"] = String(pl.prefix(1500))
            all.append(f)
        }
        all += scoreShellProfiles()
        if let k = scoreSSHKeys(sshOpen: listening.contains(22)) { all.append(k) }
        if let c = scoreCron(r.run("/usr/bin/crontab", ["-l"]).all, owner: MacHost.user) { all.append(c) }

        if opt.scanFiles {
            rep.say("Новые программы и сценарии за \(opt.days) дн.…", .info)
            var dirs = ["/Users/Shared", "/private/tmp", "/private/var/tmp", Paths.home.appendingPathComponent("Library/Application Support").path]
            // папки «Загрузки», «Рабочий стол», «Документы» защищены macOS — смотрим их только с «Полным доступом к диску»
            if result.permissionsReadable {
                dirs += ["Downloads", "Desktop", "Documents"].map { Paths.home.appendingPathComponent($0).path }
            } else {
                rep.say("«Загрузки», «Рабочий стол» и «Документы» не проверены — нужен «Полный доступ к диску».", .info)
            }
            all += scoreRecentFiles(dirs: dirs, since: since)
        }

        if opt.deep {
            rep.say("Глубокий поиск: macOS попросит пароль администратора…", .info)
            let script = """
            echo '@@BTM'; sfltool dumpbtm 2>&1
            echo '@@CRON'; for f in /usr/lib/cron/tabs/*; do [ -f "$f" ] && { echo "## $(basename "$f")"; cat "$f"; }; done 2>/dev/null
            echo '@@LSOF'; lsof +c 0 -nP -iTCP -sTCP:ESTABLISHED 2>/dev/null
            echo '@@END'
            """
            let out = r.runAsAdmin(script: script, prompt: "MacShield ищет следы взлома во всей системе.")
            if out.status == 128 { rep.say("Глубокий поиск отменён: пароль не введён.", .warn) }
            else {
                let sec = Self.sections(out.stdout)
                all += scoreBTM(Self.parseBTM(sec["BTM"] ?? ""), knownPlists: Set(items.map(\.plistPath)))
                for block in (sec["CRON"] ?? "").components(separatedBy: "## ").dropFirst() {
                    let owner = String(block.prefix { !$0.isNewline })
                    if owner == MacHost.user { continue }
                    if let c = scoreCron(String(block.drop { !$0.isNewline }), owner: owner) { all.append(c) }
                }
                conns = Network.parseLsof(sec["LSOF"] ?? "") + conns
            }
        }
        all += scoreConnections(Array(Set(conns)), listening: listening)

        // объединяем одинаковые находки
        var merged: [String: Finding] = [:]
        for f in all {
            if var m = merged[f.id] {
                m.score = max(m.score, f.score)
                for r in f.reasons where !m.reasons.contains(r) { m.reasons.append(r) }
                m.pids = Array(Set(m.pids + f.pids))
                merged[f.id] = m
            } else { merged[f.id] = f }
        }
        let sorted = merged.values.sorted { ($0.score, $0.target) > ($1.score, $1.target) }
        result.findings = sorted.filter { $0.severity != .low }
        result.low = sorted.filter { $0.severity == .low }

        rep.head("Итог")
        if result.findings.isEmpty { rep.say("Явных следов взлома не найдено", .ok) }
        else {
            rep.say("Найдено: высокий риск — \(result.high), средний — \(result.findings.count - result.high). Проверьте каждую строку: «Подробнее», «Показать в Finder».",
                    result.high > 0 ? .bad : .warn)
        }
        if !result.low.isEmpty { rep.say("Ещё \(result.low.count) объектов с низким риском — в отчёте.", .info) }
        for f in result.findings + result.low {
            rep.say("[\(f.severity.rawValue) \(f.score)] \(f.kind.rawValue): \(f.target) — \(f.reasons.joined(separator: "; "))", .info)
        }
        result.reportURL = rep.save("Поиск следов взлома")
        return result
    }

    /// Вывод сценария с метками @@ИМЯ → словарь разделов.
    static func sections(_ s: String) -> [String: String] {
        var res: [String: String] = [:]
        var cur: String? = nil
        var buf: [Substring] = []
        for line in s.split(separator: "\n", omittingEmptySubsequences: false) {
            if line.hasPrefix("@@") {
                if let c = cur { res[c] = buf.joined(separator: "\n") }
                cur = String(line.dropFirst(2)).trimmingCharacters(in: .whitespaces); buf = []
            } else { buf.append(line) }
        }
        if let c = cur, c != "END" { res[c] = buf.joined(separator: "\n") }
        return res
    }

    /// Описание находки для окна «Подробнее».
    public static func describe(_ f: Finding) -> String {
        var lines = ["\(f.kind.rawValue): \(f.target)", "Опасность: \(f.severity.rawValue) (\(f.score) баллов)", "", "Почему:"]
        lines += f.reasons.map { "  • \($0)" }
        if let p = f.path { lines += ["", "Файл: \(p)"] }
        for (k, v) in f.details.sorted(by: { $0.key < $1.key }) { lines += ["", "\(k):", v] }
        if !f.pids.isEmpty { lines += ["", "Процессы (PID): \(f.pids.map(String.init).joined(separator: ", "))"] }
        if f.canQuarantine {
            lines += ["", "«В карантин»: " + [f.pids.isEmpty ? nil : "остановит процессы",
                                             f.launchPlists.isEmpty ? nil : "выгрузит автозапуск",
                                             (f.launchPlists + f.quarantinePaths).isEmpty ? nil : "перенесёт файлы в карантин (обратимо)"]
                .compactMap { $0 }.joined(separator: ", ")]
        }
        return lines.joined(separator: "\n")
    }
}
