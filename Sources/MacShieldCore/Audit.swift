import Foundation

/// Состояние настроек безопасности Mac — читается без пароля администратора.
public struct SecurityState: Codable, Sendable, Equatable {
    public var sip: Bool?
    public var fileVault: Bool?
    public var firewall: Bool?
    public var stealth: Bool?
    public var gatekeeper: Bool?
    public var sshEnabled: Bool?
    public var screenSharingEnabled: Bool?
    public var remoteAppleEventsEnabled: Bool?
    public var listening: [Int] = []
    public var guest: Bool?
    public var autoLoginUser: String?
    public var screenLock: String?             // immediate | off | "N seconds" | nil
    public var autoCheck: Bool?
    public var autoDownload: Bool?
    public var criticalInstall: Bool?
    public var configDataInstall: Bool?
    public var autoInstallMacOS: Bool?
    public var admins: [String] = []
    public var mdmEnrolled: Bool?
    public var profilesCount: Int = 0
    public var macOSVersion: String = ""
    public var xprotectVersion: String = ""
}

public enum Parse {
    /// socketfilterfw --getglobalstate: "Firewall is enabled. (State = 1)"
    public static func firewall(_ s: String) -> Bool? {
        let l = s.lowercased()
        if l.contains("state = 1") || l.contains("state = 2") || l.contains("is enabled") { return true }
        if l.contains("state = 0") || l.contains("is disabled") { return false }
        return nil
    }
    /// socketfilterfw --getstealthmode: "Firewall stealth mode is on" / "Stealth mode enabled"
    public static func stealth(_ s: String) -> Bool? {
        let l = s.lowercased()
        guard l.contains("stealth") else { return nil }
        if l.contains("disabled") || l.contains(" off") { return false }
        if l.contains("enabled") || l.contains(" on") { return true }
        return nil
    }
    /// csrutil status: "System Integrity Protection status: enabled."
    public static func sip(_ s: String) -> Bool? {
        let l = s.lowercased()
        if l.contains("status: enabled") { return true }
        if l.contains("status: disabled") || l.contains("custom configuration") { return false }
        return nil
    }
    /// fdesetup status: "FileVault is On." / "FileVault is Off." / "Encryption in progress"
    public static func fileVault(_ s: String) -> Bool? {
        let l = s.lowercased()
        if l.contains("filevault is on") || l.contains("encryption in progress") { return true }
        if l.contains("filevault is off") { return false }
        return nil
    }
    /// spctl --status: "assessments enabled"
    public static func gatekeeper(_ s: String) -> Bool? {
        let l = s.lowercased()
        if l.contains("assessments enabled") { return true }
        if l.contains("assessments disabled") { return false }
        return nil
    }
    /// launchctl print-disabled system: "com.openssh.sshd" => disabled  (старые версии: => true = отключено)
    public static func launchdDisabled(_ s: String, label: String) -> Bool? {
        for raw in s.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            guard line.hasPrefix("\"\(label)\"") else { continue }
            if line.hasSuffix("disabled") || line.hasSuffix("true") { return true }
            if line.hasSuffix("enabled") || line.hasSuffix("false") { return false }
        }
        return nil
    }
    /// sysadminctl -screenLock status: "screenLock delay is immediate" / "screenLock is off" / "screenLock delay is 300 seconds"
    public static func screenLock(_ s: String) -> String? {
        let l = s.lowercased()
        if l.contains("screenlock is off") { return "off" }
        if l.contains("delay is immediate") { return "immediate" }
        if let r = l.range(of: #"delay is (\d+) seconds"#, options: .regularExpression) {
            let digits = l[r].filter(\.isNumber)
            return "\(digits) seconds"
        }
        return nil
    }
    /// dscl . -read /Groups/admin GroupMembership: "GroupMembership: root alice bob"
    public static func admins(_ s: String) -> [String] {
        guard let line = s.split(whereSeparator: \.isNewline).first(where: { $0.hasPrefix("GroupMembership:") }) else { return [] }
        return line.dropFirst("GroupMembership:".count).split(separator: " ").map(String.init).filter { $0 != "root" && !$0.isEmpty }
    }
    /// defaults read … → "1"/"0"; ключа нет — nil
    public static func bool(_ r: CommandResult) -> Bool? {
        guard r.ok else { return nil }
        let v = r.stdout.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if v == "1" || v == "true" || v == "yes" { return true }
        if v == "0" || v == "false" || v == "no" { return false }
        return nil
    }
    /// profiles status -type enrollment: "MDM enrollment: Yes (User Approved)"
    public static func mdm(_ s: String) -> Bool? {
        for raw in s.split(whereSeparator: \.isNewline) where raw.lowercased().contains("mdm enrollment:") {
            return raw.lowercased().contains("yes")
        }
        return nil
    }
    /// profiles list: "There are no configuration profiles installed" или строки с profileIdentifier
    public static func profilesCount(_ s: String) -> Int {
        if s.lowercased().contains("no configuration profiles") { return 0 }
        return s.components(separatedBy: "profileIdentifier").count - 1
    }
}

public final class Auditor {
    let r: CommandRunner
    public init(runner: CommandRunner) { r = runner }

    func defaultsBool(_ domain: String, _ key: String) -> Bool? { Parse.bool(r.run("/usr/bin/defaults", ["read", domain, key])) }

    public func readState() -> SecurityState {
        var s = SecurityState()
        s.sip = Parse.sip(r.run("/usr/bin/csrutil", ["status"]).all)
        s.fileVault = Parse.fileVault(r.run("/usr/bin/fdesetup", ["status"]).all)
        let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
        s.firewall = Parse.firewall(r.run(fw, ["--getglobalstate"]).all)
        s.stealth = Parse.stealth(r.run(fw, ["--getstealthmode"]).all)
        s.gatekeeper = Parse.gatekeeper(r.run("/usr/sbin/spctl", ["--status"]).all)
        let disabled = r.run("/bin/launchctl", ["print-disabled", "system"]).all
        let listening = Network.parseNetstatListening(r.run("/usr/sbin/netstat", ["-anv", "-p", "tcp"]).stdout)
        s.listening = listening.sorted()
        // SSH включён, если служба не отключена в launchd или порт 22 слушается
        let sshOff = Parse.launchdDisabled(disabled, label: "com.openssh.sshd") ?? true
        s.sshEnabled = !sshOff || listening.contains(22)
        let ssOff = Parse.launchdDisabled(disabled, label: "com.apple.screensharing") ?? true
        s.screenSharingEnabled = !ssOff || listening.contains(5900)
        let aeOff = Parse.launchdDisabled(disabled, label: "com.apple.AEServer") ?? true
        s.remoteAppleEventsEnabled = !aeOff
        s.guest = defaultsBool("/Library/Preferences/com.apple.loginwindow", "GuestEnabled")
        let al = r.run("/usr/bin/defaults", ["read", "/Library/Preferences/com.apple.loginwindow", "autoLoginUser"])
        s.autoLoginUser = al.ok ? al.stdout.trimmingCharacters(in: .whitespacesAndNewlines) : nil
        s.screenLock = Parse.screenLock(r.run("/usr/sbin/sysadminctl", ["-screenLock", "status"]).all)
        let su = "/Library/Preferences/com.apple.SoftwareUpdate"
        s.autoCheck = defaultsBool(su, "AutomaticCheckEnabled")
        s.autoDownload = defaultsBool(su, "AutomaticDownload")
        s.criticalInstall = defaultsBool(su, "CriticalUpdateInstall")
        s.configDataInstall = defaultsBool(su, "ConfigDataInstall")
        s.autoInstallMacOS = defaultsBool(su, "AutomaticallyInstallMacOSUpdates")
        s.admins = Parse.admins(r.run("/usr/bin/dscl", [".", "-read", "/Groups/admin", "GroupMembership"]).stdout)
        s.mdmEnrolled = Parse.mdm(r.run("/usr/bin/profiles", ["status", "-type", "enrollment"]).all)
        s.profilesCount = Parse.profilesCount(r.run("/usr/bin/profiles", ["list"]).all)
        s.macOSVersion = r.run("/usr/bin/sw_vers", ["-productVersion"]).stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        s.xprotectVersion = r.run("/usr/bin/defaults", ["read", "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
                                                       "CFBundleShortVersionString"]).stdout.trimmingCharacters(in: .whitespacesAndNewlines)
        return s
    }

    /// «Проверить Mac»: ничего не меняет, только отчёт.
    public func run(_ rep: Reporter) {
        rep.say("Проверка ничего не меняет — только показывает, что стоит исправить.", .info)
        let s = readState()

        rep.head("Система")
        rep.say("macOS \(s.macOSVersion), компьютер \(MacHost.name), пользователь \(MacHost.user)", .info)
        if s.xprotectVersion.isEmpty { rep.say("Не удалось узнать версию встроенного антивируса XProtect", .warn) }
        else { rep.say("Встроенный антивирус XProtect: версия \(s.xprotectVersion)", .ok) }
        flag(rep, s.sip, ok: "Защита целостности системы (SIP) включена",
             bad: "Защита целостности системы (SIP) ВЫКЛЮЧЕНА — вредоносные программы могут менять системные файлы", unknown: "Не удалось проверить SIP")
        flag(rep, s.gatekeeper, ok: "Gatekeeper включён — программы без подписи не запустятся без вашего разрешения",
             bad: "Gatekeeper выключен — запускается любая программа, даже неподписанная", unknown: "Не удалось проверить Gatekeeper")
        flag(rep, s.fileVault, ok: "Диск зашифрован (FileVault)",
             bad: "Диск НЕ зашифрован (FileVault выключен) — при краже Mac данные можно прочитать", unknown: "Не удалось проверить FileVault", badLevel: .warn)

        rep.head("Брандмауэр")
        flag(rep, s.firewall, ok: "Брандмауэр macOS включён", bad: "Брандмауэр macOS выключен", unknown: "Не удалось проверить брандмауэр")
        flag(rep, s.stealth, ok: "Режим невидимости включён (Mac не отвечает на сканирование сети)",
             bad: "Режим невидимости выключен — Mac виден при сканировании сети", unknown: "Не удалось проверить режим невидимости", badLevel: .warn)

        rep.head("Удалённый доступ")
        flag(rep, s.sshEnabled.map { !$0 }, ok: "Удалённый вход по SSH выключен",
             bad: "Удалённый вход по SSH ВКЛЮЧЁН — к Mac можно подключиться и подбирать пароль", unknown: "Не удалось проверить SSH")
        flag(rep, s.screenSharingEnabled.map { !$0 }, ok: "Общий экран и удалённое управление выключены",
             bad: "Общий экран / удалённое управление ВКЛЮЧЕНЫ — кто-то может видеть экран и управлять Mac", unknown: "Не удалось проверить общий экран")
        if s.remoteAppleEventsEnabled == true { rep.say("Включены удалённые события Apple (Remote Apple Events) — обычно не нужны", .warn) }
        let open = s.listening.filter { RemoteTools.remotePorts.contains($0) || $0 == 445 || $0 == 548 }
        for p in open { rep.say("Открыт для сети порт \(p) (\(Self.portName(p)))", p == 445 || p == 548 ? .warn : .bad) }
        let tools = RemoteToolsScanner(runner: r).scan()
        if tools.isEmpty { rep.say("Программы удалённого доступа не найдены", .ok) }
        for t in tools {
            var parts: [String] = []
            if !t.apps.isEmpty { parts.append("установлена: \(t.apps.joined(separator: ", "))") }
            if !t.plists.isEmpty { parts.append("автозапуск: \(t.plists.count)") }
            if t.running { parts.append("РАБОТАЕТ СЕЙЧАС") }
            rep.say("\(t.name) — \(parts.joined(separator: "; ")). Если вы её не ставили — «Запретить удалённый доступ»", t.running ? .bad : .warn)
        }
        let keys = Paths.home.appendingPathComponent(".ssh/authorized_keys").path
        if let txt = try? String(contentsOfFile: keys, encoding: .utf8), txt.contains("ssh-") {
            rep.say("Есть ключи для входа по SSH без пароля (~/.ssh/authorized_keys). Если вы их не добавляли — это лазейка", .warn)
        }

        rep.head("Вход в систему и блокировка")
        if s.guest == true { rep.say("Включена гостевая учётная запись", .warn) } else { rep.say("Гостевая учётная запись выключена", .ok) }
        if let u = s.autoLoginUser, !u.isEmpty { rep.say("Включён автоматический вход без пароля (пользователь \(u))", .bad) }
        else { rep.say("Автоматический вход без пароля выключен", .ok) }
        switch s.screenLock {
        case "immediate": rep.say("Пароль запрашивается сразу после сна и заставки", .ok)
        case "off": rep.say("Пароль после сна и заставки НЕ запрашивается", .bad)
        case let v?:
            let sec = Int(v.filter(\.isNumber)) ?? 0
            rep.say("Пароль после сна запрашивается через \(sec / 60 > 0 ? "\(sec / 60) мин" : "\(sec) с") — лучше сразу", sec > 300 ? .warn : .info)
        case nil: rep.say("Не удалось проверить запрос пароля после сна — проверьте в Настройках → Экран блокировки", .info)
        }
        if s.admins.count > 1 { rep.say("Администраторов: \(s.admins.count) (\(s.admins.joined(separator: ", "))). Проверьте, что все знакомы", .warn) }
        else if !s.admins.isEmpty { rep.say("Администратор: \(s.admins.joined(separator: ", "))", .ok) }
        if s.admins.contains(MacHost.user) {
            rep.say("Вы работаете под администратором. Безопаснее — обычная учётная запись для работы и отдельная для администрирования", .info)
        }

        rep.head("Обновления")
        let upd: [(Bool?, String)] = [(s.autoCheck, "автоматическая проверка обновлений"), (s.autoDownload, "автоматическая загрузка"),
                                      (s.criticalInstall, "установка срочных исправлений безопасности"),
                                      (s.configDataInstall, "обновление защиты XProtect")]
        for (v, name) in upd {
            if v == false { rep.say("Выключено: \(name)", .bad) }
        }
        if upd.allSatisfy({ $0.0 != false }) { rep.say("Автоматические обновления безопасности включены", .ok) }
        if s.autoInstallMacOS != true { rep.say("Обновления macOS не устанавливаются сами — ставьте их вручную (Настройки → Основные → Обновление ПО)", .info) }

        rep.head("Управление Mac извне")
        if s.mdmEnrolled == true {
            rep.say("Mac подключён к системе управления (MDM). На рабочем Mac это норма, на личном — повод выяснить, кто управляет", .warn)
        } else if s.mdmEnrolled == false { rep.say("Mac не подключён к системе управления (MDM)", .ok) }
        if s.profilesCount > 0 {
            rep.say("Установлено профилей конфигурации: \(s.profilesCount). Профиль может менять прокси, сертификаты и настройки — проверьте в Настройки → Основные → Управление устройством", .warn)
        } else { rep.say("Профили конфигурации не установлены", .ok) }

        rep.head("Итог")
        if rep.bad == 0 && rep.warn == 0 { rep.say("Серьёзных проблем не найдено", .ok) }
        else { rep.say("Найдено: критичных — \(rep.bad), предупреждений — \(rep.warn). Исправить большинство — кнопка «Включить защиту».", rep.bad > 0 ? .bad : .warn) }
    }

    private func flag(_ rep: Reporter, _ v: Bool?, ok: String, bad: String, unknown: String, badLevel: Level = .bad) {
        switch v {
        case true?: rep.say(ok, .ok)
        case false?: rep.say(bad, badLevel)
        case nil: rep.say(unknown, .info)
        }
    }

    public static func portName(_ p: Int) -> String {
        switch p {
        case 22: return "SSH"
        case 23: return "Telnet"
        case 445: return "общий доступ к файлам SMB"
        case 548: return "общий доступ к файлам AFP"
        case 3283, 5900: return "общий экран / Apple Remote Desktop"
        case 3389: return "RDP"
        case 5800, 5901, 5902: return "VNC"
        case 5938: return "TeamViewer"
        case 6568, 7070: return "AnyDesk"
        case 21118, 21119: return "RustDesk"
        default: return "удалённый доступ"
        }
    }
}
