import Foundation

/// Шаги «Включить защиту». Каждый шаг — набор команд от администратора и запись прежних значений для отката.
public struct HardenStep: Identifiable, Sendable {
    public let id: Int
    public let title: String
    public let details: String
    public let recommended: Bool
}

public enum HardenSteps {
    public static let all: [HardenStep] = [
        HardenStep(id: 1, title: "Включить брандмауэр и режим невидимости",
                   details: "Брандмауэр не пускает входящие подключения к программам без вашего разрешения. В режиме невидимости Mac не отвечает на сканирование сети — его труднее найти.",
                   recommended: true),
        HardenStep(id: 2, title: "Выключить удалённый вход и общий экран",
                   details: "Отключает вход по SSH, общий экран, удалённое управление (Apple Remote Desktop) и удалённые события Apple. Не включайте, если вам помогают удалённо через эти функции macOS.",
                   recommended: true),
        HardenStep(id: 3, title: "Выключить гостевой вход и автовход без пароля",
                   details: "При включении Mac будет спрашивать пароль; гостевая учётная запись пропадёт с экрана входа.",
                   recommended: true),
        HardenStep(id: 4, title: "Включить автоматические обновления безопасности",
                   details: "Mac сам проверяет и скачивает обновления, ставит срочные исправления безопасности и обновления встроенного антивируса XProtect.",
                   recommended: true),
        HardenStep(id: 5, title: "Включить Gatekeeper",
                   details: "macOS не будет без спроса запускать программы без подписи разработчика.",
                   recommended: true),
        HardenStep(id: 6, title: "Пароль после сна и шифрование диска (FileVault)",
                   details: "Эти настройки macOS разрешает менять только вам самим. Программа откроет нужные разделы Настроек: «Запрашивать пароль: сразу» и «FileVault: включить».",
                   recommended: true)
    ]
}

/// Запись прежних значений: ключ → значение. Пишется один раз (до первого изменения), чтобы откат вернул исходное.
public struct Backup: Codable, Sendable {
    public var values: [String: String] = [:]
    public var created: Date = Date()
    public static func load() -> Backup { JSONStore.load(Backup.self, from: Paths.backupFile) ?? Backup() }
    public func save() throws { try JSONStore.save(self, to: Paths.backupFile) }
    public mutating func remember(_ key: String, _ value: String?) {
        if values[key] == nil { values[key] = value ?? "<нет>" }
    }
    public var isEmpty: Bool { values.isEmpty }
}

public final class Hardener {
    let r: CommandRunner
    let openURL: (String) -> Void
    public init(runner: CommandRunner, openURL: @escaping (String) -> Void) { r = runner; self.openURL = openURL }

    static let fw = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    static let su = "/Library/Preferences/com.apple.SoftwareUpdate"
    static let lw = "/Library/Preferences/com.apple.loginwindow"
    static let kickstart = "/System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart"

    static func b(_ v: Bool?) -> String? { v.map { $0 ? "1" : "0" } }

    /// Сценарий для выбранных шагов + обновлённая запись прежних значений.
    public func plan(steps: Set<Int>, state s: SecurityState, backup: inout Backup) -> String {
        var sh: [String] = ["set +e"]
        func step(_ n: Int, _ title: String) { sh.append("echo '=== \(n). \(title)'") }
        if steps.contains(1) {
            step(1, "Брандмауэр")
            backup.remember("firewall", Self.b(s.firewall))
            backup.remember("stealth", Self.b(s.stealth))
            sh += ["\(Self.fw) --setglobalstate on && echo 'OK: брандмауэр включён'",
                   "\(Self.fw) --setstealthmode on && echo 'OK: режим невидимости включён'"]
        }
        if steps.contains(2) {
            step(2, "Удалённый доступ")
            backup.remember("ssh", Self.b(s.sshEnabled))
            backup.remember("screensharing", Self.b(s.screenSharingEnabled))
            backup.remember("aeserver", Self.b(s.remoteAppleEventsEnabled))
            sh += ["launchctl disable system/com.openssh.sshd; launchctl bootout system/com.openssh.sshd 2>/dev/null; echo 'OK: вход по SSH выключен'",
                   "launchctl disable system/com.apple.screensharing; launchctl bootout system/com.apple.screensharing 2>/dev/null; echo 'OK: общий экран выключен'",
                   "[ -x \(shq(Self.kickstart)) ] && \(shq(Self.kickstart)) -deactivate -stop >/dev/null 2>&1; echo 'OK: удалённое управление (ARD) остановлено'",
                   "launchctl disable system/com.apple.AEServer; launchctl bootout system/com.apple.AEServer 2>/dev/null; echo 'OK: удалённые события Apple выключены'"]
        }
        if steps.contains(3) {
            step(3, "Вход в систему")
            backup.remember("guest", Self.b(s.guest))
            backup.remember("autologin", s.autoLoginUser)
            sh += ["sysadminctl -guestAccount off >/dev/null 2>&1; defaults write \(Self.lw) GuestEnabled -bool false; echo 'OK: гостевой вход выключен'",
                   "defaults delete \(Self.lw) autoLoginUser >/dev/null 2>&1; rm -f /etc/kcpassword; echo 'OK: автовход без пароля выключен'"]
        }
        if steps.contains(4) {
            step(4, "Обновления")
            backup.remember("autoCheck", Self.b(s.autoCheck))
            backup.remember("autoDownload", Self.b(s.autoDownload))
            backup.remember("criticalInstall", Self.b(s.criticalInstall))
            backup.remember("configDataInstall", Self.b(s.configDataInstall))
            for k in ["AutomaticCheckEnabled", "AutomaticDownload", "CriticalUpdateInstall", "ConfigDataInstall"] {
                sh.append("defaults write \(Self.su) \(k) -bool true")
            }
            sh.append("echo 'OK: автоматические обновления безопасности включены'")
        }
        if steps.contains(5) {
            step(5, "Gatekeeper")
            backup.remember("gatekeeper", Self.b(s.gatekeeper))
            // в macOS 15 команда --master-enable заменена на --global-enable
            sh.append("(spctl --global-enable 2>/dev/null || spctl --master-enable 2>/dev/null); spctl --status | grep -q 'assessments enabled' && echo 'OK: Gatekeeper включён' || echo 'ВНИМАНИЕ: Gatekeeper не включился — включите в Настройки → Конфиденциальность и безопасность'")
        }
        return sh.joined(separator: "\n")
    }

    public func run(steps: Set<Int>, _ rep: Reporter) {
        rep.head("Включение защиты")
        let s = Auditor(runner: r).readState()
        var backup = Backup.load()
        let adminSteps = steps.subtracting([6])
        if !adminSteps.isEmpty {
            let script = plan(steps: adminSteps, state: s, backup: &backup)
            do { try backup.save() } catch {
                rep.say("Не удалось сохранить прежние настройки для отмены: \(error.localizedDescription). Изменения не внесены.", .bad)
                return
            }
            rep.say("macOS попросит пароль администратора — это нужно, чтобы изменить системные настройки.", .info)
            let res = r.runAsAdmin(script: script, prompt: "MacShield включает защиту Mac.")
            if res.status == 128 { rep.say("Отменено: пароль не введён, ничего не изменено.", .warn); return }
            Self.relay(res, rep)
        }
        if steps.contains(6) {
            rep.head("6. Пароль после сна и FileVault")
            if s.screenLock != "immediate" {
                rep.say("Откройте «Экран блокировки» и выберите «Запрашивать пароль после перехода в режим сна или заставки: Сразу».", .warn)
                openURL("x-apple.systempreferences:com.apple.Lock-Screen-Settings.extension")
            } else { rep.say("Пароль после сна уже запрашивается сразу", .ok) }
            if s.fileVault != true {
                rep.say("Откройте «FileVault» и нажмите «Включить». Сохраните ключ восстановления в надёжном месте — без него данные не вернуть.", .warn)
                openURL("x-apple.systempreferences:com.apple.settings.PrivacySecurity.extension?FileVault")
            } else { rep.say("FileVault уже включён", .ok) }
        }
        rep.head("Готово")
        rep.say("Всё изменённое можно вернуть кнопкой «Отменить изменения».", .info)
        if JSONStore.load(NotifyConfig.self, from: Paths.notifyFile)?.anyEnabled != true {
            rep.say("Уведомления не настроены — о взломе никто не узнает. Настройте MAX или почту (кнопка «Уведомления»).", .warn)
        }
    }

    /// Переносит вывод сценария в отчёт: строки «OK:» — зелёные, «ВНИМАНИЕ/ошибка» — жёлтые.
    public static func relay(_ res: CommandResult, _ rep: Reporter) {
        for raw in res.all.split(whereSeparator: \.isNewline) {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            if line.hasPrefix("=== ") { rep.head(String(line.dropFirst(4))) }
            else if line.hasPrefix("OK: ") { rep.say(String(line.dropFirst(4)), .ok) }
            else if line.hasPrefix("ВНИМАНИЕ") || line.lowercased().contains("error") || line.contains("ошибка") { rep.say(line, .warn) }
            else { rep.say(line, .info) }
        }
        if res.status != 0 && res.status != 128 { rep.say("Сценарий завершился с кодом \(res.status)", .warn) }
    }

    /// Сценарий возврата прежних значений.
    public func rollbackPlan(_ b: Backup) -> String {
        var sh: [String] = ["set +e"]
        let v = b.values
        func onOff(_ k: String) -> Bool? { v[k] == "1" ? true : (v[k] == "0" ? false : nil) }
        if let f = onOff("firewall") { sh.append("\(Self.fw) --setglobalstate \(f ? "on" : "off") && echo 'OK: брандмауэр — как было'") }
        if let f = onOff("stealth") { sh.append("\(Self.fw) --setstealthmode \(f ? "on" : "off") && echo 'OK: режим невидимости — как было'") }
        if onOff("ssh") == true {
            sh.append("launchctl enable system/com.openssh.sshd; launchctl bootstrap system /System/Library/LaunchDaemons/ssh.plist 2>/dev/null; echo 'OK: вход по SSH снова включён'")
        }
        if onOff("screensharing") == true {
            sh.append("launchctl enable system/com.apple.screensharing; launchctl bootstrap system /System/Library/LaunchDaemons/com.apple.screensharing.plist 2>/dev/null; echo 'OK: общий экран снова включён'")
        }
        if onOff("aeserver") == true {
            sh.append("launchctl enable system/com.apple.AEServer; launchctl bootstrap system /System/Library/LaunchDaemons/com.apple.AEServer.plist 2>/dev/null; echo 'OK: удалённые события Apple снова включены'")
        }
        if onOff("guest") == true { sh.append("sysadminctl -guestAccount on >/dev/null 2>&1; defaults write \(Self.lw) GuestEnabled -bool true; echo 'OK: гостевой вход снова включён'") }
        if let u = v["autologin"], u != "<нет>" {
            sh.append("echo 'ВНИМАНИЕ: автовход пользователя \(u.replacingOccurrences(of: "'", with: "")) не возвращён — macOS требует включить его вручную в Настройки → Пользователи и группы'")
        }
        let keys = [("autoCheck", "AutomaticCheckEnabled"), ("autoDownload", "AutomaticDownload"),
                    ("criticalInstall", "CriticalUpdateInstall"), ("configDataInstall", "ConfigDataInstall")]
        var upd = false
        for (k, dk) in keys {
            guard let raw = v[k] else { continue }
            upd = true
            if raw == "<нет>" { sh.append("defaults delete \(Self.su) \(dk) >/dev/null 2>&1") }
            else { sh.append("defaults write \(Self.su) \(dk) -bool \(raw == "1" ? "true" : "false")") }
        }
        if upd { sh.append("echo 'OK: настройки обновлений — как было'") }
        if onOff("gatekeeper") == false { sh.append("(spctl --global-disable 2>/dev/null || spctl --master-disable 2>/dev/null); echo 'OK: Gatekeeper — как было (выключен)'") }
        return sh.joined(separator: "\n")
    }

    public func rollback(_ rep: Reporter) {
        rep.head("Отмена изменений")
        let b = Backup.load()
        if b.isEmpty { rep.say("Отменять нечего: MacShield ещё ничего не менял.", .info); return }
        let res = r.runAsAdmin(script: rollbackPlan(b), prompt: "MacShield возвращает прежние настройки.")
        if res.status == 128 { rep.say("Отменено: пароль не введён.", .warn); return }
        Self.relay(res, rep)
        let done = Paths.support.appendingPathComponent("backup-отменено-\(Paths.stamp()).json")
        try? FileManager.default.moveItem(at: Paths.backupFile, to: done)
        rep.say("Настройки возвращены. Запись прежних значений сохранена в \(done.lastPathComponent).", .ok)
    }
}
