import SwiftUI
import AppKit
import MacShieldCore

enum ActiveSheet: String, Identifiable {
    case harden, remote, hunt, notify, quarantine, evidence, help
    var id: String { rawValue }
}

/// Состояние главного окна. Все изменения @Published — только на главном потоке.
final class AppModel: ObservableObject {
    @Published var lines: [ReportLine] = []
    @Published var busy: String? = nil
    @Published var sheet: ActiveSheet? = nil
    @Published var monitorOn = false
    @Published var notifyText = "не настроены"
    @Published var quarantineCount = 0
    @Published var fullDiskAccess = true
    @Published var confirmRollback = false

    let runner = SystemRunner()

    init() {
        intro()
        refreshStatus()
        // демонстрационный запуск для снимков экрана при сборке (GitHub Actions)
        let args = CommandLine.arguments
        if args.contains("--demo-audit") { DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { self.audit() } }
        if args.contains("--demo-hunt") { DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { self.sheet = .hunt } }
        // если приложение перенесли в другую папку — обновить путь у фонового слежения
        if let exe = Bundle.main.executablePath {
            let r = runner
            DispatchQueue.global(qos: .utility).async { Monitor(runner: r).refreshIfMoved(executable: exe) }
        }
    }

    func append(_ l: ReportLine) { lines.append(l); if lines.count > 5000 { lines.removeFirst(lines.count - 5000) } }
    func note(_ text: String, _ level: Level = .info) { append(ReportLine(level, text)) }

    func intro() {
        note("MacShield \(MacShieldVersion) — защита Mac от удалённого взлома", .head)
        note("С чего начать:")
        note("  1. «Проверить Mac» — отчёт о проблемах, ничего не меняет.")
        note("  2. «Уведомления (MAX, почта)» — чтобы узнавать о тревогах вдали от Mac.")
        note("  3. «Включить защиту…» — отметьте шаги и нажмите «Применить».")
        note("Подозреваете взлом? Сначала «Сохранить улики…» и отправьте архив специалисту, ничего не удаляя.", .warn)
    }

    /// Запуск долгого действия в фоне; строки отчёта появляются в журнале по мере работы.
    func perform(_ title: String, save: String? = nil, _ work: @escaping (Reporter, CommandRunner) -> Void) {
        guard busy == nil else { NSSound.beep(); return }
        busy = title
        let rep = Reporter { line in DispatchQueue.main.async { self.append(line) } }
        let r = runner
        DispatchQueue.global(qos: .userInitiated).async {
            work(rep, r)
            if let name = save, let url = rep.save(name) {
                rep.say("Отчёт сохранён: \(url.path)", .info)
            }
            DispatchQueue.main.async {
                self.busy = nil
                self.refreshStatus()
            }
        }
    }

    func refreshStatus() {
        let r = runner
        DispatchQueue.global(qos: .utility).async {
            let mon = Monitor(runner: r).isInstalled
            let cfg = NotifyConfig.load()
            var parts: [String] = []
            if cfg.max.enabled { parts.append("MAX") }
            if cfg.mail.enabled { parts.append("почта") }
            let q = Quarantine.loadManifest().count
            let fda = TCC.read(r) != nil
            DispatchQueue.main.async {
                self.monitorOn = mon
                self.notifyText = parts.isEmpty ? "не настроены" : parts.joined(separator: ", ")
                self.quarantineCount = q
                self.fullDiskAccess = fda
            }
        }
    }

    // MARK: действия главного окна

    func audit() { perform("Проверка Mac", save: "Проверка") { rep, r in Auditor(runner: r).run(rep) } }

    func connections() { perform("Кто подключён", save: "Подключения") { rep, r in ConnectionsReport(runner: r).run(rep) } }

    func harden(_ steps: Set<Int>, monitor: Bool?) {
        perform("Включение защиты", save: "Защита") { rep, r in
            let h = Hardener(runner: r, openURL: { url in DispatchQueue.main.async { UI.openSettings(url) } })
            if !steps.isEmpty { h.run(steps: steps, rep) }
            if let on = monitor { Self.setMonitor(on, rep: rep, runner: r) }
        }
    }

    static func setMonitor(_ on: Bool, rep: Reporter, runner r: CommandRunner) {
        rep.head("Фоновое слежение")
        let m = Monitor(runner: r)
        if on {
            guard let exe = Bundle.main.executablePath else { rep.say("Не удалось определить путь к программе", .bad); return }
            if exe.hasPrefix("/Volumes/") || exe.contains("/AppTranslocation/") {
                rep.say("Сначала перетащите MacShield в папку «Программы» и запустите оттуда — иначе слежение перестанет работать после извлечения диска.", .bad)
                return
            }
            do {
                try m.install(executable: exe)
                rep.say("Слежение включено: проверка раз в минуту. Тревоги — на экране\(NotifyConfig.load().anyEnabled ? ", в MAX/на почту" : "").", .ok)
            } catch { rep.say("Не удалось включить слежение: \(error.localizedDescription)", .bad) }
        } else {
            m.uninstall()
            rep.say("Слежение выключено", .ok)
        }
    }

    func rollback() { perform("Отмена изменений", save: "Отмена изменений") { rep, r in Hardener(runner: r, openURL: { _ in }).rollback(rep) } }

    func evidence(days: Int) {
        perform("Сохранение улик", save: "Улики") { rep, r in
            let out = EvidenceCollector(runner: r).run(days: days, rep)
            if let u = out { DispatchQueue.main.async { UI.reveal(u.path) } }
        }
    }

    /// Карантин выбранных находок (окна поиска и удалённого доступа).
    func quarantine(_ findings: [Finding], rep: Reporter, runner r: CommandRunner) {
        let (script, _) = Quarantine.plan(for: findings, existing: Quarantine.loadManifest())
        rep.say("macOS попросит пароль администратора.", .info)
        let res = r.runAsAdmin(script: script, prompt: "MacShield переносит выбранное в карантин.")
        if res.status == 128 { rep.say("Отменено: пароль не введён, ничего не изменено.", .warn); return }
        Hardener.relay(res, rep)
        rep.say("Готово. Вернуть всё можно кнопкой «Вернуть из карантина…».", .ok)
    }

    func openReports() {
        try? Paths.ensure(Paths.reports)
        NSWorkspace.shared.open(Paths.support)
    }
}
