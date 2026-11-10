import SwiftUI
import AppKit
import MacShieldCore

/// Состояние окна «Поиск следов взлома».
final class HuntModel: ObservableObject {
    @Published var findings: [Finding] = []
    @Published var checked: Set<String> = []
    @Published var log: [ReportLine] = []
    @Published var running = false
    @Published var report: URL?
    @Published var scanned = false

    func append(_ l: ReportLine) { log.append(l) }

    func scan(_ opt: HuntOptions, runner: CommandRunner) {
        guard !running else { return }
        running = true; findings = []; checked = []; log = []; report = nil
        let rep = Reporter { l in DispatchQueue.main.async { self.append(l) } }
        DispatchQueue.global(qos: .userInitiated).async {
            let res = Hunter(runner: runner).run(opt, rep)
            DispatchQueue.main.async {
                self.findings = res.findings
                self.report = res.reportURL
                self.running = false
                self.scanned = true
            }
        }
    }

    /// Карантин или только остановка процессов для отмеченных строк.
    func act(_ items: [Finding], stopOnly: Bool, model: AppModel) {
        guard !running, !items.isEmpty else { return }
        running = true
        let targets: [Finding] = stopOnly ? items.map { var f = $0; f.launchPlists = []; f.quarantinePaths = []; return f } : items
        let rep = Reporter { l in DispatchQueue.main.async { self.append(l) } }
        let r = model.runner
        DispatchQueue.global(qos: .userInitiated).async {
            rep.head(stopOnly ? "Остановка процессов" : "Карантин")
            model.quarantine(targets, rep: rep, runner: r)
            rep.save(stopOnly ? "Остановка процессов" : "Карантин")
            DispatchQueue.main.async {
                if !stopOnly { self.findings.removeAll { f in items.contains { $0.id == f.id } } }
                self.checked = []
                self.running = false
                model.refreshStatus()
            }
        }
    }
}

struct HuntView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @StateObject private var hm = HuntModel()
    @State private var days = 7
    @State private var scanFiles = true
    @State private var deep = false
    @State private var selection: Set<Finding.ID> = []
    @State private var detail: Finding?
    @State private var confirm: (items: [Finding], stopOnly: Bool)?
    @State private var notFound: String?

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 16) {
                Text("Поиск следов взлома").font(.title2.bold())
                Spacer()
                Stepper("Глубина: \(days) дн.", value: $days, in: 1...90)
                Toggle("Новые файлы", isOn: $scanFiles).help("Проверить новые программы и сценарии за выбранный срок")
                Toggle("Глубокий поиск (пароль)", isOn: $deep).help("Объекты входа и фоновые задачи, расписание root, соединения всех пользователей")
                Button(hm.running ? "Идёт поиск…" : "Начать поиск") {
                    hm.scan(HuntOptions(days: days, scanFiles: scanFiles, deep: deep), runner: model.runner)
                }
                .keyboardShortcut(.defaultAction)
                .disabled(hm.running)
            }
            .toggleStyle(.checkbox)

            table
                .frame(minHeight: 260)

            LogView(lines: hm.log)
                .frame(height: 150)
                .overlay(RoundedRectangle(cornerRadius: 4).stroke(Color.secondary.opacity(0.3)))

            HStack {
                Button("Подробнее") { if let f = current { detail = f } }.disabled(current == nil)
                Button("Отметить ВЫСОКИЕ") { hm.checked = Set(hm.findings.filter { $0.severity == .high && $0.canQuarantine }.map(\.id)) }
                    .disabled(hm.findings.isEmpty)
                Button("В карантин…") { confirm = (checkedItems.filter(\.canQuarantine), false) }
                    .disabled(checkedItems.filter(\.canQuarantine).isEmpty || hm.running)
                Button("Только остановить процессы…") { confirm = (checkedItems.filter { !$0.pids.isEmpty }, true) }
                    .disabled(checkedItems.filter { !$0.pids.isEmpty }.isEmpty || hm.running)
                Button("Показать в Finder") { if let f = current { revealFinding(f) } }.disabled(current?.path == nil)
                Spacer()
                Button("Открыть отчёт") { if let u = hm.report { UI.reveal(u.path) } }.disabled(hm.report == nil)
                Button("Закрыть") { dismiss() }.keyboardShortcut(.cancelAction).disabled(hm.running)
            }
        }
        .padding(16)
        .frame(width: 1180, height: 760)
        .sheet(item: $detail) { f in FindingDetailView(finding: f) }
        .onAppear {
            if CommandLine.arguments.contains("--demo-hunt") {
                hm.scan(HuntOptions(days: 3, scanFiles: false, deep: false), runner: model.runner)
            }
        }
        .alert(confirmTitle, isPresented: Binding(get: { confirm != nil }, set: { if !$0 { confirm = nil } })) {
            Button(confirm?.stopOnly == true ? "Остановить" : "В карантин", role: .destructive) {
                if let c = confirm { hm.act(c.items, stopOnly: c.stopOnly, model: model) }
                confirm = nil
            }
            Button("Отмена", role: .cancel) { confirm = nil }
        } message: {
            Text(confirmMessage)
        }
        .alert("Файл не найден", isPresented: Binding(get: { notFound != nil }, set: { if !$0 { notFound = nil } })) {
            Button("OK") { notFound = nil }
        } message: { Text("Файл и его папка не найдены (возможно, уже в карантине или удалены):\n\(notFound ?? "")") }
    }

    private var table: some View {
        Table(hm.findings, selection: $selection) {
            TableColumn("") { f in
                Toggle("", isOn: Binding(get: { hm.checked.contains(f.id) },
                                         set: { if $0 { hm.checked.insert(f.id) } else { hm.checked.remove(f.id) } }))
                    .labelsHidden()
                    .disabled(!f.canQuarantine)
                    .help(f.canQuarantine ? "Отметить для карантина" : "Для этой находки нет действия — проверьте её вручную")
            }
            .width(26)
            TableColumn("Опасность") { f in
                Label(f.severity.rawValue, systemImage: f.severity == .high ? "exclamationmark.octagon.fill" : "exclamationmark.triangle.fill")
                    .foregroundColor(UI.color(f.severity))
                    .font(.callout.weight(.semibold))
            }
            .width(min: 100, ideal: 110, max: 130)
            TableColumn("Баллы") { f in Text("\(f.score)").monospacedDigit() }
                .width(46)
            TableColumn("Тип") { f in Text(f.kind.rawValue) }
                .width(min: 90, ideal: 110, max: 150)
            TableColumn("Объект (щелчок — показать в Finder)") { f in ObjectCell(finding: f) { revealFinding(f) } }
                .width(min: 220, ideal: 360)
            TableColumn("Причины") { f in
                Text(f.reasons.joined(separator: "; "))
                    .lineLimit(2)
                    .help(f.reasons.joined(separator: "\n"))
            }
            .width(min: 260, ideal: 420)
        }
        .contextMenu(forSelectionType: Finding.ID.self) { ids in
            if let f = hm.findings.first(where: { ids.contains($0.id) }) {
                Button("Показать в Finder") { revealFinding(f) }.disabled(f.path == nil)
                Button("Скопировать путь") { if let p = f.path { UI.copy(p) } }.disabled(f.path == nil)
                Button("Подробнее") { detail = f }
                Divider()
                Button(hm.checked.contains(f.id) ? "Снять отметку" : "Отметить для карантина") {
                    if hm.checked.contains(f.id) { hm.checked.remove(f.id) } else { hm.checked.insert(f.id) }
                }
                .disabled(!f.canQuarantine)
            }
        } primaryAction: { ids in
            if let f = hm.findings.first(where: { ids.contains($0.id) }) { detail = f }
        }
        .overlay {
            if hm.findings.isEmpty {
                Text(hm.running ? "Идёт поиск…" : (hm.scanned ? "Явных следов взлома не найдено" : "Нажмите «Начать поиск». Ничего не меняется до вашего подтверждения."))
                    .foregroundColor(.secondary)
            }
        }
    }

    private var current: Finding? { hm.findings.first { selection.contains($0.id) } }
    private var checkedItems: [Finding] { hm.findings.filter { hm.checked.contains($0.id) } }

    private func revealFinding(_ f: Finding) {
        guard let p = f.path else { return }
        if !UI.reveal(p) { notFound = p }
    }

    private var confirmTitle: String {
        guard let c = confirm else { return "" }
        return c.stopOnly ? "Остановить процессы: \(c.items.count)?" : "Перенести в карантин: \(c.items.count)?"
    }
    private var confirmMessage: String {
        guard let c = confirm else { return "" }
        let names = c.items.prefix(8).map { "• \($0.target)" }.joined(separator: "\n")
        let more = c.items.count > 8 ? "\n…и ещё \(c.items.count - 8)" : ""
        return c.stopOnly
            ? "\(names)\(more)\n\nПроцессы будут остановлены. Файлы и автозапуск не трогаются — при следующем запуске программа может запуститься снова."
            : "\(names)\(more)\n\nПроцессы будут остановлены, автозапуск выгружен, файлы перенесены в карантин. Всё можно вернуть кнопкой «Вернуть из карантина…». Знакомые вам программы не отправляйте в карантин."
    }
}

/// «Объект»: если есть файл на диске — синяя подчёркнутая ссылка, щелчок показывает файл в Finder.
struct ObjectCell: View {
    let finding: Finding
    let reveal: () -> Void
    @State private var hover = false

    var body: some View {
        if let p = finding.path {
            Button(action: reveal) {
                Text(finding.target)
                    .underline()
                    .foregroundColor(Color(nsColor: .linkColor))
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            .buttonStyle(.plain)
            .help("Показать в Finder:\n\(p)")
            .onHover { inside in
                if inside && !hover { NSCursor.pointingHand.push() }
                if !inside && hover { NSCursor.pop() }
                hover = inside
            }
        } else {
            Text(finding.target).lineLimit(1).truncationMode(.middle)
                .help("У этой находки нет файла на диске")
        }
    }
}

struct FindingDetailView: View {
    let finding: Finding
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            ScrollView {
                Text(Hunter.describe(finding))
                    .font(.system(.body, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            HStack {
                if let p = finding.path {
                    Button("Показать в Finder") { UI.reveal(p) }
                    Button("Скопировать путь") { UI.copy(p) }
                }
                Spacer()
                Button("Закрыть") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(18)
        .frame(width: 760, height: 520)
    }
}
