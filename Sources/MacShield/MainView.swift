import SwiftUI
import MacShieldCore

struct MainView: View {
    @EnvironmentObject var model: AppModel

    private struct Item: Identifiable { let id: String; let action: () -> Void }

    private var items: [Item] {
        [Item(id: "Проверить Mac") { model.audit() },
         Item(id: "Включить защиту…") { model.sheet = .harden },
         Item(id: "Запретить удалённый доступ…") { model.sheet = .remote },
         Item(id: "Кто подключён сейчас") { model.connections() },
         Item(id: "Поиск следов взлома…") { model.sheet = .hunt },
         Item(id: "Сохранить улики…") { model.sheet = .evidence },
         Item(id: "Уведомления (MAX, почта)…") { model.sheet = .notify },
         Item(id: "Вернуть из карантина…") { model.sheet = .quarantine },
         Item(id: "Отменить изменения") { model.confirmRollback = true },
         Item(id: "Папка отчётов") { model.openReports() },
         Item(id: "Инструкция") { model.sheet = .help }]
    }

    var body: some View {
        HStack(spacing: 0) {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "checkmark.shield.fill").font(.system(size: 28)).foregroundColor(.accentColor)
                    VStack(alignment: .leading, spacing: 0) {
                        Text("MacShield").font(.title2.bold())
                        Text("версия \(MacShieldVersion)").font(.caption).foregroundColor(.secondary)
                    }
                }
                .padding(.bottom, 8)
                ForEach(items) { it in
                    Button(action: it.action) {
                        Text(it.id).frame(maxWidth: .infinity, alignment: .leading)
                    }
                    .controlSize(.large)
                    .disabled(model.busy != nil && it.id != "Папка отчётов" && it.id != "Инструкция")
                }
                Spacer()
            }
            .frame(width: 250)
            .padding(14)

            Divider()

            VStack(alignment: .leading, spacing: 0) {
                statusBar
                if !model.fullDiskAccess { fdaBanner }
                Divider()
                LogView(lines: model.lines)
            }
        }
        .sheet(item: $model.sheet) { s in
            switch s {
            case .harden: HardenView().environmentObject(model)
            case .remote: RemoteAccessView().environmentObject(model)
            case .hunt: HuntView().environmentObject(model)
            case .notify: NotifyView().environmentObject(model)
            case .quarantine: QuarantineView().environmentObject(model)
            case .evidence: EvidenceView().environmentObject(model)
            case .help: HelpView()
            }
        }
        .alert("Вернуть настройки, изменённые MacShield, как было?", isPresented: $model.confirmRollback) {
            Button("Вернуть", role: .destructive) { model.rollback() }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("Брандмауэр, удалённый вход, обновления и другие настройки вернутся к значениям до первого запуска «Включить защиту». macOS спросит пароль.")
        }
    }

    private var statusBar: some View {
        HStack(spacing: 18) {
            Label(model.monitorOn ? "Слежение: работает" : "Слежение: выключено",
                  systemImage: model.monitorOn ? "eye.fill" : "eye.slash")
                .foregroundColor(model.monitorOn ? Color(nsColor: .systemGreen) : Color(nsColor: .systemOrange))
                .fixedSize()
            Label("Уведомления: \(model.notifyText)", systemImage: "bell")
                .foregroundColor(model.notifyText == "не настроены" ? Color(nsColor: .systemOrange) : Color(nsColor: .systemGreen))
                .fixedSize()
            Label("В карантине: \(model.quarantineCount)", systemImage: "archivebox")
                .fixedSize()
            Label("Mac: \(MacHost.name)", systemImage: "laptopcomputer")
                .truncationMode(.middle)
                .frame(maxWidth: 220, alignment: .leading)
            Spacer()
            if let b = model.busy {
                ProgressView().controlSize(.small)
                Text(b + "…").foregroundColor(.secondary)
            }
        }
        .font(.callout.weight(.medium))
        .lineLimit(1)
        .padding(.horizontal, 14).padding(.vertical, 10)
    }

    private var fdaBanner: some View {
        HStack(spacing: 10) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundColor(Color(nsColor: .systemOrange))
            Text("Нет «Полного доступа к диску»: MacShield не видит, кому разрешено записывать экран и управлять Mac, и не проверяет «Загрузки» и «Документы».")
                .fixedSize(horizontal: false, vertical: true)
            Spacer()
            Button("Открыть настройки") { UI.openSettings(UI.fullDiskAccessURL) }
            Button("Проверить снова") { model.refreshStatus() }
        }
        .font(.callout)
        .padding(10)
        .background(Color(nsColor: .systemOrange).opacity(0.12))
    }
}

// MARK: - Включить защиту

struct HardenView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var selected: Set<Int> = Set(HardenSteps.all.filter(\.recommended).map(\.id))
    @State private var monitor = true

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Включить защиту").font(.title2.bold())
            Text("Отметьте шаги и нажмите «Применить». macOS спросит пароль администратора. Всё можно вернуть кнопкой «Отменить изменения».")
                .foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    ForEach(HardenSteps.all) { s in
                        Toggle(isOn: Binding(get: { selected.contains(s.id) },
                                             set: { if $0 { selected.insert(s.id) } else { selected.remove(s.id) } })) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(s.id). \(s.title)").font(.headline)
                                Text(s.details).font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                    Toggle(isOn: $monitor) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("7. Фоновое слежение").font(.headline)
                            Text("Раз в минуту проверяет новый автозапуск, программы удалённого доступа, открытые порты, подключения из интернета и входы по SSH. Тревоги — на экране, в MAX и на почту. Выключите, чтобы остановить слежение.")
                                .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                        }
                    }
                }
                .toggleStyle(.checkbox)
                .padding(.vertical, 4)
            }
            HStack {
                Button("Отметить всё") { selected = Set(HardenSteps.all.map(\.id)); monitor = true }
                Spacer()
                Button("Отмена") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Применить") {
                    // отмечено — включить (или обновить); снято при включённом — выключить; иначе не трогать
                    let mon: Bool? = monitor ? true : (model.monitorOn ? false : nil)
                    model.harden(selected, monitor: mon)
                    dismiss()
                }
                .keyboardShortcut(.defaultAction)
                .disabled(selected.isEmpty && !monitor && !model.monitorOn)
            }
        }
        .padding(20)
        .frame(width: 640, height: 600)
    }
}

// MARK: - Сохранить улики

struct EvidenceView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var days = 3

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Text("Сохранить улики").font(.title2.bold())
            Text("Соберёт журналы macOS, историю входов, список программ автозапуска, соединения и профили в один ZIP-архив для специалиста. Ничего не меняет на Mac.")
                .fixedSize(horizontal: false, vertical: true)
            Picker("Журналы за последние", selection: $days) {
                Text("1 день").tag(1)
                Text("3 дня").tag(3)
                Text("7 дней").tag(7)
            }
            .pickerStyle(.segmented)
            Text("Полный журнал macOS за неделю может занимать несколько гигабайт. Если не уверены — выберите 3 дня.")
                .font(.callout).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            Text("Главное: до ответа специалиста ничего не удаляйте и не выключайте Mac.")
                .font(.callout.weight(.semibold))
            HStack {
                Spacer()
                Button("Отмена") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Начать") { model.evidence(days: days); dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 520)
    }
}

// MARK: - Инструкция

struct HelpView: View {
    @Environment(\.dismiss) private var dismiss
    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            ScrollView {
                Text(HelpText.text)
                    .font(.body)
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(4)
            }
            HStack {
                Button("Открыть «Полный доступ к диску»") { UI.openSettings(UI.fullDiskAccessURL) }
                Spacer()
                Button("Закрыть") { dismiss() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 720, height: 640)
    }
}
