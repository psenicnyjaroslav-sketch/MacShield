import SwiftUI
import AppKit
import MacShieldCore

// MARK: - Запретить удалённый доступ

struct RemoteAccessView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var tools: [Finding] = []
    @State private var checked: Set<String> = []
    @State private var loading = true
    @State private var alsoBuiltIn = true
    @State private var confirm = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Запретить удалённый доступ").font(.title2.bold())
            Text("Программы, через которые можно видеть экран и управлять Mac. Отметьте те, что вы не ставили или больше не используете: MacShield остановит их, выключит автозапуск и уберёт в карантин (обратимо).")
                .foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
            Group {
                if loading {
                    HStack { ProgressView().controlSize(.small); Text("Ищу программы удалённого доступа…") }
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else if tools.isEmpty {
                    Label("Программы удалённого доступа не найдены", systemImage: "checkmark.circle.fill")
                        .foregroundColor(Color(nsColor: .systemGreen))
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    List(tools) { t in
                        HStack(alignment: .top, spacing: 10) {
                            Toggle("", isOn: Binding(get: { checked.contains(t.id) },
                                                     set: { if $0 { checked.insert(t.id) } else { checked.remove(t.id) } }))
                                .labelsHidden().toggleStyle(.checkbox)
                            VStack(alignment: .leading, spacing: 3) {
                                HStack {
                                    Text(t.target).font(.headline)
                                    if !t.pids.isEmpty { Text("работает сейчас").font(.caption.bold()).foregroundColor(Color(nsColor: .systemRed)) }
                                }
                                ForEach(t.details.sorted(by: { $0.key < $1.key }), id: \.key) { pair in
                                    Text("\(pair.key): \(pair.value.replacingOccurrences(of: "\n", with: ", "))").font(.callout).foregroundColor(.secondary)
                                        .lineLimit(2).truncationMode(.middle)
                                }
                            }
                            Spacer()
                            if let p = t.path { Button("Показать в Finder") { UI.reveal(p) } }
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            .frame(minHeight: 240)
            Toggle("Также выключить встроенные: вход по SSH, общий экран, Apple Remote Desktop", isOn: $alsoBuiltIn)
                .toggleStyle(.checkbox)
            HStack {
                Button("Обновить") { load() }.disabled(loading)
                Spacer()
                Button("Отмена") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Запретить выбранное…") { confirm = true }
                    .keyboardShortcut(.defaultAction)
                    .disabled(checked.isEmpty && !alsoBuiltIn)
            }
        }
        .padding(20)
        .frame(width: 720, height: 560)
        .onAppear(perform: load)
        .alert("Запретить удалённый доступ?", isPresented: $confirm) {
            Button("Запретить", role: .destructive) { apply() }
            Button("Отмена", role: .cancel) {}
        } message: {
            let names = tools.filter { checked.contains($0.id) }.map(\.target).joined(separator: ", ")
            Text((names.isEmpty ? "" : "В карантин: \(names).\n") + (alsoBuiltIn ? "Встроенный удалённый доступ macOS будет выключен.\n" : "") + "macOS спросит пароль. Всё можно вернуть.")
        }
    }

    private func load() {
        loading = true
        let r = model.runner
        DispatchQueue.global(qos: .userInitiated).async {
            let found = Hunter(runner: r).scoreTools(RemoteToolsScanner(runner: r).scan(permissions: TCC.read(r)))
            DispatchQueue.main.async {
                tools = found
                checked = Set(found.filter { !$0.pids.isEmpty }.map(\.id))
                loading = false
            }
        }
    }

    private func apply() {
        let sel = tools.filter { checked.contains($0.id) }
        let builtIn = alsoBuiltIn
        dismiss()
        model.perform("Запрет удалённого доступа", save: "Удалённый доступ") { rep, r in
            if builtIn { Hardener(runner: r, openURL: { _ in }).run(steps: [2], rep) }
            if !sel.isEmpty {
                rep.head("Программы удалённого доступа")
                model.quarantine(sel, rep: rep, runner: r)
            }
        }
    }
}

// MARK: - Уведомления

struct NotifyView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var cfg = NotifyConfig.load()
    @State private var token = Secrets.get(Notifier.maxTokenKey)
    @State private var mailPass = Secrets.get(Notifier.mailPasswordKey)
    @State private var chats: [MaxChat] = []
    @State private var status = ""
    @State private var statusLevel: Level = .info
    @State private var working = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Уведомления").font(.title2.bold())
            Text("Куда присылать тревоги фонового слежения. Токен и пароль хранятся в Связке ключей macOS.")
                .foregroundColor(.secondary)
            Form {
                Section {
                    Toggle("Присылать в MAX", isOn: $cfg.max.enabled)
                    SecureField("Токен бота", text: $token)
                    Text("Бота создают организации и ИП на платформе MAX для бизнеса (после верификации; физлицам пока недоступно): создайте бота и скопируйте токен. Затем в приложении MAX напишите своему боту /start и нажмите «Найти чат». Если бота нет — используйте почту.")
                        .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                    HStack {
                        Button("Проверить бота") { check() }
                        Button("Найти чат") { findChats() }
                        Button("Отправить пробное") { testMax() }
                    }
                    .disabled(token.isEmpty || working)
                    if !chats.isEmpty {
                        Picker("Чат", selection: Binding(get: { cfg.max.chatId + "|" + cfg.max.userId },
                                                         set: { v in
                                                             if let c = chats.first(where: { $0.chatId + "|" + $0.userId == v }) {
                                                                 cfg.max.chatId = c.chatId; cfg.max.userId = c.userId; cfg.max.chatName = c.name
                                                             }
                                                         })) {
                            ForEach(chats, id: \.self) { c in
                                Text(c.name.isEmpty ? "чат \(c.chatId)" : c.name).tag(c.chatId + "|" + c.userId)
                            }
                        }
                    } else if !cfg.max.chatName.isEmpty || !cfg.max.chatId.isEmpty {
                        Text("Чат: \(cfg.max.chatName.isEmpty ? cfg.max.chatId : cfg.max.chatName)").font(.callout)
                    }
                } header: { Text("MAX").font(.headline) }

                Section {
                    Toggle("Присылать на почту", isOn: $cfg.mail.enabled)
                    TextField("Сервер SMTP", text: $cfg.mail.server)
                    Picker("Порт", selection: $cfg.mail.port) {
                        Text("465 (SSL)").tag(465)
                        Text("587 (STARTTLS)").tag(587)
                    }
                    .pickerStyle(.segmented)
                    TextField("Логин (адрес почты)", text: $cfg.mail.user)
                    SecureField("Пароль приложения", text: $mailPass)
                    TextField("Кому (если пусто — себе)", text: $cfg.mail.to)
                    Text("Яндекс: smtp.yandex.ru, Mail.ru: smtp.mail.ru, Gmail: smtp.gmail.com. Нужен «пароль приложения» из настроек безопасности почты, обычный пароль не подойдёт.")
                        .font(.caption).foregroundColor(.secondary).fixedSize(horizontal: false, vertical: true)
                    Button("Отправить пробное письмо") { testMail() }.disabled(cfg.mail.user.isEmpty || mailPass.isEmpty || working)
                } header: { Text("Почта").font(.headline) }
            }
            .formStyle(.grouped)
            if !status.isEmpty {
                Text(status).foregroundColor(UI.color(statusLevel)).fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if working { ProgressView().controlSize(.small) }
                Spacer()
                Button("Отмена") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Сохранить") { save() }.keyboardShortcut(.defaultAction)
            }
        }
        .padding(20)
        .frame(width: 640, height: 720)
    }

    private func runTask(_ work: @escaping () throws -> String) {
        working = true; status = ""
        DispatchQueue.global(qos: .userInitiated).async {
            let res: (String, Level)
            do { res = (try work(), .ok) } catch { res = (error.localizedDescription, .bad) }
            DispatchQueue.main.async { status = res.0; statusLevel = res.1; working = false }
        }
    }

    private func check() {
        let t = token
        runTask { "Бот найден: \(try MaxAPI.me(token: t))" }
    }
    private func findChats() {
        let t = token
        working = true; status = ""
        DispatchQueue.global(qos: .userInitiated).async {
            do {
                let found = try MaxAPI.findChats(token: t)
                DispatchQueue.main.async {
                    chats = found
                    if let c = found.first, cfg.max.chatId.isEmpty && cfg.max.userId.isEmpty {
                        cfg.max.chatId = c.chatId; cfg.max.userId = c.userId; cfg.max.chatName = c.name
                    }
                    status = found.isEmpty ? "Чатов нет: напишите боту /start в MAX и нажмите «Найти чат» ещё раз." : "Найдено чатов: \(found.count). Выберите свой и нажмите «Отправить пробное»."
                    statusLevel = found.isEmpty ? .warn : .ok
                    working = false
                }
            } catch {
                DispatchQueue.main.async { status = error.localizedDescription; statusLevel = .bad; working = false }
            }
        }
    }
    private func testMax() {
        let c = cfg.max, t = token
        runTask {
            try MaxAPI.send(c, token: t, text: "✅ MacShield: проверка уведомлений\nКомпьютер: \(MacHost.name)\nЕсли вы видите это сообщение — тревоги будут приходить сюда.")
            return "Пробное сообщение отправлено в MAX"
        }
    }
    private func testMail() {
        let m = cfg.mail, p = mailPass, r = model.runner
        runTask {
            try Mailer.send(m, password: p, subject: "MacShield: проверка уведомлений — \(MacHost.name)",
                            body: "Если вы видите это письмо — тревоги MacShield будут приходить сюда.", runner: r)
            return "Пробное письмо отправлено"
        }
    }
    private func save() {
        do {
            try Secrets.set(Notifier.maxTokenKey, token)
            try Secrets.set(Notifier.mailPasswordKey, mailPass)
            try cfg.save()
            model.refreshStatus()
            if cfg.anyEnabled && !model.monitorOn {
                model.note("Уведомления сохранены. Включите фоновое слежение: «Включить защиту…» → шаг 7.", .warn)
            } else { model.note("Уведомления сохранены", .ok) }
            dismiss()
        } catch {
            status = "Не удалось сохранить: \(error.localizedDescription)"; statusLevel = .bad
        }
    }
}

// MARK: - Вернуть из карантина

struct QuarantineView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var entries: [QuarantineEntry] = Quarantine.loadManifest()
    @State private var checked: Set<String> = []
    @State private var confirm = false

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Вернуть из карантина").font(.title2.bold())
            if entries.isEmpty {
                Text("Карантин пуст.").foregroundColor(.secondary).frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                Table(entries) {
                    TableColumn("") { e in
                        Toggle("", isOn: Binding(get: { checked.contains(e.id) },
                                                 set: { if $0 { checked.insert(e.id) } else { checked.remove(e.id) } }))
                            .labelsHidden()
                    }
                    .width(26)
                    TableColumn("Дата") { e in Text(Paths.humanDate(e.date)) }.width(120)
                    TableColumn("Что") { e in Text(e.note) }.width(min: 120, ideal: 180)
                    TableColumn("Где лежал") { e in Text(e.original).lineLimit(1).truncationMode(.middle).help(e.original) }
                }
            }
            HStack {
                Button("Отметить всё") { checked = Set(entries.map(\.id)) }.disabled(entries.isEmpty)
                Spacer()
                Button("Закрыть") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Вернуть выбранное…") { confirm = true }.keyboardShortcut(.defaultAction).disabled(checked.isEmpty)
            }
        }
        .padding(20)
        .frame(width: 820, height: 480)
        .alert("Вернуть на место: \(checked.count)?", isPresented: $confirm) {
            Button("Вернуть") { restore() }
            Button("Отмена", role: .cancel) {}
        } message: {
            Text("Файлы вернутся туда, где лежали, автозапуск снова включится. Возвращайте только то, в чём уверены. macOS спросит пароль.")
        }
    }

    private func restore() {
        let sel = entries.filter { checked.contains($0.id) }
        let all = entries
        dismiss()
        model.perform("Возврат из карантина", save: "Возврат из карантина") { rep, r in
            rep.head("Возврат из карантина")
            let (script, _) = Quarantine.restorePlan(sel, all: all)
            let res = r.runAsAdmin(script: script, prompt: "MacShield возвращает файлы из карантина.")
            if res.status == 128 { rep.say("Отменено: пароль не введён.", .warn); return }
            Hardener.relay(res, rep)
        }
    }
}
