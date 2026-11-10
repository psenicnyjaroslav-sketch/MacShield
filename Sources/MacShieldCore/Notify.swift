import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif
#if canImport(Security)
import Security
#endif

// MARK: - Настройки уведомлений (без паролей: токен и пароль почты — в Связке ключей)

public struct MaxConfig: Codable, Sendable, Equatable {
    public var enabled = false
    public var chatId = ""
    public var userId = ""
    public var chatName = ""
    public init() {}
}
public struct MailConfig: Codable, Sendable, Equatable {
    public var enabled = false
    public var server = "smtp.yandex.ru"
    public var port = 465
    public var user = ""
    public var to = ""
    public init() {}
}
public struct NotifyConfig: Codable, Sendable, Equatable {
    public var max = MaxConfig()
    public var mail = MailConfig()
    public init() {}
    public var anyEnabled: Bool { max.enabled || mail.enabled }
    public static func load() -> NotifyConfig { JSONStore.load(NotifyConfig.self, from: Paths.notifyFile) ?? NotifyConfig() }
    public func save() throws { try JSONStore.save(self, to: Paths.notifyFile) }
}

// MARK: - Связка ключей

public enum Secrets {
    public static let service = "MacShield"
    #if canImport(Security)
    public static func set(_ account: String, _ value: String) throws {
        let base: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
        SecItemDelete(base as CFDictionary)
        if value.isEmpty { return }
        var add = base
        add[kSecValueData as String] = Data(value.utf8)
        add[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlock
        let st = SecItemAdd(add as CFDictionary, nil)
        if st != errSecSuccess { throw NSError(domain: "MacShield", code: Int(st), userInfo: [NSLocalizedDescriptionKey: "Связка ключей: ошибка \(st)"]) }
    }
    public static func get(_ account: String) -> String {
        let q: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account,
                                kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var out: CFTypeRef?
        guard SecItemCopyMatching(q as CFDictionary, &out) == errSecSuccess, let d = out as? Data else { return "" }
        return String(decoding: d, as: UTF8.self)
    }
    #else
    // на Linux (только для тестов ядра) — в памяти
    nonisolated(unsafe) static var mem: [String: String] = [:]
    public static func set(_ account: String, _ value: String) throws { mem[account] = value }
    public static func get(_ account: String) -> String { mem[account] ?? "" }
    #endif
}

// MARK: - MAX

public struct MaxChat: Sendable, Equatable, Hashable { public var chatId: String; public var userId: String; public var name: String }

public enum MaxAPI {
    public static let base = "https://platform-api.max.ru"

    static func request(_ method: String, _ path: String, token: String, body: [String: Any]? = nil) throws -> Any {
        guard let url = URL(string: base + path) else { throw err("неверный адрес") }
        var req = URLRequest(url: url, timeoutInterval: 20)
        req.httpMethod = method
        req.setValue(token, forHTTPHeaderField: "Authorization")
        if let b = body {
            req.httpBody = try JSONSerialization.data(withJSONObject: b)
            req.setValue("application/json; charset=utf-8", forHTTPHeaderField: "Content-Type")
        }
        let sem = DispatchSemaphore(value: 0)
        let box = ResponseBox()
        URLSession.shared.dataTask(with: req) { d, resp, e in
            box.data = d; box.status = (resp as? HTTPURLResponse)?.statusCode ?? 0; box.error = e
            sem.signal()
        }.resume()
        if sem.wait(timeout: .now() + 25) == .timedOut { throw err("нет ответа от MAX (проверьте интернет)") }
        if let e = box.error { throw err("нет связи с MAX: \(e.localizedDescription)") }
        let text = String(decoding: box.data ?? Data(), as: UTF8.self)
        if box.status == 401 || box.status == 403 { throw err("MAX не принял токен (код \(box.status)) — проверьте токен бота") }
        if box.status >= 400 { throw err("MAX вернул ошибку \(box.status): \(text.prefix(200))") }
        return (try? JSONSerialization.jsonObject(with: box.data ?? Data())) ?? [:]
    }
    static func err(_ s: String) -> NSError { NSError(domain: "MacShield", code: 1, userInfo: [NSLocalizedDescriptionKey: s]) }

    /// Имя бота — проверка токена.
    public static func me(token: String) throws -> String {
        let j = try request("GET", "/me", token: token) as? [String: Any] ?? [:]
        return (j["name"] as? String) ?? (j["username"] as? String) ?? "бот"
    }

    /// Чаты, из которых недавно писали боту (после /start).
    public static func findChats(token: String) throws -> [MaxChat] {
        let j = try request("GET", "/updates?limit=100&timeout=0", token: token) as? [String: Any] ?? [:]
        return parseChats(j)
    }

    public static func parseChats(_ j: [String: Any]) -> [MaxChat] {
        var res: [String: MaxChat] = [:]
        for u in (j["updates"] as? [[String: Any]]) ?? [] {
            var chat = "", user = "", name = ""
            if let m = u["message"] as? [String: Any] {
                chat = str((m["recipient"] as? [String: Any])?["chat_id"])
                let s = m["sender"] as? [String: Any] ?? [:]
                user = str(s["user_id"])
                name = (s["name"] as? String) ?? [s["first_name"] as? String, s["last_name"] as? String].compactMap { $0 }.joined(separator: " ")
            } else if u["chat_id"] != nil {
                chat = str(u["chat_id"])
                if let us = u["user"] as? [String: Any] { user = str(us["user_id"]); name = us["name"] as? String ?? "" }
            }
            if !chat.isEmpty || !user.isEmpty { res["\(chat)|\(user)"] = MaxChat(chatId: chat, userId: user, name: name) }
        }
        return Array(res.values)
    }
    static func str(_ v: Any?) -> String {
        if let s = v as? String { return s }
        if let n = v as? NSNumber { return n.stringValue }
        return ""
    }

    public static func send(_ cfg: MaxConfig, token: String, text: String) throws {
        if token.isEmpty { throw err("не задан токен бота") }
        let q: String
        if !cfg.chatId.isEmpty { q = "chat_id=\(cfg.chatId)" }
        else if !cfg.userId.isEmpty { q = "user_id=\(cfg.userId)" }
        else { throw err("не выбран чат: напишите боту /start и нажмите «Найти чат»") }
        _ = try request("POST", "/messages?\(q)", token: token, body: ["text": text])
    }
}

final class ResponseBox: @unchecked Sendable { var data: Data?; var status = 0; var error: Error? }

// MARK: - Почта (через curl из macOS — он умеет SMTP с шифрованием)

public enum Mailer {
    public static func message(from: String, to: [String], subject: String, body: String) -> String {
        let subj = "=?UTF-8?B?\(Data(subject.utf8).base64EncodedString())?="
        let b64 = Data(body.utf8).base64EncodedString(options: [.lineLength76Characters, .endLineWithCarriageReturn, .endLineWithLineFeed])
        let date: String = {
            let f = DateFormatter(); f.locale = Locale(identifier: "en_US_POSIX"); f.dateFormat = "EEE, dd MMM yyyy HH:mm:ss Z"; return f.string(from: Date())
        }()
        return ["From: MacShield <\(from)>", "To: \(to.joined(separator: ", "))", "Subject: \(subj)", "Date: \(date)",
                "MIME-Version: 1.0", "Content-Type: text/plain; charset=UTF-8", "Content-Transfer-Encoding: base64", "", b64, ""]
            .joined(separator: "\r\n")
    }

    /// Параметры curl. Пароль передаётся в файле настроек curl (права 600), а не в командной строке.
    public static func curlArgs(_ cfg: MailConfig, to: [String], configFile: String, messageFile: String) -> [String] {
        let scheme = cfg.port == 465 ? "smtps" : "smtp"
        var a = ["--silent", "--show-error", "--max-time", "40", "--url", "\(scheme)://\(cfg.server):\(cfg.port)",
                 "--config", configFile, "--mail-from", cfg.user, "--upload-file", messageFile]
        if cfg.port != 465 { a.append("--ssl-reqd") }
        for t in to { a += ["--mail-rcpt", t] }
        return a
    }

    public static func send(_ cfg: MailConfig, password: String, subject: String, body: String, runner: CommandRunner) throws {
        if cfg.server.isEmpty || cfg.user.isEmpty || password.isEmpty { throw MaxAPI.err("не заполнены сервер, логин или пароль почты") }
        let to = (cfg.to.isEmpty ? cfg.user : cfg.to).split(whereSeparator: { ",; ".contains($0) }).map(String.init)
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("MacShield-mail-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: dir) }
        let conf = dir.appendingPathComponent("curl.conf"), msg = dir.appendingPathComponent("message.eml")
        let esc = { (s: String) in s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") }
        try "user = \"\(esc(cfg.user)):\(esc(password))\"\n".write(to: conf, atomically: true, encoding: .utf8)
        try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: conf.path)
        try message(from: cfg.user, to: to, subject: subject, body: body).write(to: msg, atomically: true, encoding: .utf8)
        let r = runner.run("/usr/bin/curl", curlArgs(cfg, to: to, configFile: conf.path, messageFile: msg.path), timeout: 60)
        if !r.ok {
            let e = r.stderr.trimmingCharacters(in: .whitespacesAndNewlines)
            throw MaxAPI.err("почта не отправлена: \(e.isEmpty ? "код \(r.status)" : e). Для Яндекса и Mail.ru нужен «пароль приложения», а не обычный пароль")
        }
    }
}

// MARK: - Отправка тревоги всеми включёнными способами

public enum Notifier {
    public static let maxTokenKey = "max-token"
    public static let mailPasswordKey = "mail-password"

    @discardableResult
    public static func send(title: String, text: String, runner: CommandRunner, localBanner: Bool = true) -> [String] {
        var errors: [String] = []
        let cfg = NotifyConfig.load()
        let full = "\(title)\nКомпьютер: \(MacHost.name)\n\(text)"
        if localBanner {
            let script = "display notification \(appleScriptString(String(text.prefix(220)))) with title \"MacShield\" subtitle \(appleScriptString(title)) sound name \"Basso\""
            _ = runner.run("/usr/bin/osascript", ["-e", script], timeout: 15)
        }
        if cfg.max.enabled {
            do { try MaxAPI.send(cfg.max, token: Secrets.get(maxTokenKey), text: full) } catch { errors.append("MAX: \(error.localizedDescription)") }
        }
        if cfg.mail.enabled {
            do { try Mailer.send(cfg.mail, password: Secrets.get(mailPasswordKey), subject: "MacShield: \(title) — \(MacHost.name)", body: full, runner: runner) }
            catch { errors.append("почта: \(error.localizedDescription)") }
        }
        return errors
    }
}
