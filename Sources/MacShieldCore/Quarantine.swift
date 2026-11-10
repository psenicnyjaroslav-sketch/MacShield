import Foundation

// MARK: - Разрешения macOS (TCC): кто может видеть экран и управлять Mac

public struct TCCGrant: Sendable, Equatable, Hashable {
    public var client: String     // bundle id или путь
    public var service: String
    public var serviceName: String {
        switch service {
        case "kTCCServiceScreenCapture": return "запись экрана"
        case "kTCCServiceAccessibility": return "управление Mac (Универсальный доступ)"
        case "kTCCServiceListenEvent": return "чтение нажатий клавиш"
        case "kTCCServicePostEvent": return "нажатие клавиш и мыши за вас"
        case "kTCCServiceSystemPolicyAllFiles": return "полный доступ к диску"
        default: return service
        }
    }
}

public enum TCC {
    public static let services = ["kTCCServiceScreenCapture", "kTCCServiceAccessibility", "kTCCServiceListenEvent",
                                  "kTCCServicePostEvent", "kTCCServiceSystemPolicyAllFiles"]
    public static var systemDB: String { "/Library/Application Support/com.apple.TCC/TCC.db" }
    public static var userDB: String { Paths.home.appendingPathComponent("Library/Application Support/com.apple.TCC/TCC.db").path }

    /// Читает разрешённые (auth_value = 2) записи. nil — база недоступна (нужен «Полный доступ к диску»).
    public static func read(_ r: CommandRunner) -> [TCCGrant]? {
        let list = services.map { "'\($0)'" }.joined(separator: ",")
        let q = "SELECT client, service FROM access WHERE auth_value = 2 AND service IN (\(list));"
        var res: [TCCGrant] = []
        var anyOK = false
        for db in [systemDB, userDB] {
            let out = r.run("/usr/bin/sqlite3", ["-readonly", "-separator", "|", db, q], timeout: 20)
            guard out.ok else { continue }
            anyOK = true
            res += parse(out.stdout)
        }
        return anyOK ? Array(Set(res)).sorted { $0.client < $1.client } : nil
    }

    public static func parse(_ s: String) -> [TCCGrant] {
        s.split(whereSeparator: \.isNewline).compactMap { line in
            let p = line.split(separator: "|", maxSplits: 1).map(String.init)
            return p.count == 2 ? TCCGrant(client: p[0], service: p[1]) : nil
        }
    }

    public static func isApple(_ client: String) -> Bool {
        client.hasPrefix("com.apple.") || Signatures.isSystemPath(client)
    }
}

// MARK: - Карантин

public struct QuarantineEntry: Codable, Sendable, Identifiable, Equatable {
    public var id: String
    public var original: String        // где лежал файл
    public var stored: String          // где лежит сейчас (в папке карантина)
    public var kind: String            // plist | file | app
    public var domain: String?         // для plist: system | gui/<uid>
    public var date: Date
    public var note: String
}

public enum Quarantine {
    public static func loadManifest() -> [QuarantineEntry] {
        guard let d = FileManager.default.contents(atPath: Paths.quarantineManifest) else { return [] }
        let dec = JSONDecoder(); dec.dateDecodingStrategy = .iso8601
        return (try? dec.decode([QuarantineEntry].self, from: d)) ?? []
    }

    static func encode(_ m: [QuarantineEntry]) -> String {
        let e = JSONEncoder(); e.outputFormatting = [.prettyPrinted, .sortedKeys]; e.dateEncodingStrategy = .iso8601
        return String(decoding: (try? e.encode(m)) ?? Data("[]".utf8), as: UTF8.self)
    }

    /// Домен launchd для plist: службы — system, агенты — gui/<uid> текущего пользователя.
    public static func domain(forPlist p: String) -> String {
        p.hasPrefix("/Library/LaunchDaemons/") ? "system" : "gui/\(MacHost.uid)"
    }

    /// Сценарий: остановить процессы, выгрузить автозапуск, переместить файлы в карантин, дописать журнал.
    public static func plan(for findings: [Finding], existing: [QuarantineEntry], now: Date = Date()) -> (script: String, manifest: [QuarantineEntry]) {
        var sh = ["set +e", "Q=\(shq(Paths.quarantine))", "M=\(shq(Paths.quarantineManifest))",
                  "mkdir -p \"$Q\"", "chown root:wheel \"$Q\" \"$(dirname \"$Q\")\"", "chmod 755 \"$(dirname \"$Q\")\"",
                  // папка карантина закрыта для всех, кроме root: из неё ничего не запустить и не подменить
                  "chmod 700 \"$Q\""]
        var m = existing
        var seen = Set(existing.map(\.original))
        let stamp = Paths.stamp(now)
        for f in findings {
            sh.append("echo '=== \(f.target.replacingOccurrences(of: "'", with: ""))'")
            for pid in f.pids where pid > 1 {
                sh.append("kill -9 \(pid) 2>/dev/null && echo 'OK: остановлен процесс \(pid)'")
            }
            for p in f.launchPlists {
                let dom = domain(forPlist: p)
                sh.append("launchctl bootout \(dom) \(shq(p)) 2>/dev/null; echo 'OK: автозапуск выгружен: \((p as NSString).lastPathComponent.replacingOccurrences(of: "'", with: ""))'")
            }
            for p in f.launchPlists + f.quarantinePaths where !seen.contains(p) {
                seen.insert(p)
                let id = UUID().uuidString
                let stored = "\(Paths.quarantine)/\(stamp)_\(id.prefix(8))_\((p as NSString).lastPathComponent).quar"
                let kind = p.hasSuffix(".plist") ? "plist" : (p.hasSuffix(".app") ? "app" : "file")
                sh.append("if [ -e \(shq(p)) ]; then mv \(shq(p)) \(shq(stored)) && echo 'OK: в карантине: \(p.replacingOccurrences(of: "'", with: ""))'; fi")
                m.append(QuarantineEntry(id: id, original: p, stored: stored, kind: kind,
                                         domain: kind == "plist" ? domain(forPlist: p) : nil, date: now, note: f.target))
            }
        }
        sh += manifestWrite(m)
        return (sh.joined(separator: "\n"), m)
    }

    /// Запись журнала: из временного файла пользователя не берём — содержимое передаётся прямо в сценарии.
    static func manifestWrite(_ m: [QuarantineEntry]) -> [String] {
        let json = encode(m)
        let marker = "MACSHIELD_MANIFEST_\(UUID().uuidString.prefix(8))"
        return ["cat > \"$M.tmp\" <<'\(marker)'", json, marker,
                "mv \"$M.tmp\" \"$M\"", "chown root:wheel \"$M\"", "chmod 644 \"$M\""]
    }

    /// Сценарий возврата: файлы — на место, автозапуск — загрузить обратно.
    public static func restorePlan(_ entries: [QuarantineEntry], all: [QuarantineEntry]) -> (script: String, manifest: [QuarantineEntry]) {
        var sh = ["set +e", "Q=\(shq(Paths.quarantine))", "M=\(shq(Paths.quarantineManifest))"]
        let ids = Set(entries.map(\.id))
        for e in entries {
            // возвращаем только то, что действительно лежит в папке карантина
            guard e.stored.hasPrefix(Paths.quarantine + "/"), !e.stored.contains("/../") else { continue }
            sh.append("if [ -e \(shq(e.original)) ]; then echo 'ВНИМАНИЕ: на месте уже есть файл, не трогаю: \(e.original.replacingOccurrences(of: "'", with: ""))'; " +
                      "elif [ -e \(shq(e.stored)) ]; then mkdir -p \(shq((e.original as NSString).deletingLastPathComponent)); mv \(shq(e.stored)) \(shq(e.original)); echo 'OK: возвращено: \(e.original.replacingOccurrences(of: "'", with: ""))'; " +
                      "else echo 'ВНИМАНИЕ: в карантине не найдено: \(e.original.replacingOccurrences(of: "'", with: ""))'; fi")
            if e.kind == "plist", let dom = e.domain {
                sh.append("chmod 644 \(shq(e.original)) 2>/dev/null; launchctl bootstrap \(dom) \(shq(e.original)) 2>/dev/null && echo 'OK: автозапуск снова загружен'")
            }
        }
        let rest = all.filter { !ids.contains($0.id) }
        sh += manifestWrite(rest)
        return (sh.joined(separator: "\n"), rest)
    }
}
