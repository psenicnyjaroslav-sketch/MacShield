import Foundation

/// «Сохранить улики»: всё, что нужно сисадмину, в одну папку и ZIP-архив.
public final class EvidenceCollector {
    let r: CommandRunner
    public init(runner: CommandRunner) { r = runner }

    public func plan(dir: String, days: Int) -> String {
        let home = Paths.home.path
        let uid = MacHost.uid
        let pred = "process == \"sshd\" OR process == \"sshd-session\" OR process == \"screensharingd\" OR process == \"ARDAgent\" OR process == \"sudo\" OR process == \"loginwindow\" OR process == \"authd\" OR process == \"su\""
        return """
        set +e
        D=\(shq(dir))
        mkdir -p "$D/autostart" "$D/cron"
        step() { echo "OK: $1"; }
        warn() { echo "ВНИМАНИЕ: $1"; }
        echo '=== Журналы macOS за \(days) дн.'
        if log collect --last \(days)d --output "$D/system_logs.logarchive" >/dev/null 2>"$D/log_collect_errors.txt"; then step 'полный журнал macOS: system_logs.logarchive'; else warn 'полный журнал не сохранён (см. log_collect_errors.txt)'; fi
        log show --last \(days)d --style syslog --info --predicate \(shq(pred)) > "$D/входы_и_удалённый_доступ.txt" 2>&1 && step 'входы, SSH, общий экран, sudo: входы_и_удалённый_доступ.txt'
        last -500 > "$D/история_входов.txt" 2>&1 && step 'история входов: история_входов.txt'
        echo '=== Что работает сейчас'
        ps auxww > "$D/процессы.txt" 2>&1 && step 'процессы: процессы.txt'
        lsof +c 0 -nP -i > "$D/сеть_соединения.txt" 2>&1 && step 'сетевые соединения всех программ: сеть_соединения.txt'
        netstat -anv > "$D/сеть_netstat.txt" 2>&1
        launchctl list > "$D/launchctl_list.txt" 2>&1
        launchctl print-disabled system > "$D/launchd_disabled.txt" 2>&1
        echo '=== Автозапуск и настройки'
        sfltool dumpbtm > "$D/объекты_входа_и_фоновые_задачи.txt" 2>&1 && step 'объекты входа и фоновые задачи'
        cp -p /Library/LaunchAgents/*.plist "$D/autostart/" 2>/dev/null
        cp -p /Library/LaunchDaemons/*.plist "$D/autostart/" 2>/dev/null
        mkdir -p "$D/autostart/user"; cp -p \(shq(home))/Library/LaunchAgents/*.plist "$D/autostart/user/" 2>/dev/null
        ls -la /Library/LaunchAgents /Library/LaunchDaemons \(shq(home))/Library/LaunchAgents > "$D/autostart/список.txt" 2>&1
        step 'файлы автозапуска: папка autostart'
        cp -p /usr/lib/cron/tabs/* "$D/cron/" 2>/dev/null; ls -la /usr/lib/cron/tabs > "$D/cron/список.txt" 2>&1
        profiles show -all > "$D/профили.txt" 2>&1; profiles status -type enrollment >> "$D/профили.txt" 2>&1
        systemextensionsctl list > "$D/системные_расширения.txt" 2>&1
        kmutil showloaded --list-only > "$D/расширения_ядра.txt" 2>&1
        dscl . -list /Users UniqueID > "$D/пользователи.txt" 2>&1; dscl . -read /Groups/admin GroupMembership >> "$D/пользователи.txt" 2>&1
        cat /etc/hosts > "$D/hosts.txt" 2>&1
        ls -la /etc/sudoers.d > "$D/sudoers_d.txt" 2>&1
        cp -p /var/log/install.log "$D/install.log" 2>/dev/null
        ls -la /Library/Logs/DiagnosticReports \(shq(home))/Library/Logs/DiagnosticReports > "$D/отчёты_о_сбоях_список.txt" 2>&1
        { sw_vers; echo; system_profiler SPSoftwareDataType SPHardwareDataType; } > "$D/система.txt" 2>&1
        step 'профили, расширения, пользователи, сведения о системе'
        chown -R \(uid) "$D"
        echo '=== Архив'
        cd "$(dirname "$D")" && ditto -c -k --keepParent "$(basename "$D")" "$D.zip" && chown \(uid) "$D.zip" && step "архив: $(basename "$D").zip"
        echo "@@ZIP $D.zip"
        """
    }

    /// Возвращает путь к архиву (или к папке, если архив не создан).
    public func run(days: Int, _ rep: Reporter) -> URL? {
        rep.head("Сохранение улик")
        rep.say("Ничего не удаляйте и не меняйте, пока улики не у сисадмина. Сбор займёт 1–5 минут.", .info)
        let dir = Paths.evidence.appendingPathComponent("\(MacHost.name)_\(Paths.stamp())", isDirectory: true)
        do { try Paths.ensure(dir) } catch {
            rep.say("Не удалось создать папку: \(error.localizedDescription)", .bad); return nil
        }
        // журналы MacShield копируем от имени пользователя — до архивации
        for f in [Paths.monitorLog, Paths.monitorState, Paths.backupFile] where FileManager.default.fileExists(atPath: f.path) {
            try? FileManager.default.copyItem(at: f, to: dir.appendingPathComponent("macshield_" + f.lastPathComponent))
        }
        rep.say("macOS попросит пароль администратора — без него системные журналы не прочитать.", .info)
        let res = r.runAsAdmin(script: plan(dir: dir.path, days: days), prompt: "MacShield сохраняет журналы для сисадмина.")
        if res.status == 128 { rep.say("Отменено: пароль не введён. Сохранено только то, что доступно без пароля.", .warn); return dir }
        var zip: URL? = nil
        for raw in res.all.split(whereSeparator: \.isNewline) where raw.hasPrefix("@@ZIP ") {
            zip = URL(fileURLWithPath: String(raw.dropFirst(6)))
        }
        Hardener.relay(CommandResult(status: res.status, stdout: res.stdout.split(separator: "\n").filter { !$0.hasPrefix("@@") }.joined(separator: "\n"), stderr: res.stderr), rep)
        let out = (zip.flatMap { FileManager.default.fileExists(atPath: $0.path) ? $0 : nil }) ?? dir
        rep.head("Что дальше")
        rep.say("Улики сохранены: \(out.path)", .ok)
        rep.say("Отправьте архив сисадмину: почтой, ссылкой через облако (если большой) или на флешке.", .info)
        rep.say("До ответа сисадмина ничего не удаляйте, не входите в банк и почту с этого Mac.", .info)
        return out
    }
}
