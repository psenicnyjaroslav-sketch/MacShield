import Foundation

/// Результат запуска команды.
public struct CommandResult: Sendable {
    public var status: Int32
    public var stdout: String
    public var stderr: String
    public init(status: Int32, stdout: String, stderr: String) {
        self.status = status; self.stdout = stdout; self.stderr = stderr
    }
    public var ok: Bool { status == 0 }
    /// stdout и stderr вместе — многие утилиты macOS пишут ответ в stderr (sysadminctl, codesign).
    public var all: String { stdout + (stderr.isEmpty ? "" : "\n" + stderr) }
}

/// Всё, что ядро делает с системой, идёт через этот протокол — в тестах его подменяют.
public protocol CommandRunner: AnyObject {
    /// Обычный запуск от имени пользователя.
    func run(_ path: String, _ args: [String], timeout: TimeInterval) -> CommandResult
    /// Пакет команд bash от имени администратора — один запрос пароля на весь пакет.
    func runAsAdmin(script: String, prompt: String) -> CommandResult
}

public extension CommandRunner {
    func run(_ path: String, _ args: [String] = []) -> CommandResult { run(path, args, timeout: 60) }
    /// Удобный запуск через /bin/sh -c (для конвейеров). Только для строк без пользовательского ввода.
    func sh(_ command: String, timeout: TimeInterval = 60) -> CommandResult { run("/bin/sh", ["-c", command], timeout: timeout) }
}

/// Экранирование для bash: 'строка' с заменой ' на '\''.
public func shq(_ s: String) -> String { "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'" }

/// Настоящий запуск процессов.
public final class SystemRunner: CommandRunner, @unchecked Sendable {
    public init() {}

    public func run(_ path: String, _ args: [String], timeout: TimeInterval) -> CommandResult {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        var env = ProcessInfo.processInfo.environment
        env["LC_ALL"] = "en_US.UTF-8"      // ответы утилит — по-английски, их удобно разбирать
        env["LANG"] = "en_US.UTF-8"
        p.environment = env
        let outPipe = Pipe(), errPipe = Pipe()
        p.standardOutput = outPipe
        p.standardError = errPipe
        p.standardInput = FileHandle.nullDevice
        // читаем асинхронно, чтобы большой вывод не заблокировал процесс
        let outBuf = DataBox(), errBuf = DataBox()
        outPipe.fileHandleForReading.readabilityHandler = { h in outBuf.append(h.availableData) }
        errPipe.fileHandleForReading.readabilityHandler = { h in errBuf.append(h.availableData) }
        do { try p.run() } catch {
            outPipe.fileHandleForReading.readabilityHandler = nil
            errPipe.fileHandleForReading.readabilityHandler = nil
            return CommandResult(status: -1, stdout: "", stderr: "не удалось запустить \(path): \(error.localizedDescription)")
        }
        let deadline = Date().addingTimeInterval(timeout)
        while p.isRunning && Date() < deadline { usleep(20_000) }
        var timedOut = false
        if p.isRunning { p.terminate(); timedOut = true; usleep(200_000) }
        p.waitUntilExit()
        outPipe.fileHandleForReading.readabilityHandler = nil
        errPipe.fileHandleForReading.readabilityHandler = nil
        outBuf.append(outPipe.fileHandleForReading.readDataToEndOfFile())
        errBuf.append(errPipe.fileHandleForReading.readDataToEndOfFile())
        var err = errBuf.string
        if timedOut { err += "\nпревышено время ожидания (\(Int(timeout)) с)" }
        return CommandResult(status: timedOut ? -2 : p.terminationStatus, stdout: outBuf.string, stderr: err)
    }

    /// Пакет команд от имени администратора через стандартное окно macOS с паролем.
    /// Скрипт пишется во временную папку пользователя (доступна только ему) и удаляется после запуска.
    public func runAsAdmin(script: String, prompt: String) -> CommandResult {
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("MacShield-\(UUID().uuidString)", isDirectory: true)
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        } catch {
            return CommandResult(status: -1, stdout: "", stderr: "не удалось создать временную папку: \(error.localizedDescription)")
        }
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("task.sh")
        let body = "#!/bin/bash\nexport LC_ALL=en_US.UTF-8 LANG=en_US.UTF-8\nexport PATH=/usr/bin:/bin:/usr/sbin:/sbin\n" + script + "\n"
        do {
            try body.write(to: file, atomically: true, encoding: .utf8)
            try FileManager.default.setAttributes([.posixPermissions: 0o700], ofItemAtPath: file.path)
        } catch {
            return CommandResult(status: -1, stdout: "", stderr: "не удалось записать сценарий: \(error.localizedDescription)")
        }
        let shellCmd = "/bin/bash " + shq(file.path) + " 2>&1"
        let apple = "do shell script \(appleScriptString(shellCmd)) with prompt \(appleScriptString(prompt)) with administrator privileges"
        let r = run("/usr/bin/osascript", ["-e", apple], timeout: 3600)
        if r.status != 0 && r.stderr.contains("-128") {
            return CommandResult(status: 128, stdout: r.stdout, stderr: "отменено: пароль администратора не введён")
        }
        // do shell script возвращает вывод с \r вместо \n
        return CommandResult(status: r.status, stdout: r.stdout.replacingOccurrences(of: "\r", with: "\n"), stderr: r.stderr)
    }
}

/// Строка AppleScript в кавычках.
public func appleScriptString(_ s: String) -> String {
    "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
}

final class DataBox: @unchecked Sendable {
    private var data = Data()
    private let lock = NSLock()
    func append(_ d: Data) { lock.lock(); data.append(d); lock.unlock() }
    var string: String { lock.lock(); defer { lock.unlock() }; return String(decoding: data, as: UTF8.self) }
}
