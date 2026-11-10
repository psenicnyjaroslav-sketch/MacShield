import SwiftUI
import AppKit
import MacShieldCore

/// Точка входа: `MacShield --monitor` — одна фоновая проверка без окна (её запускает LaunchAgent раз в минуту).
@main
enum Entry {
    static func main() {
        let args = CommandLine.arguments
        if args.contains("--monitor") {
            Monitor(runner: SystemRunner()).runOnce()
            exit(0)
        }
        if CLI.wants(args) { exit(CLI.run(args)) }
        MacShieldApp.main()
    }
}

struct MacShieldApp: App {
    @StateObject private var model = AppModel()

    var body: some Scene {
        WindowGroup("MacShield — защита Mac") {
            MainView()
                .environmentObject(model)
                .frame(minWidth: 1000, minHeight: 660)
        }
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandGroup(replacing: .help) {
                Button("Инструкция MacShield") { model.sheet = .help }
                    .keyboardShortcut("?", modifiers: [.command])
            }
        }
    }
}

// MARK: - Общие помощники интерфейса

enum UI {
    static func color(_ l: Level) -> Color {
        switch l {
        case .ok: return Color(nsColor: .systemGreen)
        case .warn: return Color(nsColor: .systemOrange)
        case .bad: return Color(nsColor: .systemRed)
        case .head: return Color(nsColor: .systemBlue)
        case .info: return Color.primary
        }
    }
    static func color(_ s: Severity) -> Color {
        switch s {
        case .high: return Color(nsColor: .systemRed)
        case .medium: return Color(nsColor: .systemOrange)
        case .low: return Color.secondary
        }
    }

    /// Показать файл в Finder (выделенным); если файла уже нет — открыть его папку.
    @discardableResult
    static func reveal(_ path: String) -> Bool {
        let fm = FileManager.default
        if fm.fileExists(atPath: path) {
            NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
            return true
        }
        let dir = (path as NSString).deletingLastPathComponent
        var isDir: ObjCBool = false
        if !dir.isEmpty, fm.fileExists(atPath: dir, isDirectory: &isDir), isDir.boolValue {
            NSWorkspace.shared.open(URL(fileURLWithPath: dir))
            return true
        }
        return false
    }

    static func openSettings(_ url: String) {
        if let u = URL(string: url) { NSWorkspace.shared.open(u) }
    }

    static func copy(_ s: String) {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(s, forType: .string)
    }

    static let fullDiskAccessURL = "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles"
}

/// Журнал строк отчёта с прокруткой к последней строке.
struct LogView: View {
    let lines: [ReportLine]
    var body: some View {
        ScrollViewReader { proxy in
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 2) {
                    ForEach(lines) { l in
                        Text(l.level == .head ? "=== \(l.text) ===" : "\(l.level.prefix) \(l.text)")
                            .font(.system(size: 12.5, weight: l.level == .head ? .semibold : .regular, design: .monospaced))
                            .foregroundColor(UI.color(l.level))
                            .padding(.top, l.level == .head ? 8 : 0)
                            .frame(maxWidth: .infinity, alignment: .leading)
                            .id(l.id)
                    }
                }
                .textSelection(.enabled)
                .padding(10)
            }
            .background(Color(nsColor: .textBackgroundColor))
            .onChange(of: lines.count) { _ in
                if let last = lines.last?.id { proxy.scrollTo(last, anchor: .bottom) }
            }
        }
    }
}
