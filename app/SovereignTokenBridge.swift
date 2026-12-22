import SwiftUI
import AppKit
import CryptoKit
import ServiceManagement

private let officialDownload = URL(string: "https://mtokens.in/download/upmac.zip")!
private let officialPage = URL(string: "https://mtokens.in/download.php")!
private let driverSHA = "e97c0e6edaa0df1e9fe3414a93bdc70c106a5afd917f5d3fc6d279bca35bc1a9"

struct RunResult {
    var code: Int32
    var output: String
}
func runTool(_ url: URL, _ args: [String]) async -> RunResult {
    await Task.detached(priority: .utility) {
        let p = Process(), pipe = Pipe()
        p.executableURL = url
        p.arguments = args
        p.standardOutput = pipe
        p.standardError = pipe
        do {
            try p.run()
            let data = pipe.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            return RunResult(code: p.terminationStatus,
                             output: String(decoding: data, as: UTF8.self))
        } catch {
            return RunResult(code: -1, output: error.localizedDescription)
        }
    }.value
}

@MainActor final class BridgeModel: ObservableObject {
    static let shared = BridgeModel()
    @Published var driverReady = false
    @Published var rosettaReady = false
    @Published var readers: Int? = nil
    @Published var bridgeReady = false
    @Published var clientActive = false
    @Published var running = false
    @Published var working = false
    @Published var certificateCount: Int? = nil
    @Published var message = "Checking your Mac…"
    @Published var loginEnabled = false
    private var service: Process?
    private var servicePipe: Pipe?
    private var polling = false
    private var lineBuffer = ""
    private var refreshTimer: Timer?
    private var started = false
    var appURL: URL { Bundle.main.bundleURL }
    var workerApp: URL { appURL.appendingPathComponent("Contents/Helpers/TokenWorker.app") }
    var worker: URL { workerApp.appendingPathComponent("Contents/MacOS/TokenWorker") }
    var module: URL { appURL.appendingPathComponent("Contents/Frameworks/libSovereignTokenPKCS11.dylib") }
    var probe: URL { appURL.appendingPathComponent("Contents/MacOS/TokenProbe") }
    var driver: URL {
        FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("Sovereign Token Bridge", isDirectory: true)
            .appendingPathComponent("libcryptoid_pkcs11.dylib")
    }
    var installed: Bool {
        appURL.path == "/Applications/Sovereign Token Bridge.app"
            || appURL.path.hasPrefix(FileManager.default.homeDirectoryForCurrentUser.path + "/Applications/")
    }
    var status: String {
        if running && !bridgeReady { return "Starting" }
        if clientActive { return "Client connected" }
        if bridgeReady { return "Ready" }
        return "Stopped"
    }

    func initialize() async {
        guard !started else { return }
        started = true
        loginEnabled = SMAppService.mainApp.status == .enabled
        await inspect()
        if driverReady && rosettaReady && installed { start() }
        if !installed {
            message = "Move the app to Applications before connecting Acrobat."
        } else if !rosettaReady {
            message = "Rosetta is required by the original Intel vendor library. Use Set up Rosetta."
        } else if !driverReady {
            message = "Download the compatible vendor library to finish setup."
        }
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 3, repeats: true) { _ in
            Task { @MainActor in await self.refreshReaders() }
        }
    }

    func inspect() async {
        let check = await runTool(worker, ["--rosetta-probe"])
        rosettaReady = check.code == 0 && check.output.contains("ROSETTA OK")
        if let values = try? driver.resourceValues(forKeys: [.fileSizeKey]),
           let size = values.fileSize, size <= 4 * 1024 * 1024,
           let data = try? Data(contentsOf: driver) {
            driverReady = SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() == driverSHA
        } else {
            driverReady = false
        }
        await refreshReaders()
    }

    func refreshReaders() async {
        guard !polling else { return }
        polling = true
        let result = await runTool(probe, ["--readers"])
        polling = false
        let previous = readers
        readers = result.code == 0 ? Int(result.output.trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: "READERS ", with: "")) : nil
        if previous != readers { certificateCount = nil }
    }

    func setupRosetta() {
        let cfg = NSWorkspace.OpenConfiguration()
        cfg.arguments = ["--rosetta-probe"]
        cfg.activates = true
        NSWorkspace.shared.openApplication(at: workerApp, configuration: cfg) { _, error in
            Task { @MainActor in
                if let error = error {
                    self.message = "Rosetta setup: " + error.localizedDescription + ". Open Apple’s Rosetta help if needed."
                } else {
                    self.message = "Follow macOS’s Rosetta prompt, then click Refresh setup."
                }
            }
        }
    }

    func refreshSetup() {
        guard !working && !running else { return }
        working = true
        Task {
            await inspect()
            working = false
            if driverReady && rosettaReady && installed { start() }
            else { message = rosettaReady ? "Choose Download driver or Import driver." : "Rosetta is not available yet." }
        }
    }

    func chooseDriver() {
        guard rosettaReady && !working && !running else { return }
        let panel = NSOpenPanel()
        panel.title = "Select the official mToken macOS ZIP or library"
        panel.canChooseDirectories = false
        panel.canChooseFiles = true
        panel.allowsMultipleSelection = false
        if let downloads = FileManager.default.urls(for: .downloadsDirectory, in: .userDomainMask).first {
            panel.directoryURL = downloads
        }
        guard panel.runModal() == .OK, let url = panel.url else { return }
        working = true
        Task { await installDriver(url) }
    }

    func downloadDriver() {
        guard rosettaReady && !working && !running else { return }
        working = true
        message = "Downloading from mtokens.in…"
        Task {
            do {
                let config = URLSessionConfiguration.ephemeral
                config.timeoutIntervalForRequest = 60
                config.timeoutIntervalForResource = 120
                let session = URLSession(configuration: config)
                defer { session.finishTasksAndInvalidate() }
                let (file, response) = try await session.download(from: officialDownload)
                defer { try? FileManager.default.removeItem(at: file) }
                guard let http = response as? HTTPURLResponse, (200...299).contains(http.statusCode),
                      http.url?.scheme == "https",
                      http.url?.host == "mtokens.in" || http.url?.host == "www.mtokens.in" else {
                    message = "The official download did not complete. Open the vendor page and import the ZIP manually."
                    working = false; return
                }
                await installDriver(file)
            } catch {
                message = "Vendor download unavailable. Open the official page and import the ZIP."
                working = false
            }
        }
    }

    private func installDriver(_ source: URL) async {
        let result = await runTool(worker, ["--library", driver.path, "--import-driver", source.path])
        working = false
        driverReady = result.code == 0 && result.output.contains("IMPORT OK")
        if driverReady {
            certificateCount = nil
            message = "Compatible vendor library verified and installed."
            if installed { start() }
        } else {
            message = "Driver not installed. " + String(result.output.trimmingCharacters(in: .whitespacesAndNewlines).prefix(300))
        }
    }

    func start() {
        guard driverReady && rosettaReady && installed && !running && !working else { return }
        let p = Process(), pipe = Pipe()
        p.executableURL = worker
        p.arguments = ["--library", driver.path, "--parent-pid", String(ProcessInfo.processInfo.processIdentifier)]
        p.standardOutput = pipe; p.standardError = pipe
        lineBuffer = ""
        running = true; bridgeReady = false; clientActive = false
        message = "Starting the local signing bridge…"
        service = p; servicePipe = pipe
        pipe.fileHandleForReading.readabilityHandler = { handle in
            let data = handle.availableData
            if data.isEmpty { handle.readabilityHandler = nil; return }
            let chunk = String(decoding: data, as: UTF8.self)
            DispatchQueue.main.async {
                guard self.service === p else { return }
                self.consume(chunk)
            }
        }
        p.terminationHandler = { proc in
            DispatchQueue.main.async {
                guard self.service === proc else { return }
                pipe.fileHandleForReading.readabilityHandler = nil
                self.service = nil; self.servicePipe = nil
                self.running = false; self.bridgeReady = false; self.clientActive = false
                self.certificateCount = nil
                self.message = proc.terminationStatus == 0 ? "Bridge stopped." :
                    "Bridge stopped unexpectedly. Close any old bridge process, then start again."
            }
        }
        do { try p.run() }
        catch {
            pipe.fileHandleForReading.readabilityHandler = nil
            service = nil; servicePipe = nil; running = false
            message = "Could not start the helper: " + error.localizedDescription
        }
    }

    private func consume(_ chunk: String) {
        lineBuffer += chunk
        while let newline = lineBuffer.firstIndex(of: "\n") {
            let line = String(lineBuffer[..<newline])
            lineBuffer = String(lineBuffer[lineBuffer.index(after: newline)...])
            switch line {
            case "STATUS READY":
                bridgeReady = true; clientActive = false
                message = "Bridge ready. Connect Acrobat using the PKCS#11 module."
            case "STATUS BUSY": clientActive = true
            case "STATUS IDLE": clientActive = false
            case "STATUS STOPPED": bridgeReady = false; clientActive = false
            case "WORKER ERROR": message = "A client could not initialize the token. Close it, reconnect your token and retry."
            default: break // Do not store RPC/PIN/document/certificate data.
            }
        }
        if lineBuffer.count > 8192 { lineBuffer = "" }
    }

    func stop() {
        guard !clientActive && !working else {
            message = "Close Acrobat or the active client before stopping the bridge."; return
        }
        service?.terminate()
    }

    func terminateForQuit() { service?.terminate() }

    func testToken() {
        guard bridgeReady && !clientActive && readers == 1 && !working else { return }
        working = true; certificateCount = nil
        message = "Checking public certificates (no PIN or signing)…"
        Task {
            let result = await runTool(probe, ["--check", module.path])
            working = false
            if let line = result.output.split(separator: "\n").first(where: { $0.hasPrefix("CERTIFICATES ") }),
               let count = Int(line.dropFirst("CERTIFICATES ".count)), result.code == 0 {
                certificateCount = count
                message = count > 0 ? "Token verified. Public certificates accessible: \(count). No PIN or signing was attempted."
                    : "Token detected, but no public certificates were found."
            } else {
                message = "Token check failed. Close other token apps and Acrobat, reconnect the token, then retry. " +
                    String(result.output.trimmingCharacters(in: .whitespacesAndNewlines).prefix(160))
            }
        }
    }

    func copyModule() {
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(module.path, forType: .string)
        message = "PKCS#11 module path copied."
    }

    func openAcrobat() {
        let workspace = NSWorkspace.shared
        let identifiers = ["com.adobe.Acrobat.Pro", "com.adobe.Reader", "com.adobe.Acrobat.Reader"]
        let registered = identifiers.flatMap { workspace.urlsForApplications(withBundleIdentifier: $0) }
        let standardPaths = ["/Applications/Adobe Acrobat DC/Adobe Acrobat.app",
                             "/Applications/Adobe Acrobat.app", "/Applications/Adobe Acrobat Reader.app"]
        let candidates = registered + standardPaths.map { URL(fileURLWithPath: $0) }
        // A nested Adobe helper can share the main app's bundle identifier.
        guard let url = candidates.first(where: { candidate in
            let enclosingPath = candidate.resolvingSymlinksInPath().deletingLastPathComponent()
            return !enclosingPath.pathComponents.contains { $0.lowercased().hasSuffix(".app") }
                && FileManager.default.fileExists(atPath: candidate.path)
        }) else {
            message = "Acrobat was not found in Applications."
            return
        }
        let configuration = NSWorkspace.OpenConfiguration()
        configuration.allowsRunningApplicationSubstitution = false
        workspace.openApplication(at: url, configuration: configuration) { _, error in
            if let error {
                Task { @MainActor in self.message = "Could not open Acrobat: " + error.localizedDescription }
            }
        }
    }

    func setLogin(_ enabled: Bool) {
        do {
            if enabled { try SMAppService.mainApp.register() }
            else { try SMAppService.mainApp.unregister() }
            loginEnabled = SMAppService.mainApp.status == .enabled
            message = loginEnabled ? "The bridge will launch when you sign in." : "Launch at login is disabled."
        } catch {
            loginEnabled = SMAppService.mainApp.status == .enabled
            message = "Could not update login item: " + error.localizedDescription
        }
    }
}

@MainActor final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        if BridgeModel.shared.clientActive {
            let alert = NSAlert()
            alert.messageText = "A signing client is connected"
            alert.informativeText = "Close Acrobat first. Quitting now may interrupt a signing operation."
            alert.addButton(withTitle: "Keep running")
            alert.addButton(withTitle: "Quit anyway")
            if alert.runModal() == .alertFirstButtonReturn { return .terminateCancel }
        }
        BridgeModel.shared.terminateForQuit()
        return .terminateNow
    }
}

struct StatusTile: View {
    let label: String
    let value: String
    let icon: String
    let good: Bool
    var body: some View {
        VStack(alignment: .leading, spacing: 9) {
            HStack {
                Image(systemName: icon)
                Spacer()
                Circle().fill(good ? Color.green : Color.orange).frame(width: 8, height: 8)
            }.foregroundStyle(good ? Color.green : Color.secondary)
            Text(value).font(.headline).lineLimit(2)
            Text(label).font(.caption).foregroundStyle(.secondary)
        }.padding(15)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
    }
}

struct MainView: View {
    @ObservedObject var m: BridgeModel
    @State private var showInstructions = false
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 20) {
                HStack(alignment: .center, spacing: 14) {
                    Image(systemName: "key.radiowaves.forward.fill")
                        .font(.system(size: 28, weight: .medium))
                        .foregroundStyle(.white)
                        .frame(width: 54, height: 54)
                        .background(Color(red:0.20,green:0.34,blue:0.64), in: RoundedRectangle(cornerRadius: 13))
                    VStack(alignment: .leading, spacing: 4) {
                        Text("Sovereign Token Bridge").font(.title.bold())
                        Text("Hardware-backed signing on Apple Silicon").foregroundStyle(.secondary)
                    }
                    Spacer()
                    Text("v0.4 beta").font(.caption).foregroundStyle(.secondary)
                }
                HStack(spacing: 10) {
                    StatusTile(label: "CryptoIDA reader", value: m.readers == nil ? "Checking" : m.readers == 1 ? "Connected" : m.readers == 0 ? "Not connected" : "Multiple readers",
                               icon: "key.horizontal", good: m.readers == 1)
                    StatusTile(label: "Vendor library", value: m.driverReady ? "Verified" : "Not installed", icon: "checkmark.shield", good: m.driverReady)
                    StatusTile(label: "Local bridge", value: m.status, icon: "point.3.connected.trianglepath.dotted", good: m.bridgeReady)
                }
                if !m.installed {
                    Label("Move this app into Applications, then reopen it. The module needs a stable path.", systemImage: "folder")
                        .foregroundStyle(.orange).fixedSize(horizontal: false, vertical: true)
                    Button("Open Applications") { NSWorkspace.shared.open(URL(fileURLWithPath: "/Applications")) }
                }
                if !m.rosettaReady || !m.driverReady {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("First-time setup").font(.headline)
                        if !m.rosettaReady {
                            Text("The original vendor library runs under Rosetta. macOS may ask you to install it.").foregroundStyle(.secondary)
                            HStack {
                                Button("Set up Rosetta") { m.setupRosetta() }.buttonStyle(.borderedProminent)
                                Button("Refresh setup") { m.refreshSetup() }.disabled(m.working)
                                Link("Apple help", destination: URL(string: "https://support.apple.com/102527")!)
                            }
                        } else {
                            Text("Download the original driver from the distributor, or import the ZIP you already have. The library is verified before use; the vendor installer is not run.").foregroundStyle(.secondary)
                            HStack {
                                Button("Download driver") { m.downloadDriver() }.buttonStyle(.borderedProminent)
                                Button("Import driver…") { m.chooseDriver() }
                                Link("Vendor website", destination: officialPage)
                            }.disabled(m.working || m.running)
                        }
                    }.padding(16).frame(maxWidth: .infinity, alignment: .leading)
                     .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12))
                }
                VStack(alignment: .leading, spacing: 12) {
                    HStack {
                        Text("Token connection").font(.headline)
                        Spacer()
                        if m.working { ProgressView().controlSize(.small) }
                    }
                    if let count = m.certificateCount {
                        Label("\(count) public certificate\(count == 1 ? "" : "s") accessible", systemImage: count > 0 ? "checkmark.circle.fill" : "info.circle")
                            .foregroundStyle(count > 0 ? Color.green : Color.secondary)
                    }
                    Text(m.message).font(.callout).foregroundStyle(.secondary)
                        .fixedSize(horizontal:false,vertical:true)
                    HStack {
                        Button(m.running ? "Stop bridge" : "Start bridge") { m.running ? m.stop() : m.start() }
                            .disabled(m.working || (m.running ? m.clientActive : !(m.rosettaReady && m.driverReady && m.installed)))
                        Button("Test token") { m.testToken() }.buttonStyle(.borderedProminent)
                            .disabled(!m.bridgeReady || m.clientActive || m.readers != 1 || m.working)
                        Button("Refresh") { Task { await m.refreshReaders() } }
                        Spacer()
                    }
                }
                Divider()
                VStack(alignment: .leading, spacing: 10) {
                    Text("Sign in Adobe Acrobat").font(.headline)
                    Text("Attach the module once in Acrobat’s signature preferences. Afterwards, plug in your token and keep the bridge running.").foregroundStyle(.secondary)
                    HStack {
                        Button("Copy module path") { m.copyModule() }
                        Button("Open Acrobat") { m.openAcrobat() }
                        Button(showInstructions ? "Hide setup" : "Setup instructions") { showInstructions.toggle() }
                    }.disabled(!m.installed)
                    if showInstructions {
                        VStack(alignment: .leading, spacing: 6) {
                            Text("1. Acrobat → Preferences → Signatures.")
                            Text("2. Identities & Trusted Certificates → More.")
                            Text("3. PKCS#11 Modules and Tokens → Attach Module. Paste the copied path.")
                            Text("4. Open a PDF → Use a certificate → Digitally sign. Enter your PIN only in Acrobat.")
                            Text("Acrobat security policy can prevent third-party modules from loading. If blocked, do not disable platform security settings.").foregroundStyle(.secondary)
                        }.font(.callout).padding(12)
                         .frame(maxWidth: .infinity, alignment: .leading)
                         .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius:8))
                    }
                }
                Divider()
                Toggle("Launch when I sign in", isOn: Binding(get: {m.loginEnabled}, set: {m.setLogin($0)}))
                    .disabled(!m.installed)
                Text("Independent compatibility tool. Supports one CryptoIDA token. No PIN is collected by this app.").font(.caption).foregroundStyle(.secondary)
            }.padding(24)
        }.frame(minWidth: 660, idealWidth: 740, minHeight: 540, idealHeight: 670)
         .task { await m.initialize() }
    }
}

@main @MainActor struct SovereignTokenBridgeApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) var delegate
    @StateObject private var model = BridgeModel.shared
    @Environment(\.openWindow) private var openWindow
    var body: some Scene {
        WindowGroup("Sovereign Token Bridge", id: "main") {
            MainView(m: model)
        }.defaultSize(width: 740, height: 670)
        MenuBarExtra("Token Bridge", systemImage: "key.horizontal") {
            Button("Show dashboard") {
                openWindow(id: "main")
                NSApp.activate(ignoringOtherApps: true)
            }
            Text(model.status)
            Divider()
            Button("Quit Sovereign Token Bridge") { NSApp.terminate(nil) }
        }
    }
}
