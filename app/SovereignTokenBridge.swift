import SwiftUI
import AppKit

@MainActor final class DriverModel: ObservableObject {
    @Published private(set) var driverReady = false
    @Published private(set) var readers: Int?
    @Published private(set) var working = false
    @Published private(set) var certificateCount: Int?
    @Published private(set) var message = "Checking your Mac…"
    private var polling = false
    private let probe = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/TokenProbe")

    func initialize() async {
        driverReady = await Task.detached(priority: .utility) {
            (try? NativeDriver.verify(NativeDriver.module)) != nil
        }.value
        message = driverReady ? "Native driver ready. Close Acrobat before testing the token." :
            "Download or import the native Longmai driver to get started."
        while !Task.isCancelled {
            await refreshReaders()
            try? await Task.sleep(for: .seconds(3))
        }
    }

    func refreshReaders() async {
        guard !polling, !working else { return }
        polling = true
        defer { polling = false }
        let result = await Task.detached(priority: .utility) { [probe] in runTool(probe, ["--readers"]) }.value
        let count = result.output.trimmingCharacters(in: .whitespacesAndNewlines)
        let updated = result.code == 0 && count.hasPrefix("READERS ") ? Int(count.dropFirst(8)) : nil
        if readers != updated { certificateCount = nil }
        readers = updated
    }

    func chooseDriver() {
        guard !working else { return }
        let panel = NSOpenPanel()
        panel.title = "Select the ProDigiSign ZIP or signed FIPS 140-2 library"
        guard panel.runModal() == .OK, let url = panel.url else { return }
        working = true
        Task {
            await importDriver(url)
            working = false
            await refreshReaders()
        }
    }

    func downloadDriver() {
        guard !working else { return }
        working = true
        message = "Downloading the native driver from ProDigiSign…"
        Task {
            do {
                let config = URLSessionConfiguration.ephemeral
                config.timeoutIntervalForResource = 300
                let session = URLSession(configuration: config)
                defer { session.finishTasksAndInvalidate() }
                let (file, response) = try await session.download(from: NativeDriver.download)
                defer { try? FileManager.default.removeItem(at: file) }
                guard let http = response as? HTTPURLResponse, http.statusCode == 200,
                      http.url?.scheme == "https", http.url?.host == NativeDriver.download.host else {
                    throw NativeDriver.SetupError("The driver download did not complete.")
                }
                await importDriver(file)
            } catch {
                message = "Download unavailable. Try again or import the ZIP from ProDigiSign."
            }
            working = false
            await refreshReaders()
        }
    }

    private func importDriver(_ url: URL) async {
        message = "Verifying and extracting Longmai’s driver…"
        do {
            try await Task.detached(priority: .utility) { try NativeDriver.install(from: url) }.value
            driverReady = true
            certificateCount = nil
            message = "Native driver verified. Test your token or copy the module path for Acrobat."
        } catch {
            message = error.localizedDescription
        }
    }

    func testToken() {
        guard driverReady, readers == 1, !working else { return }
        working = true
        certificateCount = nil
        message = "Checking public certificates…"
        Task {
            defer { working = false }
            do {
                let result = try await Task.detached(priority: .utility) { [probe] in
                    try NativeDriver.verify(NativeDriver.module)
                    return runTool(probe, ["--check", NativeDriver.module.path])
                }.value
                if result.code == 0,
                   let line = result.output.split(separator: "\n").first(where: { $0.hasPrefix("CERTIFICATES ") }),
                   let count = Int(line.dropFirst(13)) {
                    certificateCount = count
                    message = count > 0 ? "Public certificate check passed." : "The token contains no public certificates."
                } else {
                    message = "Certificate check failed. Close Acrobat and other token apps, reconnect the token, and retry."
                }
            } catch {
                driverReady = false
                message = error.localizedDescription
            }
        }
    }

    func copyModule() {
        guard driverReady else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(NativeDriver.module.path, forType: .string)
        message = "Native PKCS#11 module path copied."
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
    @ObservedObject var m: DriverModel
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
                    Text("v0.5 beta").font(.caption).foregroundStyle(.secondary)
                }
                HStack(spacing: 10) {
                    StatusTile(label: "CryptoIDA reader", value: m.readers == nil ? "Checking" : m.readers == 1 ? "Connected" : m.readers == 0 ? "Not connected" : "Multiple readers",
                               icon: "key.horizontal", good: m.readers == 1)
                    StatusTile(label: "Vendor library", value: m.driverReady ? "Verified" : "Not installed", icon: "checkmark.shield", good: m.driverReady)
                }
                if !m.driverReady {
                    VStack(alignment: .leading, spacing: 12) {
                        Text("First-time setup").font(.headline)
                        Text("Download and verify Longmai’s native driver.").foregroundStyle(.secondary)
                        HStack {
                            Button("Download driver") { m.downloadDriver() }.buttonStyle(.borderedProminent)
                            Button("Import driver…") { m.chooseDriver() }
                            Link("Driver source", destination: NativeDriver.distributor)
                        }.disabled(m.working)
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
                        Button("Test token") { m.testToken() }.buttonStyle(.borderedProminent)
                            .disabled(!m.driverReady || m.readers != 1 || m.working)
                        Button("Refresh") { Task { await m.refreshReaders() } }
                        Spacer()
                    }
                }
                Divider()
                VStack(alignment: .leading, spacing: 10) {
                    Text("Sign in Adobe Acrobat").font(.headline)
                    Text("Attach the native module in Acrobat’s signature preferences. Acrobat can use it after you close this app.").foregroundStyle(.secondary)
                    HStack {
                        Button("Copy module path") { m.copyModule() }
                        Button("Open Acrobat") { m.openAcrobat() }
                        Button(showInstructions ? "Hide setup" : "Setup instructions") { showInstructions.toggle() }
                    }.disabled(!m.driverReady)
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
                Text("Independent compatibility tool. Supports one CryptoIDA token. No PIN is collected by this app.").font(.caption).foregroundStyle(.secondary)
            }.padding(24)
        }.frame(minWidth: 660, idealWidth: 740, minHeight: 540, idealHeight: 670)
         .task { await m.initialize() }
    }
}

@main @MainActor struct SovereignTokenBridgeApp: App {
    @StateObject private var model = DriverModel()

    var body: some Scene {
        WindowGroup("Sovereign Token Bridge") {
            MainView(m: model)
        }.defaultSize(width: 740, height: 670)
    }
}
