import SwiftUI
import AppKit

@MainActor final class DriverModel: ObservableObject {
    @Published private(set) var driverReady = false
    @Published private(set) var devices: [TokenDevice] = []
    @Published private(set) var working = false
    @Published private(set) var message = "Checking your Mac…"
    @Published private(set) var inventoryError = false
    var signingSessionOpen = false
    @Published private(set) var polling = false
    private let probe = Bundle.main.bundleURL.appendingPathComponent("Contents/MacOS/TokenProbe")

    func initialize() async {
        driverReady = await Task.detached(priority: .utility) {
            (try? NativeDriver.verify(NativeDriver.module)) != nil
        }.value
        message = driverReady ? "Native driver verified." :
            "Download or import the native Longmai driver."
        while !Task.isCancelled {
            await refreshDevices()
            try? await Task.sleep(for: .seconds(5))
        }
    }

    func refreshDevices() async {
        guard driverReady, !polling, !working, !signingSessionOpen else { return }
        polling = true
        defer { polling = false }
        do {
            let current = try await Task.detached(priority: .utility) { [probe] in
                try NativeDriver.verify(NativeDriver.module)
                let data = try runDataTool(probe, ["--inventory", NativeDriver.module.path])
                return try PropertyListDecoder().decode([TokenDevice].self, from: data)
            }.value
            guard !signingSessionOpen else { return }
            devices = current
            inventoryError = false
        } catch {
            devices = []
            inventoryError = true
        }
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
            await refreshDevices()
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
            await refreshDevices()
        }
    }

    private func importDriver(_ url: URL) async {
        message = "Verifying and extracting Longmai’s driver…"
        do {
            try await Task.detached(priority: .utility) { try NativeDriver.install(from: url) }.value
            driverReady = true
            message = "Native driver verified. Test your token or copy the module path for Acrobat."
        } catch {
            message = error.localizedDescription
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

struct MainView: View {
    @ObservedObject var model: DriverModel
    @State private var deviceID: String?
    @State private var certificateID: String?
    @State private var signing: TokenSigningSelection?

    private var device: TokenDevice? { model.devices.first { $0.id == deviceID } ?? model.devices.first }
    private var certificate: TokenCertificate? {
        device?.publicCertificates.first { $0.id == certificateID } ??
            (device?.publicCertificates.count == 1 ? device?.publicCertificates.first : nil)
    }

    var body: some View {
        NavigationSplitView {
            List(selection: $deviceID) {
                Section("Connected tokens") {
                    ForEach(model.devices) { device in
                        VStack(alignment: .leading, spacing: 4) {
                            Label(device.title, systemImage: "key.horizontal")
                            if let serial = device.serial, !serial.isEmpty {
                                Text(serial).font(.caption.monospaced()).foregroundStyle(.secondary)
                            }
                        }.tag(device.id)
                    }
                    if model.devices.isEmpty {
                        Text(model.inventoryError ? "Token scan unavailable" : "No tokens found")
                            .foregroundStyle(.secondary)
                    }
                }
            }.navigationSplitViewColumnWidth(min: 200, ideal: 240)
        } detail: {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if !model.driverReady {
                        Text("Set up your token").font(.title2.bold())
                        Text(model.message).foregroundStyle(.secondary)
                        if model.working { ProgressView().controlSize(.small) }
                        HStack {
                            Button("Download driver") { model.downloadDriver() }.buttonStyle(.borderedProminent)
                            Button("Import driver…") { model.chooseDriver() }
                            Link("Driver source", destination: NativeDriver.distributor)
                        }.disabled(model.working)
                    } else if let device {
                        deviceDetails(device)
                    } else {
                        Label(model.inventoryError ? "Could not read connected tokens" : "Connect a supported mToken",
                              systemImage: "key.horizontal")
                            .font(.title2.bold())
                        if model.inventoryError {
                            Text("Close other token utilities and try Refresh.").foregroundStyle(.secondary)
                        }
                    }
                }.frame(maxWidth: .infinity, alignment: .leading).padding(24)
            }
        }
        .frame(minWidth: 740, minHeight: 520)
        .toolbar {
            ToolbarItemGroup {
                Button("Refresh", systemImage: "arrow.clockwise") { Task { await model.refreshDevices() } }
                    .disabled(!model.driverReady || model.working)
                Menu("Acrobat", systemImage: "doc") {
                    Button("Copy module path") { model.copyModule() }
                    Button("Open Acrobat") { model.openAcrobat() }
                }.disabled(!model.driverReady)
            }
        }
        .onChange(of: deviceID) { _ in certificateID = nil }
        .onChange(of: model.devices.map(\.id)) { ids in
            if deviceID.map({ !ids.contains($0) }) ?? true { deviceID = ids.first }
        }
        .sheet(item: $signing, onDismiss: {
            model.signingSessionOpen = false
            Task { await model.refreshDevices() }
        }) { selection in
            PDFSigningView(selection: selection)
        }
        .task { await model.initialize() }
    }

    @ViewBuilder private func row(_ title: String, _ value: String?) -> some View {
        if let value, !value.isEmpty {
            LabeledContent(title) { Text(value).textSelection(.enabled) }
        }
    }

    private func memory(_ bytes: Int?) -> String? {
        bytes.map { ByteCountFormatter.string(fromByteCount: Int64($0), countStyle: .memory) }
    }

    private func deviceDetails(_ device: TokenDevice) -> some View {
        VStack(alignment: .leading, spacing: 18) {
            Text(device.title).font(.largeTitle.bold())
            GroupBox("Device information") {
                VStack(alignment: .leading, spacing: 7) {
                    row("Manufacturer", device.manufacturer)
                    row("Model", device.model)
                    row("Serial number", device.serial)
                    row("Slot", String(device.slot))
                    row("Reader", device.reader)
                    row("Hardware version", device.hardware)
                    row("Firmware version", device.firmware)
                    row("Minimum PIN length", device.minPIN.map(String.init))
                    row("Maximum PIN length", device.maxPIN.map(String.init))
                    row("PIN status", device.pinStatus)
                    row("Total public memory", memory(device.publicTotal))
                    row("Free public memory", memory(device.publicFree))
                }.padding(6)
            }
            GroupBox("Public certificates") {
                VStack(alignment: .leading, spacing: 12) {
                    if device.publicCertificates.isEmpty {
                        Text(device.certificateError == nil ? "No public certificates reported." :
                                "The driver could not read public certificates from this token.")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(device.publicCertificates) { item in
                        VStack(alignment: .leading, spacing: 7) {
                            Text(item.subject).font(.headline).textSelection(.enabled)
                            row("Issuer", item.issuer)
                            row("Certificate serial", item.serial)
                            row("Valid from", item.validFrom?.formatted(date: .abbreviated, time: .omitted))
                            row("Expires", item.validUntil?.formatted(date: .abbreviated, time: .omitted))
                            row("SHA-256", item.id)
                            if device.publicCertificates.count > 1 {
                                Button(certificate?.id == item.id ? "Selected for signing" : "Select certificate") {
                                    certificateID = item.id
                                }.disabled(certificate?.id == item.id)
                            }
                        }.frame(maxWidth: .infinity, alignment: .leading)
                        if item.id != device.publicCertificates.last?.id { Divider() }
                    }
                    Button("Sign PDF…") {
                        guard let certificate, let serial = device.serial, !serial.isEmpty else { return }
                        model.signingSessionOpen = true
                        signing = TokenSigningSelection(token: device.title, serial: serial,
                                                        certificate: certificate)
                    }.buttonStyle(.borderedProminent)
                        .disabled(model.polling || certificate == nil || device.serial?.isEmpty != false)
                }.padding(6)
            }
        }
    }
}

@main @MainActor struct SovereignTokenBridgeApp: App {
    @StateObject private var model = DriverModel()

    var body: some Scene {
        WindowGroup("Sovereign Token Bridge") {
            MainView(model: model)
        }.defaultSize(width: 980, height: 700)
    }
}
