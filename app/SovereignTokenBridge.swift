import SwiftUI
import AppKit
import UniformTypeIdentifiers

@MainActor final class DriverModel: ObservableObject {
    @Published private(set) var driverReady = false
    @Published private(set) var devices: [TokenDevice] = []
    @Published private(set) var working = false
    @Published private(set) var message = "Checking your Mac…"
    @Published private(set) var inventoryError = false
    @Published private(set) var signingSessionOpen = false
    @Published var signingBusy = false
    private let signingWindow = PDFSigningWindow()

    func showSigner(_ selection: TokenSigningSelection) {
        signingSessionOpen = true
        signingWindow.show(selection: selection, model: self)
    }

    func signerDidClose() {
        signingSessionOpen = false
        Task { await refreshDevices() }
    }
    @Published private(set) var polling = false
    @Published private(set) var unlockedSerial: String?
    @Published private(set) var unlockedCertificates: [TokenCertificate] = []
    @Published private(set) var signingKeys: Int?
    @Published private(set) var tokenBusy = false
    @Published private(set) var pendingPINSerial: String?
    private let tokenSession = TokenSigningSession()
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
        guard driverReady, !polling, !working, !signingSessionOpen, !tokenBusy, pendingPINSerial == nil else { return }
        polling = true
        defer { polling = false }
        do {
            let current = try await Task.detached(priority: .utility) { [probe] in
                try NativeDriver.verify(NativeDriver.module)
                let data = try runDataTool(probe, ["--inventory", NativeDriver.module.path])
                return try PropertyListDecoder().decode([TokenDevice].self, from: data)
            }.value
            guard !signingSessionOpen else { return }
            if let unlockedSerial, current.filter({ $0.serial == unlockedSerial }).count != 1 {
                await lock()
            }
            devices = current
            inventoryError = false
        } catch {
            devices = []
            inventoryError = true
            await lock()
        }
    }

    func pinRetryStatus(for serial: String) -> PINRetryStatus {
        devices.first { $0.serial == serial }?.pinRetryStatus ?? PINRetryStatus(flags: nil)
    }

    func unlock(serial: String, pin: String) async throws {
        guard pendingPINSerial == nil else { throw NativeDriver.SetupError("Finish changing the PIN first.") }
        let reply = try await pinRequest(action: "login", serial: serial, field: "pin", pin: pin)
        guard let certificates = reply.certificates else {
            throw NativeDriver.SetupError("The selected token could not be unlocked.")
        }
        var seen = Set<String>()
        unlockedCertificates = certificates.compactMap(TokenCertificate.init).filter { seen.insert($0.id).inserted }
        signingKeys = reply.signingKeys
        unlockedSerial = serial
    }

    func verifyCurrentPIN(serial: String, pin: String) async throws {
        let reply = try await pinRequest(action: "verifyPIN", serial: serial, field: "pin", pin: pin)
        guard reply.pinVerified == true else {
            await tokenSession.close()
            throw NativeDriver.SetupError("The current PIN could not be verified.")
        }
        pendingPINSerial = serial
    }

    func changePIN(serial: String, newPIN: String) async throws {
        guard pendingPINSerial == serial else {
            throw NativeDriver.SetupError("Verify the current PIN again.")
        }
        defer { pendingPINSerial = nil }
        let reply = try await pinRequest(action: "changePIN", serial: serial, field: "newPIN", pin: newPIN)
        guard reply.pinChanged == true else {
            throw NativeDriver.SetupError("Reconnect the selected token and verify the current PIN again.")
        }
    }

    func cancelPINChange() async {
        guard pendingPINSerial != nil else { return }
        await lock()
    }

    private func pinRequest(action: String, serial: String, field: String, pin: String) async throws -> PDFReply {
        guard !tokenBusy, !polling, !working else {
            throw NativeDriver.SetupError("Wait for the token scan to finish and try again.")
        }
        let retry = pinRetryStatus(for: serial)
        if retry.locked { throw NativeDriver.SetupError(retry.failureWarning) }
        tokenBusy = true
        defer { tokenBusy = false }
        clearLogin()
        let request = try JSONEncoder().encode([
            "action": action, "serial": serial, "module": NativeDriver.module.path, field: pin
        ])
        do {
            let reply = try await tokenSession.request(request)
            if let flags = reply.pinFlags, let index = devices.firstIndex(where: { $0.serial == serial }) {
                devices[index].flags = flags
            }
            if let error = reply.error {
                let warning = PINRetryStatus(flags: reply.pinFlags).failureWarning
                throw NativeDriver.SetupError(reply.pinAttemptFailed == true ? "\(error) \(warning)" : error)
            }
            if action == "changePIN" || reply.requiresPIN == true { await tokenSession.close() }
            return reply
        } catch {
            // A failed native login may have allocated a session in the helper.
            await tokenSession.close()
            throw error
        }
    }

    func sign(_ request: Data) async throws -> PDFReply {
        guard !tokenBusy else { throw NativeDriver.SetupError("The token is busy.") }
        tokenBusy = true
        defer { tokenBusy = false }
        let reply: PDFReply
        do {
            reply = try await tokenSession.request(request)
        } catch {
            clearLogin()
            throw error
        }
        if reply.requiresPIN == true { clearLogin() }
        if let error = reply.error { throw NativeDriver.SetupError(error) }
        return reply
    }

    func lock() async {
        guard !tokenBusy, unlockedSerial != nil || pendingPINSerial != nil else { return }
        tokenBusy = true
        clearLogin()
        pendingPINSerial = nil
        await tokenSession.close()
        tokenBusy = false
    }

    private func clearLogin() {
        unlockedCertificates = []
        signingKeys = nil
        unlockedSerial = nil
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
        await lock()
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

struct DriverSetupView: View {
    let ready: Bool
    let working: Bool
    let message: String
    let download: () -> Void
    let importDriver: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            Label("Driver Setup", systemImage: "externaldrive.badge.plus").font(.title2.bold())
            Text(ready ? "The driver is already installed." : "Install the Longmai driver").font(.headline)
            Text(ready ? "You can download the driver again or import another verified copy."
                       : "The app downloads the verified native driver from ProDigiSign and installs it for your account.")
                .fixedSize(horizontal: false, vertical: true)
            HStack {
                Button("Download Driver", action: download).buttonStyle(.borderedProminent)
                Button("Import Driver…", action: importDriver)
                Link("Driver Source", destination: NativeDriver.distributor)
            }.disabled(working)
            HStack {
                if working { ProgressView().controlSize(.small) }
                Text(message).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
            }.accessibilityElement(children: .combine)
        }.frame(maxWidth: .infinity, alignment: .leading)
    }
}

struct ChangePINView: View {
    let device: TokenDevice
    @ObservedObject var model: DriverModel
    let didChange: () -> Void

    @Environment(\.dismiss) private var dismiss
    @FocusState private var focus: Field?
    @State private var currentPIN = ""
    @State private var newPIN = ""
    @State private var confirmation = ""
    @State private var error: String?

    private enum Field { case current, new, confirmation }

    private var verified: Bool {
        device.serial != nil && model.pendingPINSerial == device.serial
    }

    private var length: ClosedRange<Int>? {
        guard let min = device.minPIN, let max = device.maxPIN, min > 0, min <= max else { return nil }
        return min...max
    }

    private var ready: Bool {
        if verified {
            return !newPIN.isEmpty && newPIN == confirmation && newPIN.utf8.count <= 128
                && (length?.contains(newPIN.utf8.count) ?? true)
        }
        return !currentPIN.isEmpty && currentPIN.utf8.count <= 128
            && !model.pinRetryStatus(for: device.serial ?? "").locked
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 13) {
            Text("Change PIN").font(.title2.bold())
            Text("\(device.title) · \(device.serial ?? "")").foregroundStyle(.secondary)
            if verified {
                SecureField("New PIN", text: $newPIN).focused($focus, equals: .new)
                SecureField("Confirm new PIN", text: $confirmation).focused($focus, equals: .confirmation)
                if let length {
                    Text("PIN length reported by the token is \(length.lowerBound)–\(length.upperBound) bytes.")
                        .font(.caption).foregroundStyle(.secondary)
                }
                if !confirmation.isEmpty && newPIN != confirmation {
                    Text("The new PIN entries must match.").foregroundStyle(.orange)
                }
            } else {
                SecureField("Current PIN", text: $currentPIN).focused($focus, equals: .current)
                if error == nil, let warning = model.pinRetryStatus(for: device.serial ?? "").warning {
                    Text(warning).foregroundStyle(.orange)
                }
            }
            if let error { Text(error).foregroundStyle(.red) }
            HStack {
                if model.tokenBusy { ProgressView().controlSize(.small) }
                Spacer()
                Button("Cancel") {
                    Task {
                        await model.cancelPINChange()
                        dismiss()
                    }
                }.keyboardShortcut(.cancelAction)
                Button(verified ? "Change PIN" : "Verify Current PIN", action: submit)
                    .keyboardShortcut(.defaultAction).disabled(!ready)
            }.disabled(model.tokenBusy)
        }
        .padding(24).frame(width: 460)
        .interactiveDismissDisabled(model.tokenBusy)
        .onAppear { focus = .current }
        .onChange(of: verified) { focus = $0 ? .new : .current }
        .onDisappear { clearFields() }
    }

    private func submit() {
        guard ready, let serial = device.serial else { return }
        let changing = verified
        let entry = changing ? newPIN : currentPIN
        clearFields()
        error = nil
        Task {
            do {
                if changing {
                    try await model.changePIN(serial: serial, newPIN: entry)
                    didChange()
                    dismiss()
                } else {
                    try await model.verifyCurrentPIN(serial: serial, pin: entry)
                }
            } catch {
                self.error = error.localizedDescription
            }
        }
    }

    private func clearFields() {
        currentPIN = ""
        newPIN = ""
        confirmation = ""
    }
}

struct MainView: View {
    @ObservedObject var model: DriverModel
    @State private var deviceID: String?
    @State private var certificateID: String?
    @State private var setup = false
    @State private var loginPrompt = false
    @State private var pinChangeDevice: TokenDevice?
    @State private var tokenNotice: String?
    @State private var tokenError: String?

    private var device: TokenDevice? { model.devices.first { $0.id == deviceID } ?? model.devices.first }
    private func certificates(for device: TokenDevice) -> [TokenCertificate] {
        let publicCertificates = device.publicCertificates
        guard isUnlocked(device) else { return publicCertificates }
        let publicIDs = Set(publicCertificates.map(\.id))
        return publicCertificates + model.unlockedCertificates.filter { !publicIDs.contains($0.id) }
    }

    private func isUnlocked(_ device: TokenDevice) -> Bool {
        device.serial != nil && device.serial == model.unlockedSerial
    }

    private var chosenCertificate: TokenCertificate? {
        guard let device else { return nil }
        let choices = certificates(for: device)
        return choices.first { $0.id == certificateID } ?? (choices.count == 1 ? choices.first : nil)
    }

    private var driverSetup: some View {
        DriverSetupView(ready: model.driverReady, working: model.working || model.tokenBusy || model.signingSessionOpen,
                        message: model.message, download: model.downloadDriver, importDriver: model.chooseDriver)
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
            }
            .disabled(model.tokenBusy || model.signingSessionOpen)
            .safeAreaInset(edge: .bottom) {
                Button { setup = true } label: {
                    Label("Driver Setup", systemImage: "externaldrive.badge.plus")
                        .frame(maxWidth: .infinity, alignment: .leading)
                }.buttonStyle(.borderless).padding(14)
            }
            .navigationSplitViewColumnWidth(min: 200, ideal: 240)
        } detail: {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if !model.driverReady {
                        driverSetup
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
        .onChange(of: deviceID) { _ in
            certificateID = nil
            tokenError = nil
            tokenNotice = nil
            if device?.serial != model.unlockedSerial { Task { await model.lock() } }
        }
        .onChange(of: model.devices.map(\.id)) { ids in
            if deviceID.map({ !ids.contains($0) }) ?? true { deviceID = ids.first }
        }
        .sheet(isPresented: $setup) {
            VStack(alignment: .leading, spacing: 20) {
                driverSetup
                Button("Done") { setup = false }.frame(maxWidth: .infinity, alignment: .trailing)
            }.padding(24).frame(width: 500)
        }
        .sheet(isPresented: $loginPrompt) {
            if let device, let serial = device.serial {
                TokenPINView(token: device.title, warning: device.pinRetryStatus.warning) { pin in
                    tokenError = nil
                    Task {
                        do {
                            try await model.unlock(serial: serial, pin: pin)
                            if self.device?.id != device.id { await model.lock() }
                        } catch {
                            tokenError = error.localizedDescription
                        }
                    }
                }
            }
        }
        .sheet(item: $pinChangeDevice, onDismiss: {
            Task {
                await model.cancelPINChange()
                await model.refreshDevices()
            }
        }) { device in
            ChangePINView(device: device, model: model) {
                tokenNotice = "PIN changed. Use your new PIN the next time you unlock this token."
            }
        }
        .task { await model.initialize() }
        .onDisappear { if !model.signingSessionOpen { Task { await model.lock() } } }
    }

    @ViewBuilder private func row(_ title: String, _ value: String?) -> some View {
        if let value, !value.isEmpty {
            LabeledContent(title) { Text(value).textSelection(.enabled) }
        }
    }

    private func memory(_ bytes: Int?) -> String? {
        bytes.map { ByteCountFormatter.string(fromByteCount: Int64($0), countStyle: .memory) }
    }

    private func exportCertificate(_ certificate: TokenCertificate) {
        let panel = NSSavePanel()
        panel.title = "Export Public Certificate"
        panel.nameFieldStringValue = "certificate.cer"
        panel.message = "The certificate includes its public key and can be imported into Keychain Access."
        if let type = UTType(filenameExtension: "cer") { panel.allowedContentTypes = [type] }
        guard panel.runModal() == .OK, let file = panel.url else { return }
        do {
            try certificate.der.write(to: file, options: .atomic)
        } catch {
            NSAlert(error: error).runModal()
        }
    }

    private func deviceDetails(_ device: TokenDevice) -> some View {
        let certificates = certificates(for: device)
        return VStack(alignment: .leading, spacing: 18) {
            Text(device.title).font(.largeTitle.bold())
            GroupBox("Token access") {
                VStack(alignment: .leading, spacing: 8) {
                    if isUnlocked(device) {
                        LabeledContent("Session", value: "Unlocked in this app")
                        if let count = model.signingKeys {
                            LabeledContent("Signing keys available", value: String(count))
                        }
                        Button("Lock Token") { Task { await model.lock() } }
                    } else {
                        Text("Unlock to see additional certificates and available signing keys.")
                            .foregroundStyle(.secondary)
                        Button("Log In to Token…") { loginPrompt = true }
                            .disabled(device.serial?.isEmpty != false || model.polling || device.pinRetryStatus.locked)
                    }
                    Button("Change PIN…") {
                        tokenError = nil
                        tokenNotice = nil
                        pinChangeDevice = device
                    }.disabled(device.serial?.isEmpty != false || model.polling || device.pinRetryStatus.locked)
                    if let warning = device.pinRetryStatus.warning, tokenError == nil {
                        Label(warning, systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                    }
                    if let tokenNotice { Text(tokenNotice).foregroundStyle(.secondary) }
                    if let tokenError { Text(tokenError).foregroundStyle(.red) }
                }.padding(6).disabled(model.signingSessionOpen || model.tokenBusy || model.working)
            }
            GroupBox("Certificates") {
                VStack(alignment: .leading, spacing: 12) {
                    if certificates.isEmpty {
                        Text(isUnlocked(device) ? "No certificates reported after unlocking." :
                             "Unlock this token to check for additional certificates.")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(certificates) { item in
                        VStack(alignment: .leading, spacing: 7) {
                            Text(item.subject).font(.headline).textSelection(.enabled)
                            row("Issuer", item.issuer)
                            row("Certificate serial", item.serial)
                            row("Valid from", item.validFrom?.formatted(date: .abbreviated, time: .omitted))
                            row("Expires", item.validUntil?.formatted(date: .abbreviated, time: .omitted))
                            row("SHA-256", item.id)
                            HStack {
                                if certificates.count > 1 {
                                    Button(chosenCertificate?.id == item.id ? "Selected for signing" : "Select certificate") {
                                        certificateID = item.id
                                    }.disabled(chosenCertificate?.id == item.id)
                                }
                                Button("Export Public Certificate…") { exportCertificate(item) }
                            }
                        }.frame(maxWidth: .infinity, alignment: .leading)
                        if item.id != certificates.last?.id { Divider() }
                    }
                    Button("Sign PDF…") {
                        guard let certificate = chosenCertificate, let serial = device.serial, !serial.isEmpty else { return }
                        model.showSigner(TokenSigningSelection(token: device.title, serial: serial,
                                                               certificate: certificate))
                    }.buttonStyle(.borderedProminent)
                        .disabled(model.signingSessionOpen || model.polling || model.tokenBusy || chosenCertificate == nil || device.serial?.isEmpty != false)
                }.padding(6)
            }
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
        }
    }
}

@main @MainActor struct SovereignTokenBridgeApp: App {
    @StateObject private var model = DriverModel()

    var body: some Scene {
        WindowGroup("Sovereign Token Bridge") {
            MainView(model: model)
        }.defaultSize(width: 980, height: 700)
            .commands {
                CommandGroup(replacing: .appInfo) {
                    Button("About Sovereign Token Bridge", action: showAbout)
                }
            }
    }

    private func showAbout() {
        let credits = NSMutableAttributedString(string:
            "Created by Anish Mishra.\n\n" +
            "Manage Longmai mToken CryptoIDA tokens, sign PDFs, and verify digital signatures on Apple Silicon.\n\n" +
            "Native driver by Longmai, distributed by ")
        credits.append(NSAttributedString(string: "ProDigiSign", attributes: [.link: NativeDriver.distributor]))
        credits.append(NSAttributedString(string: "."))
        let paragraph = NSMutableParagraphStyle()
        paragraph.alignment = .center
        credits.addAttribute(.paragraphStyle, value: paragraph, range: NSRange(location: 0, length: credits.length))
        NSApplication.shared.orderFrontStandardAboutPanel(options: [.credits: credits])
    }
}
