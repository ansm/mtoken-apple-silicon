import AppKit
import PDFKit
import Security
import SwiftUI
import UniformTypeIdentifiers

struct TokenSigningSelection: Identifiable {
    let id = UUID()
    let token: String
    let serial: String
    let certificate: TokenCertificate
}

struct PDFReply: Decodable {
    let fields: [PDFSignatureField]?
    let field: String?
    let signed: Bool?
    let certificates: [Data]?
    let verification: PDFVerification?
    let signingKeys: Int?
    let pinFlags: Int?
    let pinAttemptFailed: Bool?
    let pinVerified: Bool?
    let pinChanged: Bool?
    let requiresPIN: Bool?
    let error: String?
}

struct PDFVerification: Decodable {
    let intact: Bool
    let valid: Bool
    let coverage: String?
    let modification: String?
    let changesAllowed: Bool?
    let timestampPresent: Bool
    let certificateUsageAllowsSigning: Bool
    let certificateChain: [Data]

    var documentPasses: Bool {
        intact && valid && changesAllowed == true &&
            (coverage == "ENTIRE_FILE" || coverage == "ENTIRE_REVISION")
    }

    var coverageDescription: String {
        switch coverage {
        case "ENTIRE_FILE": "Entire PDF"
        case "ENTIRE_REVISION": "Earlier complete revision"
        case "CONTIGUOUS_BLOCK_FROM_START": "Partial coverage"
        default: "Could not establish coverage"
        }
    }

    var changesDescription: String {
        switch modification {
        case "NONE": "No later changes detected"
        case "LTA_UPDATES": "Validation information added"
        case "FORM_FILLING": "Form or signature fields updated"
        case "ANNOTATIONS": "Annotations added"
        case "OTHER": "Changes could not be approved"
        default: "Changes could not be classified"
        }
    }

    func evaluateTrust() -> String? {
        let certificates = certificateChain.compactMap { SecCertificateCreateWithData(nil, $0 as CFData) }
        guard !certificates.isEmpty, certificates.count == certificateChain.count else {
            return "The embedded certificate chain could not be read."
        }
        var trust: SecTrust?
        guard SecTrustCreateWithCertificates(certificates as CFArray, SecPolicyCreateBasicX509(), &trust) == errSecSuccess,
              let trust, SecTrustSetNetworkFetchAllowed(trust, false) == errSecSuccess else {
            return "macOS could not evaluate the certificate chain."
        }
        var error: CFError?
        return SecTrustEvaluateWithError(trust, &error) ? nil :
            (error as Error?)?.localizedDescription ?? "macOS could not establish certificate trust."
    }
}

private struct SignatureCheck {
    let verification: PDFVerification
    let certificate: TokenCertificate?
    let trustError: String?

    var headline: String {
        if !verification.documentPasses { return "Signature or document check failed" }
        if !verification.certificateUsageAllowsSigning { return "Certificate key usage does not allow signing" }
        if trustError != nil { return "Signature intact · Certificate trust unconfirmed" }
        return "Signature intact · Certificate chain trusted"
    }

    var symbol: String {
        if !verification.documentPasses || !verification.certificateUsageAllowsSigning {
            return "xmark.shield.fill"
        }
        return trustError == nil ? "checkmark.shield.fill" : "exclamationmark.shield.fill"
    }

    var color: Color {
        if !verification.documentPasses || !verification.certificateUsageAllowsSigning { return .red }
        return trustError == nil ? .green : .orange
    }
}

private struct VerificationTarget: Equatable {
    let source: URL
    let name: String
}

struct PDFSignatureField: Decodable, Hashable {
    let name: String
    let signed: Bool
    let signer: String?
    let issuer: String?
    let signedAt: String?
    let page: Int?
    let rect: [Double]?

    var location: PDFPlacement? {
        guard let page, let rect, rect.count == 4 else { return nil }
        return PDFPlacement(page: page, rect: CGRect(x: rect[0], y: rect[1],
                            width: rect[2] - rect[0], height: rect[3] - rect[1]).standardized)
    }

    var title: String {
        name + (page.map { " · Page \($0 + 1)" } ?? "") + (signed ? " · Signed" : "")
    }
}

struct PDFPlacement: Equatable {
    let page: Int
    let rect: CGRect

    var box: [Int] {
        [Int(ceil(rect.minX)), Int(ceil(rect.minY)), Int(floor(rect.maxX)), Int(floor(rect.maxY))]
    }
}

actor TokenSigningSession {
    static let helper = Bundle.main.bundleURL
        .appendingPathComponent("Contents/Helpers/PDFSigner.app/Contents/MacOS/PDFSigner")

    private var helper: Process?
    private var input: FileHandle?
    private var output: FileHandle?
    private var buffer = Data()

    func request(_ data: Data) throws -> PDFReply {
        do {
            if helper == nil { try start() }
            guard let input, let output else {
                throw NativeDriver.SetupError("The signing helper is unavailable.")
            }
            var line = data
            line.append(10)
            try input.write(contentsOf: line)
            while buffer.firstIndex(of: 10) == nil {
                let chunk = output.availableData
                guard !chunk.isEmpty else { throw NativeDriver.SetupError("The token connection ended.") }
                buffer.append(chunk)
            }
            guard let end = buffer.firstIndex(of: 10) else {
                throw NativeDriver.SetupError("The signing helper returned an incomplete reply.")
            }
            let reply = try JSONDecoder().decode(PDFReply.self, from: Data(buffer[..<end]))
            buffer.removeSubrange(...end)
            return reply
        } catch {
            close()
            throw error
        }
    }

    private func start() throws {
        let process = Process()
        let inputPipe = Pipe()
        let outputPipe = Pipe()
        process.executableURL = Self.helper
        process.arguments = ["--session"]
        process.standardInput = inputPipe
        process.standardOutput = outputPipe
        process.standardError = FileHandle.nullDevice
        try process.run()
        helper = process
        input = inputPipe.fileHandleForWriting
        output = outputPipe.fileHandleForReading
    }

    func close() {
        try? input?.close()
        helper?.waitUntilExit()
        try? output?.close()
        helper = nil
        input = nil
        output = nil
        buffer = Data()
    }

    nonisolated static func inspect(_ source: URL) throws -> PDFReply {
        try documentRequest(["action": "inspect", "input": source.path])
    }

    nonisolated fileprivate static func verify(_ target: VerificationTarget) throws -> PDFVerification {
        let reply = try documentRequest(["action": "verify", "input": target.source.path, "field": target.name])
        guard let verification = reply.verification else {
            throw NativeDriver.SetupError("No verification result was returned for this signature.")
        }
        return verification
    }

    nonisolated private static func documentRequest(_ parameters: [String: String]) throws -> PDFReply {
        let data = try runDataTool(helper, [], input: JSONEncoder().encode(parameters))
        let reply = try JSONDecoder().decode(PDFReply.self, from: data)
        if let error = reply.error { throw NativeDriver.SetupError(error) }
        return reply
    }
}

struct TokenPINView: View {
    let token: String
    let warning: String?
    let submit: (String) -> Void
    @Environment(\.dismiss) private var dismiss
    @FocusState private var focused: Bool
    @State private var pin = ""

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("Unlock token").font(.title2.bold())
            Text(token).foregroundStyle(.secondary)
            if let warning { Text(warning).foregroundStyle(.orange) }
            SecureField("Token PIN", text: $pin)
                .focused($focused)
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Unlock") {
                    let entered = pin
                    pin = ""
                    dismiss()
                    submit(entered)
                }.keyboardShortcut(.defaultAction).disabled(pin.isEmpty || pin.utf8.count > 128)
            }
        }.padding(24).frame(width: 380)
            .onAppear { focused = true }
            .onDisappear { pin = "" }
    }
}

private final class PlacementPDFView: PDFView, NSGestureRecognizerDelegate {
    var fields: [PDFSignatureField] = []
    var select: ((Int) -> Void)?
    var place: ((PDFPlacement) -> Void)?
    private var marker: PDFAnnotation?
    private var shown: PDFPlacement?

    func addSelectionGesture() {
        let click = NSClickGestureRecognizer(target: self, action: #selector(handleClick(_:)))
        click.delegate = self
        click.delaysPrimaryMouseButtonEvents = true
        addGestureRecognizer(click)
    }

    func gestureRecognizer(_ gestureRecognizer: NSGestureRecognizer,
                           shouldAttemptToRecognizeWith event: NSEvent) -> Bool {
        let location = convert(event.locationInWindow, from: nil)
        guard let page = page(for: location, nearest: false), let document else { return false }
        let point = convert(location, to: page)
        return place != nil || fieldIndex(at: point, on: document.index(for: page)) != nil
            || page.annotation(at: point)?.type == "Widget"
    }

    private func fieldIndex(at point: CGPoint, on page: Int) -> Int? {
        fields.indices.reversed().first {
            guard let hit = fields[$0].location else { return false }
            return hit.page == page && hit.rect.contains(point)
        }
    }

    @objc private func handleClick(_ click: NSClickGestureRecognizer) {
        let location = click.location(in: self)
        guard let page = page(for: location, nearest: false), let document else { return }
        let point = convert(location, to: page)
        let index = document.index(for: page)
        if let field = fieldIndex(at: point, on: index) {
            select?(field)
            return
        }
        if let place {
            let bounds = page.bounds(for: .cropBox)
            let width = min(600, bounds.width)
            let height = min(160, bounds.height)
            guard width >= 4, height >= 4 else { return }
            let rect = CGRect(x: min(max(point.x, bounds.minX), bounds.maxX - width),
                              y: min(max(point.y - height, bounds.minY), bounds.maxY - height),
                              width: width, height: height)
            place(PDFPlacement(page: index, rect: rect))
        }
    }

    func show(_ location: PDFPlacement?, highlight: Bool) {
        guard shown != location || (marker != nil) != (location != nil && highlight) else { return }
        if let marker { marker.page?.removeAnnotation(marker) }
        marker = nil
        shown = location
        guard let location, let page = document?.page(at: location.page) else { return }
        if highlight {
            let outline = PDFAnnotation(bounds: location.rect, forType: .square, withProperties: nil)
            outline.color = .controlAccentColor
            outline.interiorColor = NSColor.controlAccentColor.withAlphaComponent(0.10)
            page.addAnnotation(outline)
            marker = outline
        }
        go(to: location.rect, on: page)
    }
}

private struct PDFPreview: NSViewRepresentable {
    let document: PDFDocument
    let fields: [PDFSignatureField]
    let focus: PDFPlacement?
    let highlight: Bool
    let select: ((Int) -> Void)?
    let place: ((PDFPlacement) -> Void)?

    func makeNSView(context: Context) -> PlacementPDFView {
        let view = PlacementPDFView()
        view.autoScales = true
        view.displayMode = .singlePageContinuous
        view.addSelectionGesture()
        return view
    }

    func updateNSView(_ view: PlacementPDFView, context: Context) {
        if view.document !== document {
            view.show(nil, highlight: false)
            view.document = document
        }
        view.fields = fields
        view.select = select
        view.place = place
        view.show(focus, highlight: highlight)
    }
}

@MainActor final class PDFSigningWindow: NSObject, NSWindowDelegate {
    private var window: NSWindow?
    private weak var model: DriverModel?

    func show(selection: TokenSigningSelection, model: DriverModel) {
        if let window {
            window.makeKeyAndOrderFront(nil)
            return
        }
        self.model = model
        let window = NSWindow(contentRect: CGRect(x: 0, y: 0, width: 980, height: 740),
                              styleMask: [.titled, .closable, .miniaturizable, .resizable],
                              backing: .buffered, defer: false)
        window.title = "Sign PDF"
        window.contentMinSize = CGSize(width: 780, height: 630)
        window.collectionBehavior.insert(.fullScreenPrimary)
        window.isReleasedWhenClosed = false
        window.delegate = self
        window.contentViewController = NSHostingController(
            rootView: PDFSigningView(selection: selection, model: model,
                                     close: { [weak window] in window?.performClose(nil) })
        )
        self.window = window
        window.center()
        window.makeKeyAndOrderFront(nil)
    }

    func windowShouldClose(_ sender: NSWindow) -> Bool { model?.signingBusy != true }

    func windowWillClose(_ notification: Notification) {
        window?.contentViewController = nil
        window = nil
        model?.signerDidClose()
    }
}

struct PDFSigningView: View {
    let selection: TokenSigningSelection
    @ObservedObject var model: DriverModel
    let close: () -> Void
    @State private var workspace: URL?
    @State private var original: URL?
    @State private var snapshot: URL?
    @State private var document: PDFDocument?
    @State private var fields: [PDFSignatureField] = []
    @State private var selectedIndex: Int?
    @State private var placement: PDFPlacement?
    @State private var pinPrompt = false
    @State private var signatureCheck: SignatureCheck?
    @State private var verificationError: String?
    @State private var detailsOpen = false
    private var busy: Bool { model.signingBusy }
    @State private var status = ""
    @State private var error = false

    private var selectedField: PDFSignatureField? {
        guard let selectedIndex, fields.indices.contains(selectedIndex) else { return nil }
        return fields[selectedIndex]
    }

    private var verificationTarget: VerificationTarget? {
        guard let snapshot, let selectedField, selectedField.signed else { return nil }
        return VerificationTarget(source: snapshot, name: selectedField.name)
    }

    private var fieldPicker: Binding<Int?> {
        Binding(get: { selectedIndex }, set: { index in
            selectedIndex = index
            placement = nil
        })
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            VStack(alignment: .leading, spacing: 4) {
                Text("Sign PDF").font(.title2.bold())
                Text("\(selection.certificate.subject) · \(selection.token) · \(selection.serial)")
                    .foregroundStyle(.secondary).lineLimit(2)
            }
            if let document {
                Picker("Signature location", selection: fieldPicker) {
                    Text("Place on page").tag(nil as Int?)
                    ForEach(fields.indices, id: \.self) { index in Text(fields[index].title).tag(Optional(index)) }
                }.disabled(busy)
                if selectedIndex == nil {
                    Text(placement.map { "Signature placed on page \($0.page + 1)." } ??
                         "Click a page to place a signature or click an existing signature field.")
                        .foregroundStyle(.secondary)
                }
                PDFPreview(document: document, fields: fields, focus: selectedField?.location ?? placement,
                           highlight: selectedField?.signed != true,
                           select: busy ? nil : { fieldPicker.wrappedValue = $0 },
                           place: selectedIndex == nil && !busy ? { placement = $0 } : nil)
                if let field = selectedField, field.signed {
                    signedDetails(field)
                }
                HStack {
                    Button("Close", action: close).keyboardShortcut(.cancelAction).disabled(busy)
                    Button("Open Another PDF…") { openPDF() }.disabled(busy)
                    Text(original?.lastPathComponent ?? "").lineLimit(1).truncationMode(.middle)
                        .foregroundStyle(.secondary)
                    Spacer()
                    if busy { ProgressView().controlSize(.small) }
                    Button { beginSigning() } label: {
                        Text("Sign Now").font(.headline).padding(.horizontal, 24).padding(.vertical, 3)
                    }.buttonStyle(.borderedProminent).controlSize(.large)
                        .disabled(busy || (selectedField?.signed ?? (placement == nil)))
                }
            } else {
                VStack(spacing: 12) {
                    Button { openPDF() } label: {
                        Label("Open PDF…", systemImage: "doc")
                            .font(.headline).padding(.horizontal, 32).padding(.vertical, 8)
                    }
                    .buttonStyle(.borderedProminent).controlSize(.large)
                    .keyboardShortcut(.defaultAction)
                    Button("Cancel", action: close).keyboardShortcut(.cancelAction)
                }
                .disabled(busy)
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
            if !status.isEmpty {
                Text(status).foregroundStyle(error ? Color.red : Color.secondary)
            }
        }.padding(20).frame(minWidth: 780, minHeight: 630)
            .sheet(isPresented: $pinPrompt) {
                TokenPINView(token: selection.token,
                             warning: model.pinRetryStatus(for: selection.serial).warning) { saveSignedPDF(pin: $0) }
            }
            .task(id: verificationTarget) { await checkSignature() }
            .sheet(isPresented: $detailsOpen) {
                if let field = selectedField, let signatureCheck {
                    verificationDetails(field, signatureCheck)
                }
            }
            .onDisappear {
                if let workspace { try? FileManager.default.removeItem(at: workspace) }
            }
    }

    private func signedDetails(_ field: PDFSignatureField) -> some View {
        GroupBox {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(field.signer ?? "Signer unavailable").font(.headline).textSelection(.enabled)
                    if let check = signatureCheck {
                        Label(check.headline, systemImage: check.symbol).foregroundStyle(check.color)
                    } else if let verificationError {
                        Label(verificationError, systemImage: "exclamationmark.shield")
                            .foregroundStyle(.orange)
                    } else {
                        HStack {
                            ProgressView().controlSize(.small)
                            Text("Checking PDF signature and certificate…").foregroundStyle(.secondary)
                        }
                    }
                }
                Spacer()
                Button("Verification Details…") { detailsOpen = true }.disabled(signatureCheck == nil)
            }
        }
    }

    private func verificationDetails(_ field: PDFSignatureField, _ check: SignatureCheck) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            Label(check.headline, systemImage: check.symbol)
                .font(.title3.bold()).foregroundStyle(check.color)
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    LabeledContent("Signed by", value: check.certificate?.subject ?? field.signer ?? "Unavailable")
                    LabeledContent("Certificate issuer", value: check.certificate?.issuer ?? field.issuer ?? "Unavailable")
                    if let serial = check.certificate?.serial {
                        LabeledContent("Certificate serial", value: serial)
                    }
                    if let certificate = check.certificate {
                        if let start = certificate.validFrom, let end = certificate.validUntil {
                            LabeledContent("Certificate validity",
                                           value: "\(start.formatted(date: .abbreviated, time: .omitted)) – \(end.formatted(date: .abbreviated, time: .omitted))")
                        }
                        LabeledContent {
                            Text(certificate.id).font(.caption.monospaced()).multilineTextAlignment(.trailing)
                        } label: {
                            Text("Certificate SHA-256")
                        }
                    }
                    if let date = field.signedAt {
                        let formatted = ISO8601DateFormatter().date(from: date)?
                            .formatted(date: .abbreviated, time: .standard)
                        LabeledContent("Reported signing time", value: formatted ?? date)
                    }
                    Divider()
                    LabeledContent("Signed PDF data", value: check.verification.intact ? "Intact" : "Changed or invalid")
                    LabeledContent("Cryptographic signature", value: check.verification.valid ? "Valid" : "Invalid")
                    LabeledContent("Signature coverage", value: check.verification.coverageDescription)
                    LabeledContent("Changes since signing", value: check.verification.changesDescription)
                    LabeledContent("Certificate key usage",
                                   value: check.verification.certificateUsageAllowsSigning ? "Allows signing" : "Signing disallowed")
                    LabeledContent("Local macOS certificate trust", value: check.trustError == nil ? "Trusted now" : "Unconfirmed")
                    if let trustError = check.trustError { Text(trustError).foregroundStyle(.secondary) }
                    LabeledContent("Trusted timestamp", value: check.verification.timestampPresent ? "Present · Not verified" : "Not embedded")
                    LabeledContent("Online revocation check", value: "Not performed")
                }.textSelection(.enabled)
            }
            Button("Done") { detailsOpen = false }
                .keyboardShortcut(.defaultAction).frame(maxWidth: .infinity, alignment: .trailing)
        }.padding(24).frame(width: 570, height: 460)
    }

    private func checkSignature() async {
        signatureCheck = nil
        verificationError = nil
        guard let target = verificationTarget else { return }
        do {
            let result = try await Task.detached(priority: .utility) {
                let verification = try TokenSigningSession.verify(target)
                let certificate = verification.certificateChain.first.flatMap(TokenCertificate.init)
                return SignatureCheck(verification: verification, certificate: certificate,
                                      trustError: verification.evaluateTrust())
            }.value
            if !Task.isCancelled, verificationTarget == target { signatureCheck = result }
        } catch {
            if !Task.isCancelled, verificationTarget == target {
                verificationError = error.localizedDescription
            }
        }
    }

    private func openPDF() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.pdf]
        guard panel.runModal() == .OK, let source = panel.url?.resolvingSymlinksInPath() else { return }
        model.signingBusy = true
        status = "Opening PDF…"
        error = false
        Task {
            defer { model.signingBusy = false }
            let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("sovereign-pdf-\(UUID().uuidString)")
            do {
                let input = scratch.appendingPathComponent("input.pdf")
                let reply = try await Task.detached(priority: .utility) {
                    try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: false,
                                                            attributes: [.posixPermissions: 0o700])
                    try FileManager.default.copyItem(at: source, to: input)
                    return try TokenSigningSession.inspect(input)
                }.value
                guard let pdf = PDFDocument(url: input), let fields = reply.fields else {
                    throw NativeDriver.SetupError("The PDF could not be opened.")
                }
                if let workspace { try? FileManager.default.removeItem(at: workspace) }
                workspace = scratch
                original = source
                snapshot = input
                document = pdf
                self.fields = fields
                selectedIndex = fields.firstIndex { !$0.signed } ?? fields.indices.first
                placement = nil
                status = ""
            } catch {
                try? FileManager.default.removeItem(at: scratch)
                status = error.localizedDescription
                self.error = true
            }
        }
    }

    private func beginSigning() {
        if model.unlockedSerial == selection.serial {
            saveSignedPDF()
        } else if model.pinRetryStatus(for: selection.serial).locked {
            status = model.pinRetryStatus(for: selection.serial).failureWarning
            error = true
        } else {
            pinPrompt = true
        }
    }

    private func saveSignedPDF(pin: String? = nil) {
        guard let workspace, let original, let snapshot else { return }
        let output = workspace.appendingPathComponent("signed-\(UUID().uuidString).pdf")
        var parameters: [String: Any] = [
            "action": "sign", "input": snapshot.path, "output": output.path,
            "serial": selection.serial, "fingerprint": selection.certificate.id
        ]
        if let selectedField, !selectedField.signed { parameters["field"] = selectedField.name }
        else if let placement { parameters["page"] = placement.page; parameters["box"] = placement.box }
        else { return }

        let previousLocation = selectedField?.location ?? placement
        model.signingBusy = true
        error = false
        status = "Signing with the selected token…"
        Task {
            defer {
                model.signingBusy = false
                if self.snapshot != output { try? FileManager.default.removeItem(at: output) }
            }
            do {
                try await Task.detached(priority: .utility) {
                    try Self.checkForChanges(original, snapshot)
                }.value
                if let pin { try await model.unlock(serial: selection.serial, pin: pin) }
                let request = try JSONSerialization.data(withJSONObject: parameters)
                let reply = try await model.sign(request)
                if reply.requiresPIN == true {
                    status = "The token session ended. Check that the selected token is connected."
                    pinPrompt = pin == nil
                    return
                }
                guard reply.signed == true, let fields = reply.fields, let pdf = PDFDocument(url: output) else {
                    throw NativeDriver.SetupError("The signed PDF could not be opened.")
                }
                try await Task.detached(priority: .utility) {
                    try Self.replacePDF(original, snapshot: snapshot, output: output)
                }.value
                self.snapshot = output
                document = pdf
                self.fields = fields
                selectedIndex = fields.firstIndex { $0.name == reply.field && $0.location == previousLocation }
                    ?? fields.firstIndex { $0.name == reply.field }
                placement = nil
                status = "Signed and saved to the original PDF."
                try? FileManager.default.removeItem(at: snapshot)
            } catch {
                status = error.localizedDescription
                self.error = true
            }
        }
    }

    nonisolated private static func checkForChanges(_ original: URL, _ snapshot: URL) throws {
        guard FileManager.default.contentsEqual(atPath: original.path, andPath: snapshot.path) else {
            throw NativeDriver.SetupError("The PDF changed on disk. Reopen it before signing.")
        }
    }

    nonisolated private static func replacePDF(_ original: URL, snapshot: URL, output: URL) throws {
        let fm = FileManager.default
        let stage = original.deletingLastPathComponent().appendingPathComponent(".sovereign-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: stage) }
        try fm.copyItem(at: output, to: stage)
        var coordinationError: NSError?
        var writeError: Error?
        NSFileCoordinator().coordinate(writingItemAt: original, options: .forReplacing,
                                       error: &coordinationError) { destination in
            do {
                try checkForChanges(destination, snapshot)
                if copyfile(destination.path, stage.path, nil, copyfile_flags_t(COPYFILE_METADATA)) != 0 {
                    throw NativeDriver.SetupError("Could not preserve the PDF’s file attributes.")
                }
                try fm.setAttributes([.modificationDate: Date()], ofItemAtPath: stage.path)
                if rename(stage.path, destination.path) != 0 {
                    throw NativeDriver.SetupError("Could not replace the original PDF. Check the folder’s permissions.")
                }
            } catch { writeError = error }
        }
        if let error = coordinationError ?? writeError { throw error }
    }
}
