import AppKit
import PDFKit
import SwiftUI
import UniformTypeIdentifiers

struct TokenSigningSelection: Identifiable {
    let id = UUID()
    let token: String
    let serial: String
    let certificate: TokenCertificate
}

private struct PDFReply: Decodable {
    let fields: [String]?
    let signed: Bool?
    let error: String?
}

private struct PDFPlacement {
    let page: Int
    let rect: CGRect

    var box: [Int] {
        [Int(ceil(rect.minX)), Int(ceil(rect.minY)), Int(floor(rect.maxX)), Int(floor(rect.maxY))]
    }
}

private final class PlacementPDFView: PDFView {
    var didPlace: ((PDFPlacement) -> Void)?
    private var marker: PDFAnnotation?

    override func mouseDown(with event: NSEvent) {
        let location = convert(event.locationInWindow, from: nil)
        guard let page = page(for: location, nearest: false), let document else {
            super.mouseDown(with: event)
            return
        }
        let point = convert(location, to: page)
        guard let didPlace else {
            // The preview is read-only. The saved signature is an incremental update to its original bytes.
            if page.annotation(at: point)?.type != "Widget" { super.mouseDown(with: event) }
            return
        }
        let bounds = page.bounds(for: .cropBox)
        let width = min(180, bounds.width)
        let height = min(54, bounds.height)
        guard width >= 4, height >= 4 else { return }
        let rect = CGRect(x: min(max(point.x, bounds.minX), bounds.maxX - width),
                          y: min(max(point.y - height, bounds.minY), bounds.maxY - height),
                          width: width, height: height)
        clearMarker()
        let outline = PDFAnnotation(bounds: rect, forType: .square, withProperties: nil)
        outline.color = .controlAccentColor
        outline.interiorColor = NSColor.controlAccentColor.withAlphaComponent(0.16)
        page.addAnnotation(outline)
        marker = outline
        didPlace(PDFPlacement(page: document.index(for: page), rect: rect))
    }

    func clearMarker() {
        if let marker { marker.page?.removeAnnotation(marker) }
        marker = nil
    }
}

private struct PDFPreview: NSViewRepresentable {
    let document: PDFDocument
    let place: ((PDFPlacement) -> Void)?

    func makeNSView(context: Context) -> PlacementPDFView {
        let view = PlacementPDFView()
        view.autoScales = true
        view.displayMode = .singlePageContinuous
        return view
    }

    func updateNSView(_ view: PlacementPDFView, context: Context) {
        if view.document !== document {
            view.clearMarker()
            view.document = document
        }
        view.didPlace = place
        if place == nil { view.clearMarker() }
    }
}

struct PDFSigningView: View {
    let selection: TokenSigningSelection
    @Environment(\.dismiss) private var dismiss
    @State private var workspace: URL?
    @State private var original: URL?
    @State private var document: PDFDocument?
    @State private var fields: [String] = []
    @State private var selectedField: String?
    @State private var placement: PDFPlacement?
    @State private var pin = ""
    @State private var busy = false
    @State private var status = ""
    @State private var error = false

    private var helper: URL {
        Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/PDFSigner.app/Contents/MacOS/PDFSigner")
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Sign PDF").font(.title2.bold())
                    Text("\(selection.certificate.subject) · \(selection.token) · \(selection.serial)")
                        .foregroundStyle(.secondary).lineLimit(2)
                }
                Spacer()
                Button(original == nil ? "Open PDF…" : "Choose a different PDF…") { openPDF() }.disabled(busy)
                Button("Done") { dismiss() }.disabled(busy)
            }
            if let document {
                Picker("Signature location", selection: $selectedField) {
                    Text("Place on page").tag(nil as String?)
                    ForEach(fields, id: \.self) { field in Text(field).tag(Optional(field)) }
                }.disabled(busy)
                if selectedField == nil {
                    Text(placement.map { "Signature placed on page \($0.page + 1)." } ??
                         "Click a page to place the signature.").foregroundStyle(.secondary)
                }
                PDFPreview(document: document, place: selectedField == nil && !busy ? { placement = $0 } : nil)
                    .onChange(of: selectedField) { _ in placement = nil }
                HStack {
                    SecureField("Token PIN", text: $pin).frame(maxWidth: 220)
                    Button("Sign and save copy…") { saveSignedPDF() }
                        .buttonStyle(.borderedProminent)
                        .disabled(pin.isEmpty || pin.utf8.count > 128 || (selectedField == nil && placement == nil))
                    if busy { ProgressView().controlSize(.small) }
                }.disabled(busy)
            } else {
                Spacer()
                Label("Choose a PDF to begin", systemImage: "doc")
                    .frame(maxWidth: .infinity).foregroundStyle(.secondary)
                Spacer()
            }
            if !status.isEmpty {
                Text(status).foregroundStyle(error ? Color.red : Color.secondary)
            }
        }.padding(20).frame(minWidth: 780, minHeight: 630)
         .interactiveDismissDisabled(busy)
         .onDisappear {
             pin = ""
             if let workspace { try? FileManager.default.removeItem(at: workspace) }
         }
    }

    private func openPDF() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.pdf]
        guard panel.runModal() == .OK, let source = panel.url else { return }
        busy = true
        status = "Opening PDF…"
        error = false
        pin = ""
        Task {
            defer { busy = false }
            let scratch = FileManager.default.temporaryDirectory.appendingPathComponent("sovereign-pdf-\(UUID().uuidString)")
            do {
                let input = scratch.appendingPathComponent("input.pdf")
                let reply = try await Task.detached(priority: .utility) { [helper] in
                    try FileManager.default.createDirectory(at: scratch, withIntermediateDirectories: false,
                                                            attributes: [.posixPermissions: 0o700])
                    try FileManager.default.copyItem(at: source, to: input)
                    return try Self.request(helper, ["action": "inspect", "input": input.path])
                }.value
                guard let pdf = PDFDocument(url: input), let names = reply.fields else {
                    throw NativeDriver.SetupError("The PDF could not be opened.")
                }
                if let workspace { try? FileManager.default.removeItem(at: workspace) }
                workspace = scratch
                original = source
                document = pdf
                fields = names
                selectedField = names.first
                placement = nil
                status = source.lastPathComponent
            } catch {
                try? FileManager.default.removeItem(at: scratch)
                status = error.localizedDescription
                self.error = true
            }
        }
    }

    private func saveSignedPDF() {
        guard let workspace, let original else { return }
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.pdf]
        panel.nameFieldStringValue = original.deletingPathExtension().lastPathComponent + "-signed.pdf"
        guard panel.runModal() == .OK, let destination = panel.url else { return }
        guard destination.resolvingSymlinksInPath() != original.resolvingSymlinksInPath() else {
            status = "Choose a different file so the original stays intact."
            error = true
            return
        }

        let output = workspace.appendingPathComponent("signed-\(UUID().uuidString).pdf")
        var parameters: [String: Any] = [
            "action": "sign", "input": workspace.appendingPathComponent("input.pdf").path,
            "output": output.path, "module": NativeDriver.module.path,
            "serial": selection.serial, "fingerprint": selection.certificate.id, "pin": pin
        ]
        if let selectedField { parameters["field"] = selectedField }
        else if let placement { parameters["page"] = placement.page; parameters["box"] = placement.box }
        guard let request = try? JSONSerialization.data(withJSONObject: parameters) else { return }
        pin = ""
        busy = true
        error = false
        status = "Signing with the selected token…"

        Task {
            defer {
                busy = false
                try? FileManager.default.removeItem(at: output)
            }
            do {
                try await Task.detached(priority: .utility) { [helper] in
                    try NativeDriver.verify(NativeDriver.module)
                    let reply = try Self.decode(runDataTool(helper, [], input: request))
                    guard reply.signed == true else { throw NativeDriver.SetupError("The PDF was not signed.") }
                    let stage = destination.deletingLastPathComponent().appendingPathComponent(".sovereign-\(UUID().uuidString)")
                    defer { try? FileManager.default.removeItem(at: stage) }
                    try FileManager.default.copyItem(at: output, to: stage)
                    if rename(stage.path, destination.path) != 0 {
                        throw NativeDriver.SetupError("Could not save the signed copy.")
                    }
                }.value
                status = "Signed copy saved as \(destination.lastPathComponent)."
            } catch {
                status = error.localizedDescription
                self.error = true
            }
        }
    }

    nonisolated private static func request(_ helper: URL, _ parameters: [String: Any]) throws -> PDFReply {
        try decode(runDataTool(helper, [], input: JSONSerialization.data(withJSONObject: parameters)))
    }

    nonisolated private static func decode(_ data: Data) throws -> PDFReply {
        let reply = try JSONDecoder().decode(PDFReply.self, from: data)
        if let error = reply.error { throw NativeDriver.SetupError(error) }
        return reply
    }
}
