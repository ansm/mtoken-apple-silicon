import CryptoKit
import Foundation
import Security

struct TokenDevice: Decodable, Identifiable {
    let slot: Int
    let label: String?
    let manufacturer: String?
    let model: String?
    let serial: String?
    let hardware: String?
    let firmware: String?
    let minPIN: Int?
    let maxPIN: Int?
    let publicTotal: Int?
    let publicFree: Int?
    let flags: Int?
    let reader: String?
    let certificateError: Int?
    var certificates: [Data]?

    var id: String { "\(manufacturer ?? "")|\(model ?? "")|\(serial ?? "")|\(slot)" }
    var title: String { (label?.isEmpty == false ? label : model) ?? "Smart card" }
    var pinStatus: String? {
        guard let flags else { return nil }
        if flags & 0x40000 != 0 { return "Locked" }
        if flags & 0x20000 != 0 { return "Final attempt" }
        if flags & 0x10000 != 0 { return "Attempts running low" }
        if flags & 0x8 == 0 { return "User PIN not initialized" }
        return "No PIN warning reported"
    }

    var publicCertificates: [TokenCertificate] {
        var seen = Set<String>()
        return (certificates ?? []).compactMap(TokenCertificate.init).filter { seen.insert($0.id).inserted }
    }
}

struct TokenCertificate: Identifiable {
    let id: String
    let subject: String
    let issuer: String?
    let serial: String?
    let validFrom: Date?
    let validUntil: Date?

    init?(_ der: Data) {
        guard let certificate = SecCertificateCreateWithData(nil, der as CFData) else { return nil }
        id = SHA256.hash(data: der).map { String(format: "%02x", $0) }.joined()
        subject = (SecCertificateCopySubjectSummary(certificate) as String?) ?? "Certificate"
        let values = SecCertificateCopyValues(certificate, [
            kSecOIDX509V1IssuerName, kSecOIDX509V1ValidityNotBefore, kSecOIDX509V1ValidityNotAfter
        ] as CFArray, nil) as? [String: [String: Any]]
        let names = values?[kSecOIDX509V1IssuerName as String]?[kSecPropertyKeyValue as String] as? [[String: Any]]
        let issuerParts = names?.compactMap { $0[kSecPropertyKeyValue as String] as? String } ?? []
        issuer = issuerParts.isEmpty ? nil : issuerParts.joined(separator: ", ")
        func date(_ key: CFString) -> Date? {
            let value = values?[key as String]?[kSecPropertyKeyValue as String]
            if let date = value as? Date { return date }
            if let seconds = value as? Double { return Date(timeIntervalSinceReferenceDate: seconds) }
            return nil
        }
        validFrom = date(kSecOIDX509V1ValidityNotBefore)
        validUntil = date(kSecOIDX509V1ValidityNotAfter)
        serial = (SecCertificateCopySerialNumberData(certificate, nil) as Data?)?
            .map { String(format: "%02X", $0) }.joined(separator: ":")
    }
}

func runDataTool(_ url: URL, _ arguments: [String], input: Data? = nil) throws -> Data {
    let process = Process()
    let output = Pipe()
    let inputPipe = Pipe()
    process.executableURL = url
    process.arguments = arguments
    process.standardOutput = output
    process.standardError = FileHandle.nullDevice
    if input != nil { process.standardInput = inputPipe }
    try process.run()
    if let input {
        do {
            try inputPipe.fileHandleForWriting.write(contentsOf: input)
            try inputPipe.fileHandleForWriting.close()
        } catch {
            try? inputPipe.fileHandleForWriting.close()
            if process.isRunning { process.terminate() }
            process.waitUntilExit()
            throw error
        }
    }
    let data = output.fileHandleForReading.readDataToEndOfFile()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else {
        throw NativeDriver.SetupError("The helper could not complete the request.")
    }
    return data
}
