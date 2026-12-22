import CryptoKit
import Foundation

struct RunResult {
    let code: Int32
    let output: String
}

func runTool(_ url: URL, _ args: [String]) -> RunResult {
    let process = Process()
    let pipe = Pipe()
    process.executableURL = url
    process.arguments = args
    process.standardOutput = pipe
    process.standardError = pipe
    do {
        try process.run()
        let data = pipe.fileHandleForReading.readDataToEndOfFile()
        process.waitUntilExit()
        return RunResult(code: process.terminationStatus, output: String(decoding: data, as: UTF8.self))
    } catch {
        return RunResult(code: -1, output: error.localizedDescription)
    }
}

enum NativeDriver {
    static let download = URL(string: "https://prodigisign.com/repository/mac-driver.zip")!
    static let distributor = URL(string: "https://prodigisign.com/utilities/")!
    static let name = "libcryptoida_pkcs11_f2.dylib"
    static let module = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        .appendingPathComponent("Sovereign Token Bridge/Native Driver", isDirectory: true)
        .appendingPathComponent(name)
    private static let archiveSHA = "d83a7b975b60209f3964fc6ce8a4e0b889c84f01a95f536f50105de6c93489d7"
    private static let moduleSHA = "b4e1b8d804ebf444b3c1acc7222a27dfb5d42cea7f6c51d3e067bdcbf2bbef0c"
    private static let imageName = "mToken_CryptoID_User.dmg"
    private static let packageName = "mToken_CryptoID_Arm64.pkg"

    struct SetupError: LocalizedError {
        let detail: String
        init(_ detail: String) { self.detail = detail }
        var errorDescription: String? { detail }
    }

    private static func matches(_ url: URL, sizeLimit: Int, digest: String) throws -> Bool {
        let values = try url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey, .fileSizeKey])
        guard values.isRegularFile == true, values.isSymbolicLink != true,
              let size = values.fileSize, size > 0, size <= sizeLimit else { return false }
        let file = try FileHandle(forReadingFrom: url)
        defer { try? file.close() }
        var hash = SHA256()
        var bytesRead = 0
        while let chunk = try file.read(upToCount: 1024 * 1024), !chunk.isEmpty {
            bytesRead += chunk.count
            guard bytesRead <= sizeLimit else { return false }
            hash.update(data: chunk)
        }
        return bytesRead == size && hash.finalize().map { String(format: "%02x", $0) }.joined() == digest
    }

    static func verify(_ library: URL) throws {
        guard try matches(library, sizeLimit: 16 * 1024 * 1024, digest: moduleSHA) else {
            throw SetupError("The library does not match the supported Longmai FIPS 140-2 driver.")
        }
        let result = runTool(URL(fileURLWithPath: "/usr/bin/codesign"), [
            "--verify", "--arch", "arm64", "--strict",
            "-R=anchor apple generic and certificate leaf[subject.OU] = \"4M7RX53G2N\"", library.path
        ])
        guard result.code == 0 else { throw SetupError("macOS could not verify Longmai’s code signature.") }
    }

    static func install(from source: URL, to destination: URL = module) throws {
        let fm = FileManager.default
        let scratch = fm.temporaryDirectory.appendingPathComponent("sovereign-driver-\(UUID().uuidString)", isDirectory: true)
        try fm.createDirectory(at: scratch, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: scratch) }

        let library: URL
        if source.pathExtension.lowercased() == "dylib" {
            try verify(source)
            library = source
        } else {
            let archive = scratch.appendingPathComponent("driver.zip")
            guard try matches(source, sizeLimit: 130 * 1024 * 1024, digest: archiveSHA) else {
                throw SetupError("The ZIP does not match the supported ProDigiSign driver download.")
            }
            try fm.copyItem(at: source, to: archive)
            guard try matches(archive, sizeLimit: 130 * 1024 * 1024, digest: archiveSHA) else {
                throw SetupError("The ZIP changed during import.")
            }
            try run("/usr/bin/unzip", ["-j", "-q", archive.path, "mac/" + imageName, "-d", scratch.path],
                    error: "Could not extract the driver disk image.")
            let mount = scratch.appendingPathComponent("mounted", isDirectory: true)
            let expanded = scratch.appendingPathComponent("expanded", isDirectory: true)
            try fm.createDirectory(at: mount, withIntermediateDirectories: false)
            try run("/usr/bin/hdiutil", ["attach", "-readonly", "-nobrowse", "-noautoopen",
                                         "-mountpoint", mount.path, scratch.appendingPathComponent(imageName).path],
                    error: "macOS could not open the driver disk image.")
            defer { _ = runTool(URL(fileURLWithPath: "/usr/bin/hdiutil"), ["detach", mount.path]) }
            let package = mount.appendingPathComponent("packages/arm/" + packageName)
            try run("/usr/sbin/pkgutil", ["--expand-full", package.path, expanded.path],
                    error: "Could not extract the ARM64 driver package.")
            library = expanded.appendingPathComponent(packageName + "/Payload/usr/local/lib/" + name)
        }

        let folder = destination.deletingLastPathComponent()
        try fm.createDirectory(at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        let folderValues = try folder.resourceValues(forKeys: [.isDirectoryKey, .isSymbolicLinkKey])
        guard folderValues.isDirectory == true, folderValues.isSymbolicLink != true else {
            throw SetupError("The driver storage folder is not a private directory.")
        }
        let staged = folder.appendingPathComponent(".import-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: staged) }
        try fm.copyItem(at: library, to: staged)
        try verify(staged)
        try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: staged.path)
        if rename(staged.path, destination.path) != 0 {
            throw SetupError("Could not save the verified driver in Application Support.")
        }
    }

    private static func run(_ executable: String, _ args: [String], error: String) throws {
        guard runTool(URL(fileURLWithPath: executable), args).code == 0 else { throw SetupError(error) }
    }
}
