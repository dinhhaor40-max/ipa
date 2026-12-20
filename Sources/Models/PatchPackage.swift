import Foundation
import CryptoKit

/// Represents a parsed `.3105` patch package (`3105PATCH\0` + binary plist).
struct PatchPackage: Identifiable, Hashable {
    let id: UUID
    let fileURL: URL
    let fileName: String
    let fileSize: Int64
    let schemaVersion: Int
    let packageID: String
    let isPasswordProtected: Bool
    let publicContentKey: Data
    let keyFingerprint: Data
    let encryptedPayloadSize: Int
    var isEnabled: Bool

    var shortFingerprint: String {
        keyFingerprint.prefix(8).map { String(format: "%02x", $0) }.joined()
    }

    var shortPackageID: String {
        String(packageID.prefix(8))
    }
}

enum PatchParseError: LocalizedError {
    case invalidMagic
    case invalidPlist

    var errorDescription: String? {
        switch self {
        case .invalidMagic:
            return "File không đúng định dạng 3105PATCH."
        case .invalidPlist:
            return "Không thể giải mã cấu trúc binary plist bên trong gói."
        }
    }
}

enum PatchParser {
    static let magic = Data("3105PATCH\0".utf8)

    static func parse(url: URL, isEnabled: Bool = false) throws -> PatchPackage {
        let data = try Data(contentsOf: url)
        guard data.count > magic.count, data.prefix(magic.count) == magic else {
            throw PatchParseError.invalidMagic
        }

        let plistData = data.subdata(in: magic.count..<data.count)
        var format = PropertyListSerialization.PropertyListFormat.binary
        guard let dict = try PropertyListSerialization.propertyList(
            from: plistData,
            options: [],
            format: &format
        ) as? [String: Any] else {
            throw PatchParseError.invalidPlist
        }

        let schemaVersion = dict["schemaVersion"] as? Int ?? 0
        let packageID = dict["packageID"] as? String ?? UUID().uuidString
        let isProtected = dict["isPasswordProtected"] as? Bool ?? false
        let pubKey = dict["publicContentKey"] as? Data ?? Data()
        let fingerprint = dict["keyFingerprint"] as? Data ?? Data()
        let payload = dict["encryptedPayload"] as? Data ?? Data()

        let attrs = try? FileManager.default.attributesOfItem(atPath: url.path)
        let fileSize = (attrs?[.size] as? NSNumber)?.int64Value ?? Int64(data.count)

        return PatchPackage(
            id: UUID(uuidString: packageID) ?? UUID(),
            fileURL: url,
            fileName: url.deletingPathExtension().lastPathComponent,
            fileSize: fileSize,
            schemaVersion: schemaVersion,
            packageID: packageID,
            isPasswordProtected: isProtected,
            publicContentKey: pubKey,
            keyFingerprint: fingerprint,
            encryptedPayloadSize: payload.count,
            isEnabled: isEnabled
        )
    }
}

@MainActor
final class PatchLibraryStore: ObservableObject {
    @Published var packages: [PatchPackage] = []
    @Published var searchText: String = ""
    @Published var statusMessage: String?

    private let fm = FileManager.default
    private let enabledKey = "pm3105.enabledPackageIDs"

    var patchesDirectory: URL {
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let dir = docs.appendingPathComponent("Patches", isDirectory: true)
        if !fm.fileExists(atPath: dir.path) {
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        return dir
    }

    var filteredPackages: [PatchPackage] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return packages }
        return packages.filter {
            $0.fileName.localizedCaseInsensitiveContains(q) ||
            $0.packageID.localizedCaseInsensitiveContains(q)
        }
    }

    var enabledCount: Int {
        packages.filter(\.isEnabled).count
    }

    func reload() {
        let enabledIDs = Set(UserDefaults.standard.stringArray(forKey: enabledKey) ?? [])
        guard let urls = try? fm.contentsOfDirectory(
            at: patchesDirectory,
            includingPropertiesForKeys: [.fileSizeKey],
            options: [.skipsHiddenFiles]
        ) else {
            packages = []
            return
        }

        var loaded: [PatchPackage] = []
        for url in urls where url.pathExtension.lowercased() == "3105" {
            if let pkg = try? PatchParser.parse(url: url, isEnabled: enabledIDs.contains(url.lastPathComponent)) {
                loaded.append(pkg)
            }
        }
        packages = loaded.sorted { $0.fileName.localizedStandardCompare($1.fileName) == .orderedAscending }
    }

    func importFile(from sourceURL: URL) {
        let accessed = sourceURL.startAccessingSecurityScopedResource()
        defer { if accessed { sourceURL.stopAccessingSecurityScopedResource() } }

        let destURL = patchesDirectory.appendingPathComponent(sourceURL.lastPathComponent)
        do {
            if fm.fileExists(atPath: destURL.path) {
                try fm.removeItem(at: destURL)
            }
            try fm.copyItem(at: sourceURL, to: destURL)
            _ = try PatchParser.parse(url: destURL)
            reload()
            statusMessage = "Đã nhập \(sourceURL.lastPathComponent)"
        } catch {
            try? fm.removeItem(at: destURL)
            statusMessage = "Lỗi nhập file: \(error.localizedDescription)"
        }
    }

    func toggle(_ package: PatchPackage) {
        guard let idx = packages.firstIndex(where: { $0.id == package.id }) else { return }
        packages[idx].isEnabled.toggle()
        persistEnabledState()
    }

    func delete(_ package: PatchPackage) {
        try? fm.removeItem(at: package.fileURL)
        reload()
        persistEnabledState()
    }

    func clearCache() -> String {
        let cacheDir = fm.urls(for: .cachesDirectory, in: .userDomainMask).first
        var removed = 0
        if let cacheDir, let items = try? fm.contentsOfDirectory(at: cacheDir, includingPropertiesForKeys: nil) {
            for item in items {
                if (try? fm.removeItem(at: item)) != nil {
                    removed += 1
                }
            }
        }
        return "Đã dọn \(removed) mục bộ nhớ đệm."
    }

    private func persistEnabledState() {
        let names = packages.filter(\.isEnabled).map { $0.fileURL.lastPathComponent }
        UserDefaults.standard.set(names, forKey: enabledKey)
    }
}
