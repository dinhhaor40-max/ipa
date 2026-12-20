import Foundation
import CryptoKit

struct DecryptedPatchRule: Identifiable, Hashable {
    let id: String
    let operation: String
    let containerKind: String
    let bundleID: String
    let relativePath: String
    let replacementFilename: String
    let replacementData: Data
}

struct DecryptedPatchProject {
    let id: String
    let name: String
    let author: String
    let bundleIdentifiers: [String]
    let rules: [DecryptedPatchRule]
}

struct PatchPackage: Identifiable, Hashable {
    let id: UUID
    let fileURL: URL
    let fileName: String
    let displayName: String
    let author: String
    let targetBundleIDs: [String]
    let ruleCount: Int
    let fileSize: Int64
    let schemaVersion: Int
    let packageID: String
    let isPasswordProtected: Bool
    let publicContentKey: Data
    let keyFingerprint: Data
    let encryptedPayload: Data
    var isEnabled: Bool

    var shortFingerprint: String {
        keyFingerprint.prefix(8).map { String(format: "%02x", $0) }.joined()
    }
}

enum PatchParseError: LocalizedError {
    case invalidMagic
    case invalidPlist
    case passwordProtectedUnsupported
    case missingPublicKey
    case invalidInnerPlist

    var errorDescription: String? {
        switch self {
        case .invalidMagic:
            return "File không đúng định dạng 3105PATCH."
        case .invalidPlist:
            return "Không thể giải mã cấu trúc binary plist."
        case .passwordProtectedUnsupported:
            return "Gói có mật khẩu chưa được hỗ trợ."
        case .missingPublicKey:
            return "Thiếu publicContentKey trong gói."
        case .invalidInnerPlist:
            return "Dữ liệu project sau giải mã không hợp lệ."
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

        var displayName = url.deletingPathExtension().lastPathComponent
        var author = "Unknown"
        var bundleIDs: [String] = []
        var ruleCount = 0

        if !isProtected, pubKey.count == 32, !payload.isEmpty,
           let proj = try? decryptProject(
               schemaVersion: schemaVersion,
               packageID: packageID,
               publicContentKey: pubKey,
               encryptedPayload: payload
           ) {
            if !proj.name.isEmpty { displayName = proj.name }
            if !proj.author.isEmpty { author = proj.author }
            bundleIDs = proj.bundleIdentifiers
            ruleCount = proj.rules.count
        }

        return PatchPackage(
            id: UUID(uuidString: packageID) ?? UUID(),
            fileURL: url,
            fileName: url.deletingPathExtension().lastPathComponent,
            displayName: displayName,
            author: author,
            targetBundleIDs: bundleIDs,
            ruleCount: ruleCount,
            fileSize: fileSize,
            schemaVersion: schemaVersion,
            packageID: packageID,
            isPasswordProtected: isProtected,
            publicContentKey: pubKey,
            keyFingerprint: fingerprint,
            encryptedPayload: payload,
            isEnabled: isEnabled
        )
    }

    static func decryptProject(
        schemaVersion: Int,
        packageID: String,
        publicContentKey: Data,
        encryptedPayload: Data
    ) throws -> DecryptedPatchProject {
        guard publicContentKey.count == 32 else {
            throw PatchParseError.missingPublicKey
        }
        let aad = Data("3105PATCH/v\(schemaVersion)/payload/\(packageID)".utf8)
        let sealedBox = try AES.GCM.SealedBox(combined: encryptedPayload)
        let key = SymmetricKey(data: publicContentKey)
        let plaintext = try AES.GCM.open(sealedBox, using: key, authenticating: aad)

        var format = PropertyListSerialization.PropertyListFormat.binary
        guard let inner = try PropertyListSerialization.propertyList(
            from: plaintext,
            options: [],
            format: &format
        ) as? [String: Any],
        let proj = inner["project"] as? [String: Any] else {
            throw PatchParseError.invalidInnerPlist
        }

        let projID = proj["id"] as? String ?? packageID
        let name = proj["name"] as? String ?? ""
        let author = proj["author"] as? String ?? ""
        let bundleIdentifiers = proj["bundleIdentifiers"] as? [String] ?? []
        let rawRules = proj["rules"] as? [[String: Any]] ?? []

        let rules: [DecryptedPatchRule] = rawRules.compactMap { r in
            guard let id = r["id"] as? String,
                  let bundleID = r["bundleID"] as? String,
                  let relPath = r["relativePath"] as? String,
                  let repData = r["replacementData"] as? Data else {
                return nil
            }
            return DecryptedPatchRule(
                id: id,
                operation: r["operation"] as? String ?? "replace",
                containerKind: r["containerKind"] as? String ?? "application",
                bundleID: bundleID,
                relativePath: relPath,
                replacementFilename: r["replacementFilename"] as? String ?? (relPath as NSString).lastPathComponent,
                replacementData: repData
            )
        }

        return DecryptedPatchProject(
            id: projID,
            name: name,
            author: author,
            bundleIdentifiers: bundleIdentifiers,
            rules: rules
        )
    }

    static func decrypt(package: PatchPackage) throws -> DecryptedPatchProject {
        if package.isPasswordProtected {
            throw PatchParseError.passwordProtectedUnsupported
        }
        return try decryptProject(
            schemaVersion: package.schemaVersion,
            packageID: package.packageID,
            publicContentKey: package.publicContentKey,
            encryptedPayload: package.encryptedPayload
        )
    }
}

private struct BackupManifestEntry: Codable {
    let ruleID: String
    let bundleID: String
    let relativePath: String
    let originalExisted: Bool
}

@MainActor
final class PatchLibraryStore: ObservableObject {
    @Published var packages: [PatchPackage] = []
    @Published var searchText: String = ""
    @Published var statusMessage: String?

    private let fm = FileManager.default
    private let enabledKey = "pm3105.appliedPackages.v2"

    var patchesDirectory: URL {
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let dir = docs.appendingPathComponent("Patches", isDirectory: true)
        if !fm.fileExists(atPath: dir.path) {
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        return dir
    }

    private var backupsDirectory: URL {
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let dir = docs.appendingPathComponent("Backups", isDirectory: true)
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
            $0.displayName.localizedCaseInsensitiveContains(q) ||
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
            if var pkg = try? PatchParser.parse(url: url, isEnabled: false) {
                let manifestURL = backupsDirectory
                    .appendingPathComponent(pkg.packageID, isDirectory: true)
                    .appendingPathComponent("manifest.json")
                pkg.isEnabled = enabledIDs.contains(url.lastPathComponent) && fm.fileExists(atPath: manifestURL.path)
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
            let pkg = try PatchParser.parse(url: destURL)
            reload()
            statusMessage = "Đã nhập \(pkg.displayName) (\(pkg.ruleCount) rule)"
        } catch {
            try? fm.removeItem(at: destURL)
            statusMessage = "Lỗi nhập file: \(error.localizedDescription)"
        }
    }

    func toggle(_ package: PatchPackage) {
        guard let idx = packages.firstIndex(where: { $0.id == package.id }) else { return }
        if !packages[idx].isEnabled {
            do {
                let count = try apply(package: packages[idx])
                packages[idx].isEnabled = true
                persistEnabledState()
                statusMessage = "Đã áp dụng \(packages[idx].displayName) (\(count) tệp)"
            } catch {
                statusMessage = "Áp dụng thất bại: \(error.localizedDescription)"
            }
        } else {
            do {
                let count = try restore(package: packages[idx])
                packages[idx].isEnabled = false
                persistEnabledState()
                statusMessage = "Đã khôi phục gốc \(packages[idx].displayName) (\(count) tệp)"
            } catch {
                statusMessage = "Khôi phục thất bại: \(error.localizedDescription)"
            }
        }
    }

    func delete(_ package: PatchPackage) {
        if package.isEnabled {
            _ = try? restore(package: package)
        }
        try? fm.removeItem(at: package.fileURL)
        reload()
        persistEnabledState()
    }

    private func apply(package: PatchPackage) throws -> Int {
        let project = try PatchParser.decrypt(package: package)
        let pkgBackupDir = backupsDirectory.appendingPathComponent(package.packageID, isDirectory: true)
        if !fm.fileExists(atPath: pkgBackupDir.path) {
            try fm.createDirectory(at: pkgBackupDir, withIntermediateDirectories: true)
        }

        // Route 1: Direct write via ContainerBridge (no PC required)
        if let directCount = try? applyDirect(rules: project.rules, backupDir: pkgBackupDir) {
            return directCount
        }

        // Route 2: Fallback to AirLift (RPPairing + HouseArrest/AFC)
        let grouped = Dictionary(grouping: project.rules, by: \.bundleID)
        var manifest: [BackupManifestEntry] = []
        for (bundleID, rules) in grouped {
            let appliedRows = try AirLiftService.shared.applyRules(
                bundleID: bundleID,
                rules: rules,
                backupDir: pkgBackupDir
            )
            for row in appliedRows {
                manifest.append(BackupManifestEntry(
                    ruleID: row.ruleID,
                    bundleID: bundleID,
                    relativePath: row.relativePath,
                    originalExisted: row.originalExisted
                ))
            }
        }
        let manifestURL = pkgBackupDir.appendingPathComponent("manifest.json")
        if !fm.fileExists(atPath: manifestURL.path) {
            let data = try JSONEncoder().encode(manifest)
            try data.write(to: manifestURL, options: .atomic)
        }
        return manifest.count
    }

    private func applyDirect(rules: [DecryptedPatchRule], backupDir: URL) throws -> Int {
        var manifest: [BackupManifestEntry] = []
        for rule in rules {
            let info = ContainerBridge.shared.resolveContainer(bundleID: rule.bundleID)
            guard let rootPath = info.path else {
                throw NSError(domain: "PatchManager3105", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: "Không mở được container \(rule.bundleID): \(info.statusText)"
                ])
            }
            let targetURL = URL(fileURLWithPath: rootPath).appendingPathComponent(rule.relativePath)
            let parentDir = targetURL.deletingLastPathComponent()
            if !fm.fileExists(atPath: parentDir.path) {
                try fm.createDirectory(at: parentDir, withIntermediateDirectories: true)
            }

            let backupFile = backupDir.appendingPathComponent(rule.id)
            let existed = fm.fileExists(atPath: targetURL.path)
            if existed && !fm.fileExists(atPath: backupFile.path) {
                try fm.copyItem(at: targetURL, to: backupFile)
            }

            // Non-atomic direct write to avoid temp-file/rename sandbox restrictions
            try rule.replacementData.write(to: targetURL, options: [])
            manifest.append(BackupManifestEntry(
                ruleID: rule.id,
                bundleID: rule.bundleID,
                relativePath: rule.relativePath,
                originalExisted: existed
            ))
        }

        let manifestURL = backupDir.appendingPathComponent("manifest.json")
        if !fm.fileExists(atPath: manifestURL.path) {
            let data = try JSONEncoder().encode(manifest)
            try data.write(to: manifestURL, options: .atomic)
        }
        return manifest.count
    }

    private func restore(package: PatchPackage) throws -> Int {
        let pkgBackupDir = backupsDirectory.appendingPathComponent(package.packageID, isDirectory: true)
        let manifestURL = pkgBackupDir.appendingPathComponent("manifest.json")
        guard fm.fileExists(atPath: manifestURL.path),
              let data = try? Data(contentsOf: manifestURL),
              let manifest = try? JSONDecoder().decode([BackupManifestEntry].self, from: data) else {
            return 0
        }

        if let directCount = try? restoreDirect(manifest: manifest, backupDir: pkgBackupDir) {
            try? fm.removeItem(at: pkgBackupDir)
            return directCount
        }

        let grouped = Dictionary(grouping: manifest, by: \.bundleID)
        var restored = 0
        for (bundleID, entries) in grouped {
            let rows = entries.map { ($0.ruleID, $0.relativePath, $0.originalExisted) }
            restored += try AirLiftService.shared.restoreRules(
                bundleID: bundleID,
                entries: rows,
                backupDir: pkgBackupDir
            )
        }
        try? fm.removeItem(at: pkgBackupDir)
        return restored
    }

    private func restoreDirect(manifest: [BackupManifestEntry], backupDir: URL) throws -> Int {
        var restored = 0
        for entry in manifest {
            let info = ContainerBridge.shared.resolveContainer(bundleID: entry.bundleID)
            guard let rootPath = info.path else {
                throw NSError(domain: "PatchManager3105", code: 2)
            }
            let targetURL = URL(fileURLWithPath: rootPath).appendingPathComponent(entry.relativePath)
            let backupFile = backupDir.appendingPathComponent(entry.ruleID)

            if entry.originalExisted, fm.fileExists(atPath: backupFile.path) {
                let orig = try Data(contentsOf: backupFile)
                try orig.write(to: targetURL, options: [])
                restored += 1
            } else if !entry.originalExisted, fm.fileExists(atPath: targetURL.path) {
                try fm.removeItem(at: targetURL)
                restored += 1
            }
        }
        return restored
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
