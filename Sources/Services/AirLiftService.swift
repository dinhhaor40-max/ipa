import Foundation
import Network
import Darwin

enum AirLiftError: LocalizedError {
    case pairingMissing
    case pairingInvalid(String)
    case endpointNotFound
    case ffi(String)

    var errorDescription: String? {
        switch self {
        case .pairingMissing:
            return "Ch\u01b0a c\u00f3 file RPPairing. H\u00e3y nh\u1eadp file pairing ho\u1eb7c gh\u00e9p \u0111\u00f4i Wi-Fi trong tab Ti\u1ec7n \u00edch."
        case .pairingInvalid(let msg):
            return "File RPPairing kh\u00f4ng h\u1ee3p l\u1ec7: \(msg)"
        case .endpointNotFound:
            return "Kh\u00f4ng t\u00ecm th\u1ea5y d\u1ecbch v\u1ee5 _remotepairing-pairable-host._tcp tr\u00ean m\u00e1y (h\u00e3y b\u1eadt Developer Mode & Wi-Fi)."
        case .ffi(let msg):
            return msg
        }
    }
}

final class AirLiftService: ObservableObject {
    static let shared = AirLiftService()

    @Published private(set) var hasPairingFile: Bool = false
    @Published private(set) var lastDiscoveredHost: String?

    private let fm = FileManager.default
    private let hostname = "PatchManager3105"

    var pairingFileURL: URL {
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask)[0]
        let dir = docs.appendingPathComponent("Pairing", isDirectory: true)
        if !fm.fileExists(atPath: dir.path) {
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        }
        return dir.appendingPathComponent("rppairing.plist")
    }

    private init() {
        refreshPairingStatus()
    }

    func refreshPairingStatus() {
        hasPairingFile = fm.fileExists(atPath: pairingFileURL.path)
    }

    func importPairingFile(from url: URL) throws {
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        let data = try Data(contentsOf: url)

        var handle: OpaquePointer?
        let err = data.withUnsafeBytes { rawBuf -> UnsafeMutablePointer<IdeviceFfiError>? in
            guard let base = rawBuf.bindMemory(to: UInt8.self).baseAddress else { return nil }
            return rp_pairing_file_from_bytes(base, UInt(data.count), &handle)
        }
        if let err {
            let msg = ffiMessage(err)
            idevice_error_free(err)
            throw AirLiftError.pairingInvalid(msg)
        }
        guard let handle else {
            throw AirLiftError.pairingInvalid("Handle r\u1ed7ng")
        }
        rp_pairing_file_free(handle)

        if fm.fileExists(atPath: pairingFileURL.path) {
            try fm.removeItem(atPath: pairingFileURL)
        }
        try data.write(to: pairingFileURL, options: .atomic)
        refreshPairingStatus()
    }

    func removePairingFile() {
        try? fm.removeItem(atPath: pairingFileURL)
        refreshPairingStatus()
    }

    private func ffiMessage(_ err: UnsafeMutablePointer<IdeviceFfiError>) -> String {
        let msg = err.pointee.message.map { String(cString: $0) } ?? "FFI error"
        return "\(msg) (code \(err.pointee.code)/\(err.pointee.sub_code))"
    }

    private func discoverSockAddr(timeout: TimeInterval = 4.0) throws -> Data {
        let sem = DispatchSemaphore(value: 0)
        var resolvedAddr: Data?
        let queue = DispatchQueue(label: "pm3105.airlift.bonjour")
        let browser = NWBrowser(for: .bonjour(type: "_remotepairing-pairable-host._tcp", domain: "local."), using: .tcp)

        browser.browseResultsChangedHandler = { results, _ in
            guard resolvedAddr == nil, let first = results.first else { return }
            let conn = NWConnection(to: first.endpoint, using: .tcp)
            conn.stateUpdateHandler = { state in
                if case .ready = state, let path = conn.currentPath,
                   case .hostPort(let host, let port) = path.remoteEndpoint {
                    if let sa = Self.makeSockAddr(host: host, port: port.rawValue) {
                        resolvedAddr = sa
                        conn.cancel()
                        sem.signal()
                    }
                } else if case .failed = state {
                    conn.cancel()
                }
            }
            conn.start(queue: queue)
        }

        browser.start(queue: queue)
        _ = sem.wait(timeout: .now() + timeout)
        browser.cancel()

        if let resolvedAddr {
            return resolvedAddr
        }
        throw AirLiftError.endpointNotFound
    }

    private static func makeSockAddr(host: NWEndpoint.Host, port: UInt16) -> Data? {
        switch host {
        case .ipv4(let addr):
            var sa = sockaddr_in()
            sa.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
            sa.sin_family = sa_family_t(AF_INET)
            sa.sin_port = port.bigEndian
            _ = addr.rawValue.withUnsafeBytes { buf in
                memcpy(&sa.sin_addr, buf.baseAddress!, 4)
            }
            return Data(bytes: &sa, count: MemoryLayout<sockaddr_in>.size)
        case .ipv6(let addr):
            var sa6 = sockaddr_in6()
            sa6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
            sa6.sin6_family = sa_family_t(AF_INET6)
            sa6.sin6_port = port.bigEndian
            _ = addr.rawValue.withUnsafeBytes { buf in
                memcpy(&sa6.sin6_addr, buf.baseAddress!, 16)
            }
            return Data(bytes: &sa6, count: MemoryLayout<sockaddr_in6>.size)
        default:
            return nil
        }
    }

    private func withHouseArrestAFC<T>(bundleID: String, _ body: (OpaquePointer) throws -> T) throws -> T {
        guard fm.fileExists(atPath: pairingFileURL.path) else {
            throw AirLiftError.pairingMissing
        }

        var pairing: OpaquePointer?
        let errRead = pairingFileURL.path.withCString { rp_pairing_file_read($0, &pairing) }
        if let errRead {
            let msg = ffiMessage(errRead)
            idevice_error_free(errRead)
            throw AirLiftError.pairingInvalid(msg)
        }
        guard let pairing else { throw AirLiftError.pairingMissing }
        defer { rp_pairing_file_free(pairing) }

        let saData = try discoverSockAddr()
        var adapter: OpaquePointer?
        var handshake: OpaquePointer?

        let errTunnel = saData.withUnsafeBytes { rawBuf -> UnsafeMutablePointer<IdeviceFfiError>? in
            let ptr = rawBuf.baseAddress!.assumingMemoryBound(to: sockaddr.self)
            return hostname.withCString { hostPtr in
                tunnel_create_rppairing(
                    ptr,
                    socklen_t(saData.count),
                    hostPtr,
                    pairing,
                    nil,
                    nil,
                    &adapter,
                    &handshake
                )
            }
        }
        if let errTunnel {
            let msg = ffiMessage(errTunnel)
            idevice_error_free(errTunnel)
            throw AirLiftError.ffi("Tunnel l\u1ed7i: \(msg)")
        }
        guard let adapter, let handshake else {
            throw AirLiftError.ffi("Kh\u00f4ng t\u1ea1o \u0111\u01b0\u1ee3c tunnel RPPairing")
        }
        defer {
            rsd_handshake_free(handshake)
            _ = adapter_close(adapter)
        }

        var haClient: OpaquePointer?
        if let errHA = house_arrest_client_connect_rsd(adapter, handshake, &haClient) {
            let msg = ffiMessage(errHA)
            idevice_error_free(errHA)
            throw AirLiftError.ffi("HouseArrest connect l\u1ed7i: \(msg)")
        }
        guard let haClient else { throw AirLiftError.ffi("HouseArrest handle r\u1ed7ng") }
        defer { house_arrest_client_free(haClient) }

        var afcClient: OpaquePointer?
        let errVend = bundleID.withCString { bid in
            house_arrest_vend_container(haClient, bid, &afcClient)
        }
        if let errVend {
            let msg = ffiMessage(errVend)
            idevice_error_free(errVend)
            throw AirLiftError.ffi("Vend container \(bundleID) l\u1ed7i: \(msg)")
        }
        guard let afcClient else { throw AirLiftError.ffi("AFC handle r\u1ed7ng") }
        defer { afc_client_free(afcClient) }

        return try body(afcClient)
    }

    func applyRules(bundleID: String, rules: [DecryptedPatchRule], backupDir: URL) throws -> [(ruleID: String, relativePath: String, originalExisted: Bool)] {
        try withHouseArrestAFC(bundleID: bundleID) { afc in
            var results: [(String, String, Bool)] = []
            for rule in rules {
                let remotePath = "/" + rule.relativePath.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
                let backupFile = backupDir.appendingPathComponent(rule.id)

                var existed = false
                if !fm.fileExists(atPath: backupFile.path) {
                    var fileHandle: OpaquePointer?
                    let errOpen = remotePath.withCString { afc_file_open(afc, $0, AfcRdOnly, &fileHandle) }
                    if errOpen == nil, let fh = fileHandle {
                        var dataPtr: UnsafeMutablePointer<UInt8>?
                        var dataLen: UInt = 0
                        let errRead = afc_file_read_entire(fh, &dataPtr, &dataLen)
                        _ = afc_file_close(fh)
                        if errRead == nil, let ptr = dataPtr {
                            let orig = Data(bytes: ptr, count: Int(dataLen))
                            afc_file_read_data_free(ptr, dataLen)
                            try orig.write(to: backupFile, options: .atomic)
                            existed = true
                        } else if let errRead {
                            idevice_error_free(errRead)
                        }
                    } else if let errOpen {
                        idevice_error_free(errOpen)
                    }
                } else {
                    existed = true
                }

                // Ensure parent directories exist
                let parts = remotePath.split(separator: "/").dropLast()
                var cur = ""
                for p in parts {
                    cur += "/\(p)"
                    if let e = cur.withCString({ afc_make_directory(afc, $0) }) {
                        idevice_error_free(e)
                    }
                }

                var writeHandle: OpaquePointer?
                let errWOpen = remotePath.withCString { afc_file_open(afc, $0, AfcWrOnly, &writeHandle) }
                if let errWOpen {
                    let msg = ffiMessage(errWOpen)
                    idevice_error_free(errWOpen)
                    throw AirLiftError.ffi("M\u1edf ghi \(remotePath) l\u1ed7i: \(msg)")
                }
                guard let wh = writeHandle else {
                    throw AirLiftError.ffi("Write handle r\u1ed7ng cho \(remotePath)")
                }

                let errWrite = rule.replacementData.withUnsafeBytes { buf -> UnsafeMutablePointer<IdeviceFfiError>? in
                    guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return nil }
                    return afc_file_write(wh, base, UInt(rule.replacementData.count))
                }
                _ = afc_file_close(wh)
                if let errWrite {
                    let msg = ffiMessage(errWrite)
                    idevice_error_free(errWrite)
                    throw AirLiftError.ffi("Ghi \(remotePath) l\u1ed7i: \(msg)")
                }

                results.append((rule.id, remotePath, existed))
            }
            return results
        }
    }

    func restoreRules(bundleID: String, entries: [(ruleID: String, relativePath: String, originalExisted: Bool)], backupDir: URL) throws -> Int {
        try withHouseArrestAFC(bundleID: bundleID) { afc in
            var count = 0
            for entry in entries {
                let remotePath = "/" + entry.relativePath.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
                let backupFile = backupDir.appendingPathComponent(entry.ruleID)

                if entry.originalExisted, fm.fileExists(atPath: backupFile.path) {
                    let orig = try Data(contentsOf: backupFile)
                    var writeHandle: OpaquePointer?
                    if let e = remotePath.withCString({ afc_file_open(afc, $0, AfcWrOnly, &writeHandle) }) {
                        let msg = ffiMessage(e)
                        idevice_error_free(e)
                        throw AirLiftError.ffi("Kh\u00f4i ph\u1ee5c \(remotePath) l\u1ed7i: \(msg)")
                    }
                    if let wh = writeHandle {
                        let ew = orig.withUnsafeBytes { buf -> UnsafeMutablePointer<IdeviceFfiError>? in
                            guard let base = buf.bindMemory(to: UInt8.self).baseAddress else { return nil }
                            return afc_file_write(wh, base, UInt(orig.count))
                        }
                        _ = afc_file_close(wh)
                        if let ew {
                            let msg = ffiMessage(ew)
                            idevice_error_free(ew)
                            throw AirLiftError.ffi("Ghi kh\u00f4i ph\u1ee5c \(remotePath) l\u1ed7i: \(msg)")
                        }
                        count += 1
                    }
                } else if !entry.originalExisted {
                    if let e = remotePath.withCString({ afc_remove_path(afc, $0) }) {
                        idevice_error_free(e)
                    }
                    count += 1
                }
            }
            return count
        }
    }
}
