import Foundation
import Darwin

struct ResolvedContainerInfo: Identifiable {
    let id = UUID()
    let bundleID: String
    let path: String?
    let hasSandboxToken: Bool
    let statusText: String
    let documentsItems: [String]
}

final class ContainerBridge {
    static let shared = ContainerBridge()

    private typealias FnQueryCreate = @convention(c) () -> UnsafeMutableRawPointer?
    private typealias FnQuerySetClass = @convention(c) (UnsafeMutableRawPointer, UInt64) -> Void
    private typealias FnQuerySetIdentifiers = @convention(c) (UnsafeMutableRawPointer, UnsafeMutableRawPointer) -> Void
    private typealias FnQuerySetFlags = @convention(c) (UnsafeMutableRawPointer, UInt64) -> Void
    private typealias FnQuerySetPart = @convention(c) (UnsafeMutableRawPointer, UInt64) -> Void
    private typealias FnQueryGetSingle = @convention(c) (UnsafeMutableRawPointer) -> UnsafeMutableRawPointer?
    private typealias FnQueryIterate = @convention(c) (UnsafeMutableRawPointer, @convention(block) (UnsafeMutableRawPointer) -> Bool) -> Bool
    private typealias FnQueryLastError = @convention(c) (UnsafeMutableRawPointer) -> UnsafeMutableRawPointer?
    private typealias FnQueryFree = @convention(c) (UnsafeMutableRawPointer) -> Void
    private typealias FnErrGetMsg = @convention(c) (UnsafeMutableRawPointer) -> UnsafePointer<CChar>?
    private typealias FnErrGetErrno = @convention(c) (UnsafeMutableRawPointer) -> Int32
    private typealias FnObjGetId = @convention(c) (UnsafeMutableRawPointer) -> UnsafePointer<CChar>?
    private typealias FnObjGetPath = @convention(c) (UnsafeMutableRawPointer) -> UnsafePointer<CChar>?
    private typealias FnObjActivate = @convention(c) (UnsafeMutableRawPointer) -> Bool
    private typealias FnCopyToken = @convention(c) (UnsafeMutableRawPointer) -> UnsafeMutablePointer<CChar>?
    private typealias FnObjFree = @convention(c) (UnsafeMutableRawPointer) -> Void
    private typealias FnSandboxConsume = @convention(c) (UnsafePointer<CChar>) -> Int64
    private typealias FnXpcStringCreate = @convention(c) (UnsafePointer<CChar>) -> UnsafeMutableRawPointer?
    private typealias FnXpcArrayEmpty = @convention(c) () -> UnsafeMutableRawPointer?
    private typealias FnXpcArrayAppend = @convention(c) (UnsafeMutableRawPointer, UnsafeMutableRawPointer) -> Void
    private typealias FnXpcRelease = @convention(c) (UnsafeMutableRawPointer) -> Void

    private var handle: UnsafeMutableRawPointer?
    private var fnCreate: FnQueryCreate?
    private var fnSetClass: FnQuerySetClass?
    private var fnSetIdentifiers: FnQuerySetIdentifiers?
    private var fnSetFlags: FnQuerySetFlags?
    private var fnSetPart: FnQuerySetPart?
    private var fnGetSingle: FnQueryGetSingle?
    private var fnIterate: FnQueryIterate?
    private var fnLastError: FnQueryLastError?
    private var fnQueryFree: FnQueryFree?
    private var fnErrMsg: FnErrGetMsg?
    private var fnErrErrno: FnErrGetErrno?
    private var fnGetId: FnObjGetId?
    private var fnGetPath: FnObjGetPath?
    private var fnObjActivate: FnObjActivate?
    private var fnCopyToken: FnCopyToken?
    private var fnObjFree: FnObjFree?
    private var fnConsume: FnSandboxConsume?
    private var fnXpcString: FnXpcStringCreate?
    private var fnXpcArrayEmpty: FnXpcArrayEmpty?
    private var fnXpcArrayAppend: FnXpcArrayAppend?
    private var fnXpcRelease: FnXpcRelease?

    private var consumedHandles: [String: Int64] = [:]

    private init() {
        loadSymbols()
    }

    private func loadSymbols() {
        handle = dlopen("/usr/lib/system/libsystem_containermanager.dylib", RTLD_NOW | RTLD_LOCAL)
        guard let handle else { return }

        fnCreate = load(handle, "container_query_create", FnQueryCreate.self)
        fnSetClass = load(handle, "container_query_set_class", FnQuerySetClass.self)
        fnSetIdentifiers = load(handle, "container_query_set_identifiers", FnQuerySetIdentifiers.self)
        fnSetFlags = load(handle, "container_query_operation_set_flags", FnQuerySetFlags.self)
        fnSetPart = load(handle, "container_query_operation_set_part", FnQuerySetPart.self)
        fnGetSingle = load(handle, "container_query_get_single_result", FnQueryGetSingle.self)
        fnIterate = load(handle, "container_query_iterate_results_sync", FnQueryIterate.self)
        fnLastError = load(handle, "container_query_get_last_error", FnQueryLastError.self)
        fnQueryFree = load(handle, "container_query_free", FnQueryFree.self)
        fnErrMsg = load(handle, "container_error_get_message", FnErrGetMsg.self)
        fnErrErrno = load(handle, "container_error_get_posix_errno", FnErrGetErrno.self)
        fnGetId = load(handle, "container_object_get_identifier", FnObjGetId.self)
        fnGetPath = load(handle, "container_object_get_path", FnObjGetPath.self)
        fnObjActivate = load(handle, "container_object_sandbox_extension_activate", FnObjActivate.self)
        fnCopyToken = load(handle, "container_copy_sandbox_token", FnCopyToken.self)
        fnObjFree = load(handle, "container_object_free", FnObjFree.self)

        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        fnConsume = load(rtldDefault, "sandbox_extension_consume", FnSandboxConsume.self)
        fnXpcString = load(rtldDefault, "xpc_string_create", FnXpcStringCreate.self)
        fnXpcArrayEmpty = load(rtldDefault, "xpc_array_create_empty", FnXpcArrayEmpty.self)
        fnXpcArrayAppend = load(rtldDefault, "xpc_array_append_value", FnXpcArrayAppend.self)
        fnXpcRelease = load(rtldDefault, "xpc_release", FnXpcRelease.self)
    }

    private func load<T>(_ h: UnsafeMutableRawPointer?, _ name: String, _ type: T.Type) -> T? {
        guard let sym = dlsym(h, name) else { return nil }
        return unsafeBitCast(sym, to: type)
    }

    private func formatError(_ query: UnsafeMutableRawPointer) -> String {
        let selfID = Bundle.main.bundleIdentifier ?? "nil"
        guard let err = fnLastError?(query) else {
            return "id=\(selfID) · no_error"
        }
        let code = fnErrErrno?(err) ?? -1
        let msg = fnErrMsg?(err).map { String(cString: $0) } ?? "unknown"
        return "id=\(selfID) · posix=\(code) (\(msg))"
    }

    func resolveContainer(bundleID: String) -> ResolvedContainerInfo {
        guard let fnCreate, let fnSetClass, let fnSetIdentifiers, let fnSetFlags,
              let fnGetSingle, let fnQueryFree, let fnGetPath, let fnCopyToken,
              let fnObjFree, let fnConsume, let fnXpcString else {
            return ResolvedContainerInfo(
                bundleID: bundleID,
                path: nil,
                hasSandboxToken: false,
                statusText: "Thiếu symbol libsystem_containermanager",
                documentsItems: []
            )
        }

        // Strategy 1: exact 3105 sequence: xpc_string_create + flags(0x100000000) + set_part(0)
        if let query = fnCreate() {
            fnSetClass(query, 2)
            if let xpcStr = bundleID.withCString({ fnXpcString($0) }) {
                fnSetIdentifiers(query, xpcStr)
                fnXpcRelease?(xpcStr)
            }
            fnSetFlags(query, 0x100000000)
            fnSetPart?(query, 0)

            if let obj = fnGetSingle(query) {
                let res = buildResult(source: "S1", bundleID: bundleID, obj: obj, fnGetPath: fnGetPath, fnCopyToken: fnCopyToken, fnConsume: fnConsume)
                fnObjFree(obj)
                fnQueryFree(query)
                if res.path != nil { return res }
                if let s2 = tryIterate(bundleID: bundleID, fnCreate: fnCreate, fnSetClass: fnSetClass, fnGetPath: fnGetPath, fnCopyToken: fnCopyToken, fnConsume: fnConsume), s2.path != nil {
                    return s2
                }
                return res
            } else {
                let err1 = formatError(query)
                fnQueryFree(query)

                if let s2 = tryIterate(bundleID: bundleID, fnCreate: fnCreate, fnSetClass: fnSetClass, fnGetPath: fnGetPath, fnCopyToken: fnCopyToken, fnConsume: fnConsume) {
                    return s2
                }

                return ResolvedContainerInfo(
                    bundleID: bundleID,
                    path: nil,
                    hasSandboxToken: false,
                    statusText: "Từ chối: \(err1)",
                    documentsItems: []
                )
            }
        }

        return ResolvedContainerInfo(
            bundleID: bundleID,
            path: nil,
            hasSandboxToken: false,
            statusText: "Không có đường dẫn container",
            documentsItems: []
        )
    }

    private func tryIterate(
        bundleID: String,
        fnCreate: FnQueryCreate,
        fnSetClass: FnQuerySetClass,
        fnGetPath: FnObjGetPath,
        fnCopyToken: FnCopyToken,
        fnConsume: FnSandboxConsume
    ) -> ResolvedContainerInfo? {
        guard let fnIterate, let fnGetId, let fnQueryFree, let q2 = fnCreate() else { return nil }
        defer { fnQueryFree(q2) }
        fnSetClass(q2, 2)
        var matched: ResolvedContainerInfo?
        _ = fnIterate(q2) { obj in
            if let cidPtr = fnGetId(obj), String(cString: cidPtr) == bundleID {
                matched = self.buildResult(source: "S2", bundleID: bundleID, obj: obj, fnGetPath: fnGetPath, fnCopyToken: fnCopyToken, fnConsume: fnConsume)
                return false
            }
            return true
        }
        return matched
    }

    private func buildResult(
        source: String,
        bundleID: String,
        obj: UnsafeMutableRawPointer,
        fnGetPath: FnObjGetPath,
        fnCopyToken: FnCopyToken,
        fnConsume: FnSandboxConsume
    ) -> ResolvedContainerInfo {
        let activated = fnObjActivate?(obj) ?? false
        var tokenConsumed = consumedHandles[bundleID] != nil
        if !tokenConsumed, let tokPtr = fnCopyToken(obj) {
            let h = fnConsume(tokPtr)
            free(tokPtr)
            if h >= 0 {
                consumedHandles[bundleID] = h
                tokenConsumed = true
            }
        }
        let path = fnGetPath(obj).map { String(cString: $0) }

        var items: [String] = []
        if let path {
            let docs = (path as NSString).appendingPathComponent("Documents")
            items = (try? FileManager.default.contentsOfDirectory(atPath: docs)) ?? []
        }

        let status = (path != nil && (tokenConsumed || activated))
            ? "Đã mở quyền container"
            : "\(source): path=\(path != nil) tok=\(tokenConsumed) act=\(activated)"

        return ResolvedContainerInfo(
            bundleID: bundleID,
            path: path,
            hasSandboxToken: tokenConsumed || activated,
            statusText: status,
            documentsItems: items.sorted()
        )
    }
}
