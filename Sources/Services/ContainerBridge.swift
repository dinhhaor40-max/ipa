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
    private typealias FnQueryGetSingle = @convention(c) (UnsafeMutableRawPointer) -> UnsafeMutableRawPointer?
    private typealias FnQueryFree = @convention(c) (UnsafeMutableRawPointer) -> Void
    private typealias FnObjGetPath = @convention(c) (UnsafeMutableRawPointer) -> UnsafePointer<CChar>?
    private typealias FnCopyToken = @convention(c) (UnsafeMutableRawPointer) -> UnsafeMutablePointer<CChar>?
    private typealias FnObjFree = @convention(c) (UnsafeMutableRawPointer) -> Void
    private typealias FnSandboxConsume = @convention(c) (UnsafePointer<CChar>) -> Int64
    private typealias FnXpcStringCreate = @convention(c) (UnsafePointer<CChar>) -> UnsafeMutableRawPointer?
    private typealias FnXpcRelease = @convention(c) (UnsafeMutableRawPointer) -> Void

    private var handle: UnsafeMutableRawPointer?
    private var fnCreate: FnQueryCreate?
    private var fnSetClass: FnQuerySetClass?
    private var fnSetIdentifiers: FnQuerySetIdentifiers?
    private var fnSetFlags: FnQuerySetFlags?
    private var fnGetSingle: FnQueryGetSingle?
    private var fnQueryFree: FnQueryFree?
    private var fnGetPath: FnObjGetPath?
    private var fnCopyToken: FnCopyToken?
    private var fnObjFree: FnObjFree?
    private var fnConsume: FnSandboxConsume?
    private var fnXpcString: FnXpcStringCreate?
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
        fnGetSingle = load(handle, "container_query_get_single_result", FnQueryGetSingle.self)
        fnQueryFree = load(handle, "container_query_free", FnQueryFree.self)
        fnGetPath = load(handle, "container_object_get_path", FnObjGetPath.self)
        fnCopyToken = load(handle, "container_copy_sandbox_token", FnCopyToken.self)
        fnObjFree = load(handle, "container_object_free", FnObjFree.self)

        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        fnConsume = load(rtldDefault, "sandbox_extension_consume", FnSandboxConsume.self)
        fnXpcString = load(rtldDefault, "xpc_string_create", FnXpcStringCreate.self)
        fnXpcRelease = load(rtldDefault, "xpc_release", FnXpcRelease.self)
    }

    private func load<T>(_ h: UnsafeMutableRawPointer?, _ name: String, _ type: T.Type) -> T? {
        guard let sym = dlsym(h, name) else { return nil }
        return unsafeBitCast(sym, to: type)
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

        guard let query = fnCreate() else {
            return ResolvedContainerInfo(
                bundleID: bundleID,
                path: nil,
                hasSandboxToken: false,
                statusText: "container_query_create thất bại",
                documentsItems: []
            )
        }
        defer { fnQueryFree(query) }

        // Class 2 = Application Data container
        fnSetClass(query, 2)
        if let xpcID = bundleID.withCString({ fnXpcString($0) }) {
            fnSetIdentifiers(query, xpcID)
            fnXpcRelease?(xpcID)
        }
        fnSetFlags(query, 3)

        guard let obj = fnGetSingle(query) else {
            return ResolvedContainerInfo(
                bundleID: bundleID,
                path: nil,
                hasSandboxToken: false,
                statusText: "Không truy vấn được container (từ chối quyền)",
                documentsItems: []
            )
        }
        defer { fnObjFree(obj) }

        let path = fnGetPath(obj).map { String(cString: $0) }
        var tokenConsumed = consumedHandles[bundleID] != nil
        if !tokenConsumed, let tokPtr = fnCopyToken(obj) {
            let h = fnConsume(tokPtr)
            free(tokPtr)
            if h >= 0 {
                consumedHandles[bundleID] = h
                tokenConsumed = true
            }
        }

        var items: [String] = []
        if let path {
            let docs = (path as NSString).appendingPathComponent("Documents")
            items = (try? FileManager.default.contentsOfDirectory(atPath: docs)) ?? []
        }

        let status = (path != nil && tokenConsumed)
            ? "Đã mở quyền container"
            : (path != nil ? "Có đường dẫn, thiếu token" : "Sandbox giới hạn")

        return ResolvedContainerInfo(
            bundleID: bundleID,
            path: path,
            hasSandboxToken: tokenConsumed,
            statusText: status,
            documentsItems: items.sorted()
        )
    }
}
