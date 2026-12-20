import SwiftUI
import UniformTypeIdentifiers
import UIKit

private struct DocumentPicker: UIViewControllerRepresentable {
    let onPick: ([URL]) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onPick: onPick)
    }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: [.item], asCopy: true)
        picker.allowsMultipleSelection = true
        picker.delegate = context.coordinator
        return picker
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPick: ([URL]) -> Void
        init(onPick: @escaping ([URL]) -> Void) { self.onPick = onPick }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            onPick(urls)
        }
    }
}

struct ContentView: View {
    var body: some View {
        TabView {
            LibraryView()
                .tabItem {
                    Label("Thư viện", systemImage: "shippingbox.fill")
                }

            TargetsView()
                .tabItem {
                    Label("Ứng dụng", systemImage: "app.badge.checkmark")
                }

            UtilitiesView()
                .tabItem {
                    Label("Tiện ích", systemImage: "wrench.and.screwdriver.fill")
                }
        }
        .tint(.cyan)
    }
}

struct LibraryView: View {
    @EnvironmentObject private var store: PatchLibraryStore
    @State private var showImporter = false
    @State private var selectedPackage: PatchPackage?

    private static let patchType = UTType(filenameExtension: "3105") ?? .data

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text("THƯ VIỆN CỦA TÔI")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            Text("\(store.packages.count) GÓI · \(store.enabledCount) đang bật")
                                .font(.headline)
                        }
                        Spacer()
                        Button {
                            showImporter = true
                        } label: {
                            Label("Nhập .3105", systemImage: "plus.circle.fill")
                                .font(.subheadline.weight(.semibold))
                        }
                        .buttonStyle(.borderedProminent)
                    }
                    .padding(.vertical, 4)
                }

                if store.filteredPackages.isEmpty {
                    VStack(spacing: 8) {
                        Image(systemName: "tray")
                            .font(.largeTitle)
                            .foregroundStyle(.secondary)
                        Text("Chưa có gói .3105")
                            .font(.headline)
                        Text("Bấm \"Nhập .3105\" hoặc chép file vào thư mục Documents/Patches qua Files/USB.")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 24)
                } else {
                    Section("Danh sách gói") {
                        ForEach(store.filteredPackages) { pkg in
                            PackageRow(
                                package: pkg,
                                onSelect: { selectedPackage = pkg },
                                onToggle: { store.toggle(pkg) }
                            )
                            .swipeActions(edge: .trailing) {
                                Button(role: .destructive) {
                                    store.delete(pkg)
                                } label: {
                                    Label("Xóa", systemImage: "trash")
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("Patch Manager 3105")
            .searchable(text: $store.searchText, prompt: "Tìm mod theo tên...")
            .refreshable {
                store.reload()
            }
            .sheet(isPresented: $showImporter) {
                DocumentPicker { urls in
                    showImporter = false
                    for url in urls {
                        store.importFile(from: url)
                    }
                }
                .ignoresSafeArea()
            }
            .sheet(item: $selectedPackage) { pkg in
                PackageDetailSheet(package: pkg)
            }
            .alert("Thông báo", isPresented: Binding(
                get: { store.statusMessage != nil },
                set: { if !$0 { store.statusMessage = nil } }
            )) {
                Button("Đóng", role: .cancel) {}
            } message: {
                Text(store.statusMessage ?? "")
            }
        }
    }
}

private struct PackageRow: View {
    let package: PatchPackage
    let onSelect: () -> Void
    let onToggle: () -> Void

    var body: some View {
        HStack(spacing: 12) {
            Button(action: onSelect) {
                HStack(spacing: 12) {
                    Image(systemName: package.isEnabled ? "checkmark.seal.fill" : "doc.zipper")
                        .font(.title3)
                        .foregroundStyle(package.isEnabled ? .cyan : .secondary)

                    VStack(alignment: .leading, spacing: 3) {
                        Text(package.displayName)
                            .font(.body.weight(.medium))
                            .foregroundStyle(.primary)
                        Text("\(package.author) · \(package.ruleCount) tệp · \(ByteCountFormatter.string(fromByteCount: package.fileSize, countStyle: .file))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
            }
            .buttonStyle(.plain)

            Toggle("", isOn: Binding(
                get: { package.isEnabled },
                set: { _ in onToggle() }
            ))
            .labelsHidden()
        }
        .padding(.vertical, 2)
    }
}

private struct PackageDetailSheet: View {
    let package: PatchPackage
    @Environment(\.dismiss) private var dismiss
    @State private var project: DecryptedPatchProject?
    @State private var decryptError: String?

    var body: some View {
        NavigationStack {
            List {
                Section("Thông tin gói") {
                    LabeledContent("Tên hiển thị", value: package.displayName)
                    LabeledContent("Tác giả", value: package.author)
                    LabeledContent("Package ID", value: package.packageID)
                    LabeledContent("Schema Version", value: "\(package.schemaVersion)")
                    LabeledContent("Mật khẩu", value: package.isPasswordProtected ? "Có" : "Không")
                    LabeledContent("Kích thước tệp", value: ByteCountFormatter.string(fromByteCount: package.fileSize, countStyle: .file))
                    LabeledContent("Key Fingerprint", value: package.shortFingerprint)
                }

                if let project {
                    Section("Tệp sẽ áp dụng (\(project.rules.count))") {
                        ForEach(project.rules) { rule in
                            VStack(alignment: .leading, spacing: 4) {
                                Text(rule.replacementFilename)
                                    .font(.subheadline.weight(.medium))
                                Text("\(rule.bundleID) · \(rule.operation) · \(ByteCountFormatter.string(fromByteCount: Int64(rule.replacementData.count), countStyle: .file))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Text(rule.relativePath)
                                    .font(.caption2)
                                    .foregroundStyle(.tertiary)
                                    .textSelection(.enabled)
                            }
                            .padding(.vertical, 2)
                        }
                    }
                } else if let decryptError {
                    Section("Giải mã") {
                        Text(decryptError)
                            .font(.footnote)
                            .foregroundStyle(.red)
                    }
                }
            }
            .navigationTitle("Chi tiết gói")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Đóng") { dismiss() }
                }
            }
            .onAppear {
                do {
                    project = try PatchParser.decrypt(package: package)
                } catch {
                    decryptError = error.localizedDescription
                }
            }
        }
    }
}

struct TargetsView: View {
    private let knownTargets = [
        ("Free Fire VN", "com.garena.ffvn"),
        ("Free Fire Thường", "com.dts.freefireth"),
        ("Free Fire MAX", "com.dts.freefiremax")
    ]

    @State private var resolved: [String: ResolvedContainerInfo] = [:]
    @State private var selectedInfo: ResolvedContainerInfo?

    var body: some View {
        NavigationStack {
            List {
                Section("Ứng dụng mục tiêu") {
                    ForEach(knownTargets, id: \.1) { name, bundleID in
                        let info = resolved[bundleID]
                        Button {
                            let refreshed = ContainerBridge.shared.resolveContainer(bundleID: bundleID)
                            resolved[bundleID] = refreshed
                            selectedInfo = refreshed
                        } label: {
                            HStack {
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(name)
                                        .font(.body.weight(.medium))
                                        .foregroundStyle(.primary)
                                    Text(bundleID)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                    if let p = info?.path {
                                        Text(p)
                                            .font(.caption2)
                                            .foregroundStyle(.tertiary)
                                            .lineLimit(1)
                                    }
                                }
                                Spacer()
                                Text(info?.statusText ?? "Chạm để kiểm tra")
                                    .font(.caption2.weight(.semibold))
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(
                                        (info?.hasSandboxToken == true ? Color.cyan : Color.secondary).opacity(0.2),
                                        in: Capsule()
                                    )
                            }
                        }
                    }
                }

                Section("Cơ chế truy cập container") {
                    Text("Sử dụng libsystem_containermanager.dylib (container_query_* + container_copy_sandbox_token + sandbox_extension_consume) với định danh com.apple.mobile.MobileHouseArrest.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle("Ứng dụng mục tiêu")
            .onAppear {
                for (_, bundleID) in knownTargets {
                    resolved[bundleID] = ContainerBridge.shared.resolveContainer(bundleID: bundleID)
                }
            }
            .refreshable {
                for (_, bundleID) in knownTargets {
                    resolved[bundleID] = ContainerBridge.shared.resolveContainer(bundleID: bundleID)
                }
            }
            .sheet(item: $selectedInfo) { info in
                NavigationStack {
                    List {
                        Section("Thông tin container") {
                            LabeledContent("Bundle ID", value: info.bundleID)
                            LabeledContent("Trạng thái", value: info.statusText)
                            LabeledContent("Sandbox Token", value: info.hasSandboxToken ? "Đã kích hoạt" : "Không có")
                            if let p = info.path {
                                Text(p)
                                    .font(.caption)
                                    .textSelection(.enabled)
                            }
                        }
                        Section("Thư mục Documents (\(info.documentsItems.count))") {
                            if info.documentsItems.isEmpty {
                                Text("Trống hoặc chưa có quyền đọc.")
                                    .foregroundStyle(.secondary)
                            } else if let rootPath = info.path {
                                let docsPath = (rootPath as NSString).appendingPathComponent("Documents")
                                ForEach(info.documentsItems, id: \.self) { item in
                                    let childPath = (docsPath as NSString).appendingPathComponent(item)
                                    var isDir: ObjCBool = false
                                    let exists = FileManager.default.fileExists(atPath: childPath, isDirectory: &isDir)
                                    if exists && isDir.boolValue {
                                        NavigationLink {
                                            ContainerDirectoryView(title: item, directoryPath: childPath)
                                        } label: {
                                            Label(item, systemImage: "folder.fill")
                                                .font(.caption)
                                        }
                                    } else {
                                        Label(item, systemImage: "doc")
                                            .font(.caption)
                                    }
                                }
                            }
                        }
                    }
                    .navigationTitle("Container")
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            Button("Đóng") { selectedInfo = nil }
                        }
                    }
                }
            }
        }
    }
}

struct ContainerDirectoryView: View {
    let title: String
    let directoryPath: String
    @State private var entries: [(name: String, path: String, isDir: Bool, size: Int64)] = []

    var body: some View {
        List {
            if entries.isEmpty {
                Text("Thư mục trống hoặc không có quyền đọc.")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(entries, id: \.path) { entry in
                    if entry.isDir {
                        NavigationLink {
                            ContainerDirectoryView(title: entry.name, directoryPath: entry.path)
                        } label: {
                            Label(entry.name, systemImage: "folder.fill")
                                .font(.caption)
                        }
                    } else {
                        HStack {
                            Label(entry.name, systemImage: "doc")
                                .font(.caption)
                            Spacer()
                            Text(ByteCountFormatter.string(fromByteCount: entry.size, countStyle: .file))
                                .font(.caption2)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
            }
        }
        .navigationTitle(title)
        .onAppear { load() }
    }

    private func load() {
        let fm = FileManager.default
        let names = (try? fm.contentsOfDirectory(atPath: directoryPath)) ?? []
        entries = names.sorted().map { name in
            let full = (directoryPath as NSString).appendingPathComponent(name)
            var isDir: ObjCBool = false
            _ = fm.fileExists(atPath: full, isDirectory: &isDir)
            let attrs = try? fm.attributesOfItem(atPath: full)
            let sz = (attrs?[.size] as? NSNumber)?.int64Value ?? 0
            return (name, full, isDir.boolValue, sz)
        }
    }
}

struct UtilitiesView: View {
    @EnvironmentObject private var store: PatchLibraryStore
    @ObservedObject private var airLift = AirLiftService.shared
    @State private var alertMessage: String?
    @State private var showPairingPicker = false

    var body: some View {
        NavigationStack {
            List {
                Section("AirLift / RPPairing (Ghi file iOS 27)") {
                    LabeledContent("Trạng thái Pairing", value: airLift.hasPairingFile ? "Sẵn sàng" : "Chưa có")
                    Button {
                        showPairingPicker = true
                    } label: {
                        Label("Nhập file RPPairing (.plist)", systemImage: "key.icloud")
                    }
                    if airLift.hasPairingFile {
                        Button(role: .destructive) {
                            airLift.removePairingFile()
                        } label: {
                            Label("Xoá file Pairing", systemImage: "trash")
                        }
                    }
                }

                Section("Bộ nhớ & Thư mục") {
                    LabeledContent("Thư mục gói", value: "Documents/Patches")
                    LabeledContent("Số gói hợp lệ", value: "\(store.packages.count)")
                    Button {
                        alertMessage = store.clearCache()
                    } label: {
                        Label("Dọn bộ nhớ đệm", systemImage: "trash.circle")
                    }
                }

                Section("Thông tin bản dựng") {
                    LabeledContent("Phiên bản", value: "2.0.0 (idevice_ffi)")
                    LabeledContent("Xác thực Key", value: "Không yêu cầu")
                }
            }
            .navigationTitle("Tiện ích")
            .onAppear {
                airLift.refreshPairingStatus()
            }
            .sheet(isPresented: $showPairingPicker) {
                DocumentPicker { urls in
                    showPairingPicker = false
                    guard let first = urls.first else { return }
                    do {
                        try airLift.importPairingFile(from: first)
                        alertMessage = "Đã nhập RPPairing thành công."
                    } catch {
                        alertMessage = error.localizedDescription
                    }
                }
                .ignoresSafeArea()
            }
            .alert("Thông báo", isPresented: Binding(
                get: { alertMessage != nil },
                set: { if !$0 { alertMessage = nil } }
            )) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(alertMessage ?? "")
            }
        }
    }
}
