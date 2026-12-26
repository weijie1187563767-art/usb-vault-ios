import SwiftUI
import QuickLook
import UniformTypeIdentifiers
import Foundation

struct PreviewItem: Identifiable {
    let id = UUID()
    let url: URL
}

struct QuickLookView: UIViewControllerRepresentable {
    let url: URL

    func makeCoordinator() -> Coordinator { Coordinator(url: url) }

    func makeUIViewController(context: Context) -> QLPreviewController {
        let controller = QLPreviewController()
        controller.dataSource = context.coordinator
        return controller
    }

    func updateUIViewController(_ controller: QLPreviewController, context: Context) {
        context.coordinator.url = url
        controller.reloadData()
    }

    final class Coordinator: NSObject, QLPreviewControllerDataSource {
        var url: URL
        init(url: URL) { self.url = url }
        func numberOfPreviewItems(in controller: QLPreviewController) -> Int { 1 }
        func previewController(_ controller: QLPreviewController, previewItemAt index: Int) -> QLPreviewItem {
            url as NSURL
        }
    }
}

struct FileItem: Identifiable, Hashable {
    let id: String
    let name: String
    let url: URL
}

struct ContentView: View {
    @State private var folderURL: URL?
    @State private var scopedAccess = false
    @State private var password = ""
    @State private var confirmPassword = ""
    @State private var unlocked = false
    @State private var busy = false
    @State private var statusText = "请选择 U 盘根目录"
    @State private var files: [FileItem] = []
    @State private var showFolderPicker = false
    @State private var showImportPicker = false
    @State private var previewItem: PreviewItem?
    @State private var sessionPassword = ""
    @State private var errorText = ""
    @State private var showError = false
    @State private var infoText = ""
    @State private var showInfo = false

    private let workDir: URL = ContentView.makeWorkDir()

    private var vaultURL: URL? {
        folderURL?.appendingPathComponent(VaultCrypto.vaultFileName)
    }

    private var vaultExists: Bool {
        guard let vaultURL = vaultURL else { return false }
        return FileManager.default.fileExists(atPath: vaultURL.path)
    }

    private var vaultIsOld: Bool {
        guard let vaultURL = vaultURL, vaultExists else { return false }
        return VaultCrypto.looksLikeV1(vaultURL)
    }

    private var canCreate: Bool {
        folderURL != nil && !vaultExists && !busy && password.count >= 8 && password == confirmPassword
    }

    private var canUnlock: Bool {
        folderURL != nil && vaultExists && !busy && !password.isEmpty
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    Text("普通文件留在 U 盘根目录；私密文件保存在一个加密的 UVLT002 文件里。解锁后只在本 App 内显示，锁定后隐藏。")
                        .font(.footnote)
                        .foregroundStyle(.secondary)

                    folderSection
                    passwordSection
                    actionSection
                    statusSection
                    if unlocked { fileSection }
                }
                .padding()
            }
            .navigationTitle("U 盘保险箱")
            .navigationBarTitleDisplayMode(.inline)
        }
        .fileImporter(isPresented: $showFolderPicker, allowedContentTypes: [.folder]) { result in
            handleFolderResult(result)
        }
        .fileImporter(isPresented: $showImportPicker, allowedContentTypes: [.item],
                      allowsMultipleSelection: true) { result in
            handleImportResult(result)
        }
        .sheet(item: $previewItem) { item in
            QuickLookView(url: item.url)
        }
        .alert("出错了", isPresented: $showError) {
            Button("好", role: .cancel) {}
        } message: {
            Text(errorText)
        }
        .alert("提示", isPresented: $showInfo) {
            Button("好", role: .cancel) {}
        } message: {
            Text(infoText)
        }
        .onAppear {
            if !unlocked {
                try? FileManager.default.removeItem(at: workDir)
            }
        }
    }

    // MARK: - 界面片段

    private var folderSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("U 盘目录").font(.headline)
            Text(folderURL?.lastPathComponent ?? "尚未选择")
                .font(.body)
                .foregroundStyle(folderURL == nil ? .secondary : .primary)
                .lineLimit(2)
            Button {
                showFolderPicker = true
            } label: {
                Label("选择 U 盘目录", systemImage: "externaldrive")
            }
            .buttonStyle(.bordered)
            .disabled(busy || unlocked)
            if vaultExists {
                Text(vaultIsOld ? "检测到旧版 UVLT001 保险箱，需先在电脑端升级为 v2。" : "已检测到保险箱 SystemVolumeInfo.dat")
                    .font(.caption)
                    .foregroundStyle(vaultIsOld ? .orange : .green)
            }
        }
    }

    private var passwordSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("保险箱密码").font(.headline)
            SecureField("至少 8 个字符", text: $password)
                .textContentType(.password)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
                .padding(10)
                .background(Color(.secondarySystemBackground))
                .clipShape(RoundedRectangle(cornerRadius: 8))
                .disabled(busy || unlocked)
            if folderURL != nil && !vaultExists {
                SecureField("再输入一次密码（创建时）", text: $confirmPassword)
                    .textContentType(.newPassword)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .padding(10)
                    .background(Color(.secondarySystemBackground))
                    .clipShape(RoundedRectangle(cornerRadius: 8))
                    .disabled(busy)
            }
        }
    }

    private var actionSection: some View {
        VStack(spacing: 10) {
            if !unlocked {
                if vaultExists {
                    Button {
                        unlock()
                    } label: {
                        Label(busy ? "处理中…" : "解锁并显示私密文件", systemImage: "lock.open")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!canUnlock || vaultIsOld)
                } else {
                    Button {
                        createVault()
                    } label: {
                        Label(busy ? "处理中…" : "创建保险箱", systemImage: "plus.circle")
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(!canCreate)
                }
            } else {
                Button {
                    showImportPicker = true
                } label: {
                    Label("导入文件…", systemImage: "square.and.arrow.down")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.bordered)
                .disabled(busy)

                Button {
                    lock()
                } label: {
                    Label(busy ? "正在加密…" : "锁定并隐藏", systemImage: "lock")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(.borderedProminent)
                .disabled(busy)
            }
        }
    }

    private var statusSection: some View {
        VStack(alignment: .leading, spacing: 6) {
            if busy {
                ProgressView()
            }
            Text(statusText)
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
    }

    private var fileSection: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("私密文件（\(files.count)）").font(.headline)
            if files.isEmpty {
                Text("还没有文件，点“导入文件…”添加。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(files) { item in
                    Button {
                        previewItem = PreviewItem(url: item.url)
                    } label: {
                        HStack {
                            Image(systemName: "doc")
                            Text(item.name)
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Spacer()
                            Image(systemName: "eye")
                                .foregroundStyle(.secondary)
                        }
                        .padding(10)
                        .background(Color(.secondarySystemBackground))
                        .clipShape(RoundedRectangle(cornerRadius: 8))
                    }
                    .buttonStyle(.plain)
                }
            }
            Text("文件只暂存在本 App 的沙箱内；锁定后会重新加密回 U 盘并删除明文。")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    // MARK: - 路径与列表

    private static func makeWorkDir() -> URL {
        let base = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first
            ?? FileManager.default.temporaryDirectory
        return base.appendingPathComponent("vault-work", isDirectory: true)
    }

    private func listFiles() -> [FileItem] {
        let fm = FileManager.default
        let base = workDir.standardizedFileURL.path
        guard let enumerator = fm.enumerator(at: workDir, includingPropertiesForKeys: [.isRegularFileKey]) else {
            return []
        }
        var items: [FileItem] = []
        for case let url as URL in enumerator {
            guard let rv = try? url.resourceValues(forKeys: [.isRegularFileKey]), rv.isRegularFile == true else {
                continue
            }
            let full = url.standardizedFileURL.path
            let rel = full.hasPrefix(base + "/") ? String(full.dropFirst(base.count + 1)) : url.lastPathComponent
            items.append(FileItem(id: rel, name: rel, url: url))
        }
        return items.sorted { $0.name.localizedStandardCompare($1.name) == .orderedAscending }
    }

    private func refreshFiles() {
        files = listFiles()
    }

    // MARK: - 动作

    private func handleFolderResult(_ result: Result<URL, Error>) {
        switch result {
        case .success(let url):
            if let old = folderURL, scopedAccess {
                old.stopAccessingSecurityScopedResource()
            }
            scopedAccess = url.startAccessingSecurityScopedResource()
            folderURL = url
            password = ""
            confirmPassword = ""
            let candidate = url.appendingPathComponent(VaultCrypto.vaultFileName)
            if FileManager.default.fileExists(atPath: candidate.path) {
                statusText = VaultCrypto.looksLikeV1(candidate)
                    ? "检测到旧版保险箱，请先在电脑端升级为 v2。"
                    : "已选择目录，输入密码后解锁。"
            } else {
                statusText = "此目录还没有保险箱，输入两次密码后创建。"
            }
        case .failure(let error):
            if (error as NSError).code != NSUserCancelledError {
                alertError("选择目录失败：\(error.localizedDescription)")
            }
        }
    }

    private func handleImportResult(_ result: Result<[URL], Error>) {
        switch result {
        case .success(let urls):
            guard unlocked, !urls.isEmpty else { return }
            let dir = workDir
            busy = true
            statusText = "正在导入…"
            DispatchQueue.global(qos: .userInitiated).async {
                var copied = 0
                var failures: [String] = []
                for url in urls {
                    do {
                        try ContentView.copyIntoWork(url, workDir: dir)
                        copied += 1
                    } catch {
                        failures.append("\(url.lastPathComponent): \(error.localizedDescription)")
                    }
                }
                let items = self.listFilesInBackground()
                DispatchQueue.main.async {
                    busy = false
                    files = items
                    if failures.isEmpty {
                        statusText = "已导入 \(copied) 个文件。锁定时会加密写回 U 盘。"
                    } else {
                        statusText = "已导入 \(copied) 个文件，\(failures.count) 个失败。"
                        alertError(failures.joined(separator: "\n"))
                    }
                }
            }
        case .failure(let error):
            if (error as NSError).code != NSUserCancelledError {
                alertError("选择文件失败：\(error.localizedDescription)")
            }
        }
    }

    private func listFilesInBackground() -> [FileItem] {
        return listFiles()
    }

    private static func copyIntoWork(_ url: URL, workDir: URL) throws {
        let fm = FileManager.default
        let ok = url.startAccessingSecurityScopedResource()
        defer { if ok { url.stopAccessingSecurityScopedResource() } }
        let stem = url.deletingPathExtension().lastPathComponent
        let ext = url.pathExtension
        var target = workDir.appendingPathComponent(url.lastPathComponent)
        var index = 1
        while fm.fileExists(atPath: target.path) {
            let name = ext.isEmpty ? "\(stem)_\(index)" : "\(stem)_\(index).\(ext)"
            target = workDir.appendingPathComponent(name)
            index += 1
        }
        try fm.copyItem(at: url, to: target)
    }

    private func createVault() {
        guard let vaultURL = vaultURL, let folderURL = folderURL else { return }
        guard password.count >= 8 else {
            alertError("密码至少需要 8 个字符。")
            return
        }
        guard password == confirmPassword else {
            alertError("两次输入的密码不一致。")
            return
        }
        let pwd = password
        busy = true
        statusText = "正在创建保险箱…"
        DispatchQueue.global(qos: .userInitiated).async {
            let result: Result<Void, Error> = Result { try VaultCrypto.createEmptyVault(at: vaultURL, password: pwd) }
            DispatchQueue.main.async {
                busy = false
                switch result {
                case .success:
                    password = ""
                    confirmPassword = ""
                    statusText = "保险箱已创建（位于 \(folderURL.lastPathComponent)）。输入密码后解锁即可导入文件。"
                    alertInfo("保险箱已创建。密码无法找回，请自行牢记。")
                case .failure(let error):
                    alertError(failureText("创建失败", error))
                }
            }
        }
    }

    private func unlock() {
        guard let vaultURL = vaultURL else { return }
        if VaultCrypto.looksLikeV1(vaultURL) {
            alertError("这是旧版 UVLT001 保险箱，iPhone 无法直接打开。请先在电脑端用新版工具解锁并锁定一次，升级为 v2。")
            return
        }
        let pwd = password
        let dir = workDir
        busy = true
        statusText = "正在解锁…"
        DispatchQueue.global(qos: .userInitiated).async {
            let result: Result<[FileItem], Error> = Result { () -> [FileItem] in
                let fm = FileManager.default
                if fm.fileExists(atPath: dir.path) {
                    try fm.removeItem(at: dir)
                }
                try VaultCrypto.extract(vaultURL: vaultURL, to: dir, password: pwd)
                return self.listFilesInBackground()
            }
            DispatchQueue.main.async {
                busy = false
                switch result {
                case .success(let items):
                    sessionPassword = pwd
                    password = ""
                    confirmPassword = ""
                    unlocked = true
                    files = items
                    statusText = "已解锁（明文仅在本 App 沙箱内）。用完请点“锁定并隐藏”。"
                case .failure(let error):
                    try? FileManager.default.removeItem(at: dir)
                    if let vaultError = error as? VaultError, case .wrongPassword = vaultError {
                        alertError("密码错误，或保险箱文件已损坏。")
                    } else {
                        alertError(failureText("解锁失败", error))
                    }
                }
            }
        }
    }

    private func lock() {
        guard unlocked, let vaultURL = vaultURL else { return }
        let pwd = sessionPassword
        let dir = workDir
        busy = true
        statusText = "正在加密并写回 U 盘…"
        DispatchQueue.global(qos: .userInitiated).async {
            let result: Result<Void, Error> = Result { try VaultCrypto.encryptDirectory(root: dir, to: vaultURL, password: pwd) }
            DispatchQueue.main.async {
                busy = false
                switch result {
                case .success:
                    try? FileManager.default.removeItem(at: dir)
                    files = []
                    unlocked = false
                    sessionPassword = ""
                    statusText = "已锁定并隐藏。U 盘上只剩普通文件和密文保险箱。"
                case .failure(let error):
                    alertError("锁定失败，保险箱未被修改，明文仍在本 App 沙箱内，请重试。\n\(error.localizedDescription)")
                }
            }
        }
    }

    private func failureText(_ prefix: String, _ error: Error) -> String {
        return "\(prefix)：\(error.localizedDescription)"
    }

    private func alertError(_ text: String) {
        errorText = text
        showError = true
    }

    private func alertInfo(_ text: String) {
        infoText = text
        showInfo = true
    }
}
