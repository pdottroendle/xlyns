import SwiftUI
import WebKit
import UniformTypeIdentifiers
import UIKit

// ============================================================================
// SwiftUI Native Shell + WKWebView + iOS Files / Folder Picker / Share Sheet
// ============================================================================

@MainActor
final class AppViewModel: ObservableObject {
    let engine = AAEngine()
    let webServer: LocalWebServer

    @Published var selectedRole: AARole
    @Published var httpPort: UInt16 = 0
    @Published var serverError: String?
    @Published var keepAwake: Bool = true {
        didSet {
            UIApplication.shared.isIdleTimerDisabled = keepAwake
        }
    }
    @Published var reloadToken = UUID()
    @Published var shareFileURL: URL?

    init() {
        let initialRole = engine.getCurrentRole()
        self.selectedRole = initialRole
        self.webServer = LocalWebServer(engine: engine)
        self.engine.onRoleChanged = { [weak self] newRole in
            Task { @MainActor in
                self?.selectedRole = newRole
                self?.reloadToken = UUID()
            }
        }
    }

    func startServices() {
        UIApplication.shared.isIdleTimerDisabled = keepAwake
        webServer.start(preferredPort: AAConstants.defaultHttpPort) { [weak self] boundPort, err in
            DispatchQueue.main.async {
                guard let self = self else { return }
                if let err = err {
                    self.serverError = err
                } else {
                    self.httpPort = boundPort
                    self.engine.start(httpPort: boundPort)
                }
            }
        }
    }

    func switchRole(to newRole: AARole) {
        guard newRole != selectedRole else { return }
        selectedRole = newRole
        engine.switchRole(to: newRole)
        reloadToken = UUID()
    }
}

struct ContentView: View {
    @ObservedObject var vm: AppViewModel
    @State private var showFilesSheet = false

    var body: some View {
        VStack(spacing: 0) {
            // Compact native iOS toolbar: Role switcher (Service Port / Lighthouse), Files, Keep Awake
            HStack(spacing: 8) {
                Picker("Role", selection: Binding(
                    get: { vm.selectedRole },
                    set: { vm.switchRole(to: $0) }
                )) {
                    Text("Service Port").tag(AARole.servicePort)
                    Text("Lighthouse").tag(AARole.lighthouse)
                }
                .pickerStyle(.segmented)
                .frame(maxWidth: 220)

                Spacer(minLength: 4)

                Button {
                    showFilesSheet = true
                } label: {
                    Label("Files", systemImage: "folder")
                        .font(.caption.weight(.semibold))
                }
                .buttonStyle(.bordered)
                .controlSize(.small)

                Button {
                    vm.keepAwake.toggle()
                } label: {
                    Image(systemName: vm.keepAwake ? "sun.max.fill" : "moon")
                        .foregroundStyle(vm.keepAwake ? Color.orange : Color.secondary)
                }
                .buttonStyle(.bordered)
                .controlSize(.small)
                .accessibilityLabel(vm.keepAwake ? "Keep screen awake enabled" : "Keep screen awake disabled")
            }
            .padding(.horizontal, 10)
            .padding(.vertical, 6)
            .background(Color(UIColor.secondarySystemBackground))

            Divider()

            if let err = vm.serverError {
                VStack(spacing: 12) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .font(.largeTitle)
                        .foregroundStyle(.red)
                    Text("Local Gateway Server Error")
                        .font(.headline)
                    Text(err)
                        .font(.caption)
                        .multilineTextAlignment(.center)
                        .padding(.horizontal)
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity)
            } else if vm.httpPort > 0 {
                AAWebView(
                    url: URL(string: "http://127.0.0.1:\(vm.httpPort)/")!,
                    reloadToken: vm.reloadToken,
                    onDownloadFileId: { downloadId in
                        if let rec = vm.engine.fileManager.getReceivedFile(downloadId: downloadId) {
                            vm.shareFileURL = rec.fullURL
                        }
                    }
                )
            } else {
                ProgressView("Starting AA UDP Engine...")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .sheet(isPresented: $showFilesSheet) {
            AAFilesSheet(vm: vm)
        }
        .sheet(item: Binding(
            get: { vm.shareFileURL.map { IdentifiableURL(url: $0) } },
            set: { vm.shareFileURL = $0?.url }
        )) { wrapped in
            ShareSheet(activityItems: [wrapped.url])
        }
    }
}

private struct IdentifiableURL: Identifiable {
    let id = UUID()
    let url: URL
}

// MARK: - WKWebView Bridge

struct AAWebView: UIViewRepresentable {
    let url: URL
    let reloadToken: UUID
    let onDownloadFileId: (String) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onDownloadFileId: onDownloadFileId)
    }

    func makeUIView(context: Context) -> WKWebView {
        let cfg = WKWebViewConfiguration()
        cfg.allowsInlineMediaPlayback = true
        let webView = WKWebView(frame: .zero, configuration: cfg)
        webView.navigationDelegate = context.coordinator
        webView.uiDelegate = context.coordinator
        webView.scrollView.keyboardDismissMode = .interactive
        context.coordinator.lastToken = reloadToken
        webView.load(URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData))
        return webView
    }

    func updateUIView(_ webView: WKWebView, context: Context) {
        if context.coordinator.lastToken != reloadToken {
            context.coordinator.lastToken = reloadToken
            webView.load(URLRequest(url: url, cachePolicy: .reloadIgnoringLocalCacheData))
        }
    }

    final class Coordinator: NSObject, WKNavigationDelegate, WKUIDelegate {
        var lastToken = UUID()
        let onDownloadFileId: (String) -> Void

        init(onDownloadFileId: @escaping (String) -> Void) {
            self.onDownloadFileId = onDownloadFileId
        }

        func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
            if let reqUrl = navigationAction.request.url, reqUrl.path.hasPrefix("/ring-file-download/") {
                let raw = String(reqUrl.path.dropFirst("/ring-file-download/".count))
                let downloadId = raw.removingPercentEncoding ?? raw
                DispatchQueue.main.async {
                    self.onDownloadFileId(downloadId)
                }
                decisionHandler(.cancel)
                return
            }
            decisionHandler(.allow)
        }

        func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String, initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
            let alert = UIAlertController(title: "AA Service Port", message: message, preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "OK", style: .default) { _ in completionHandler() })
            if let vc = topViewController() {
                vc.present(alert, animated: true)
            } else {
                completionHandler()
            }
        }

        private func topViewController() -> UIViewController? {
            guard let scene = UIApplication.shared.connectedScenes.first as? UIWindowScene,
                  let root = (scene.keyWindow ?? scene.windows.first(where: { $0.isKeyWindow }))?.rootViewController else {
                return nil
            }
            var top = root
            while let presented = top.presentedViewController {
                top = presented
            }
            return top
        }
    }
}

// MARK: - iOS Files, Allowed Directory & Ultra RingFiles Sheet

struct AAFilesSheet: View {
    @ObservedObject var vm: AppViewModel
    @Environment(\.dismiss) private var dismiss

    @State private var allowedFiles: [LocalListedFile] = []
    @State private var ultraFiles: [LocalListedFile] = []
    @State private var newFileName = "Order.txt"
    @State private var newFileContent = "1 warm butter croissant from iOS Node 2"
    @State private var statusBanner = ""
    @State private var showFolderPicker = false
    @State private var showFileImporter = false
    @State private var shareItem: IdentifiableURL?

    var body: some View {
        NavigationStack {
            List {
                Section("Allowed Directory (Shared for Ring Search & Loopback)") {
                    Text(vm.engine.fileManager.allowedDirectoryDisplayPath)
                        .font(.footnote.monospaced())
                        .textSelection(.enabled)
                    Text("Visible in the iOS Files app under: On My iPhone -> AA Service Port -> AA")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    HStack {
                        Button("Pick iOS Folder") { showFolderPicker = true }
                            .buttonStyle(.bordered)
                        Button("Import File") { showFileImporter = true }
                            .buttonStyle(.bordered)
                    }
                }

                Section("Create Quick Test File in Allowed Directory") {
                    TextField("Filename (e.g. Order.txt)", text: $newFileName)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField("Text content for Search test", text: $newFileContent, axis: .vertical)
                        .lineLimit(2...4)
                    Button("Save Test File to AA/") {
                        do {
                            let url = try vm.engine.fileManager.createQuickTestFile(name: newFileName, content: newFileContent)
                            statusBanner = "Saved \(url.lastPathComponent)"
                            refreshLists()
                        } catch {
                            statusBanner = "Error: \(error.localizedDescription)"
                        }
                    }
                    .buttonStyle(.borderedProminent)
                    if !statusBanner.isEmpty {
                        Text(statusBanner)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                Section("Files in Allowed Directory (\(allowedFiles.count))") {
                    if allowedFiles.isEmpty {
                        Text("No files yet — create a test file above or drop files into AA/ via the Files app.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(allowedFiles) { f in
                            Button {
                                shareItem = IdentifiableURL(url: f.url)
                            } label: {
                                HStack {
                                    VStack(alignment: .leading) {
                                        Text(f.relativePath).font(.footnote.monospaced())
                                        Text("\(f.size) bytes").font(.caption2).foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Image(systemName: "square.and.arrow.up")
                                }
                            }
                        }
                    }
                }

                Section("Received Files in Ultra/ & RingFiles/ (\(ultraFiles.count))") {
                    if ultraFiles.isEmpty {
                        Text("Returned files from FPGA Ring Search, Loopback Directories, and '?' BRAM captures appear here.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    } else {
                        ForEach(ultraFiles) { f in
                            Button {
                                shareItem = IdentifiableURL(url: f.url)
                            } label: {
                                HStack {
                                    VStack(alignment: .leading) {
                                        Text(f.relativePath).font(.footnote.monospaced())
                                        Text("\(f.size) bytes").font(.caption2).foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Image(systemName: "square.and.arrow.up")
                                }
                            }
                        }
                    }
                }
            }
            .navigationTitle("AA Files & Ultra")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Refresh") { refreshLists() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("Done") { dismiss() }
                }
            }
            .onAppear { refreshLists() }
            .sheet(isPresented: $showFolderPicker) {
                DocumentPickerView(contentTypes: [.folder]) { url in
                    vm.engine.setPickedAllowedFolder(url: url)
                    statusBanner = "Allowed folder updated"
                    refreshLists()
                }
            }
            .sheet(isPresented: $showFileImporter) {
                DocumentPickerView(contentTypes: [.item]) { url in
                    do {
                        let dst = try vm.engine.fileManager.importFile(from: url)
                        statusBanner = "Imported \(dst.lastPathComponent)"
                        refreshLists()
                    } catch {
                        statusBanner = "Import error: \(error.localizedDescription)"
                    }
                }
            }
            .sheet(item: $shareItem) { wrapped in
                ShareSheet(activityItems: [wrapped.url])
            }
        }
    }

    private func refreshLists() {
        let fm = vm.engine.fileManager
        allowedFiles = fm.listFiles(in: fm.allowedDirectoryURL, includeUltra: false)
        ultraFiles = fm.listFiles(in: fm.getUltraBaseDir(), includeUltra: true)
    }
}

struct DocumentPickerView: UIViewControllerRepresentable {
    let contentTypes: [UTType]
    let onPicked: (URL) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onPicked: onPicked)
    }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forOpeningContentTypes: contentTypes, asCopy: false)
        picker.delegate = context.coordinator
        picker.allowsMultipleSelection = false
        return picker
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onPicked: (URL) -> Void
        init(onPicked: @escaping (URL) -> Void) { self.onPicked = onPicked }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            if let first = urls.first {
                onPicked(first)
            }
        }
    }
}

struct ShareSheet: UIViewControllerRepresentable {
    let activityItems: [Any]

    func makeUIViewController(context: Context) -> UIActivityViewController {
        UIActivityViewController(activityItems: activityItems, applicationActivities: nil)
    }

    func updateUIViewController(_ uiViewController: UIActivityViewController, context: Context) {}
}
