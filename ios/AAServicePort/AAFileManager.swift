import Foundation

// ============================================================================
// iOS Allowed Directory, Ring Search Indexer & Ultra/ Output Storage
// Exposes Documents/AA and Documents/AA/Ultra directly in the iOS Files app
// (UIFileSharingEnabled + LSSupportsOpeningDocumentsInPlace) and supports
// picking any iOS / iCloud Drive folder via security-scoped bookmarks.
// ============================================================================

struct LocalSearchFileEntry {
    let fullURL: URL
    let isDirectory: Bool
    let dirName: String
    let display: String
    let size: Int
    let fileCount: Int
}

struct ReceivedRingFileRecord {
    let downloadId: String
    let name: String
    let display: String
    let size: Int
    let fullURL: URL
    let mimeType: String
    let owner: String
    let searchId: String
    let reqId: String
    let savedAt: Int64
}

struct LocalListedFile: Identifiable {
    let id: String
    let name: String
    let relativePath: String
    let url: URL
    let size: Int
    let modifiedAt: Date
}

final class AAFileManager {
    private let fm = FileManager.default
    private let skipDirs: Set<String> = ["ultra", "received", "ringfiles", "node_modules", ".git"]

    private let bookmarkKey = "AAAllowedDirBookmark"
    private let customPathKey = "AAAllowedDirCustomSubpath"

    private var activeSecurityScopedURL: URL?
    private(set) var allowedDirectoryURL: URL

    private var localSearchFileMap: [String: LocalSearchFileEntry] = [:]
    private var localSearchOrder: [String] = []
    private var receivedRingFiles: [String: ReceivedRingFileRecord] = [:]
    private var receivedOrder: [String] = []

    var documentsURL: URL {
        fm.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
    }

    var defaultAADirectoryURL: URL {
        documentsURL.appendingPathComponent("AA", isDirectory: true)
    }

    var allowedDirectoryDisplayPath: String {
        if allowedDirectoryURL.path.hasPrefix(documentsURL.path) {
            let rel = String(allowedDirectoryURL.path.dropFirst(documentsURL.path.count))
                .trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            return rel.isEmpty ? "Documents" : "Documents/\(rel)"
        }
        return allowedDirectoryURL.lastPathComponent.isEmpty ? allowedDirectoryURL.path : allowedDirectoryURL.path
    }

    init() {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        let defaultAA = docs.appendingPathComponent("AA", isDirectory: true)
        self.allowedDirectoryURL = defaultAA

        ensureDefaultDirectoriesAndSampleFile()
        restorePersistedFolder()
    }

    deinit {
        if let scoped = activeSecurityScopedURL {
            scoped.stopAccessingSecurityScopedResource()
        }
    }

    private func ensureDefaultDirectoriesAndSampleFile() {
        let aaDir = defaultAADirectoryURL
        let ultraDir = aaDir.appendingPathComponent("Ultra", isDirectory: true)
        try? fm.createDirectory(at: aaDir, withIntermediateDirectories: true)
        try? fm.createDirectory(at: ultraDir, withIntermediateDirectories: true)

        let readme = aaDir.appendingPathComponent("README_iOS.txt")
        if !fm.fileExists(atPath: readme.path) {
            let sample = """
            AA Service Port iOS — Allowed Directory
            Drop files here via the iOS Files app (On My iPhone -> AA Service Port -> AA)
            or tap "Files" in the top bar to create/import files for FPGA Ring Search.
            Returned files from the FPGA Ring are saved in AA/Ultra/RingFiles/.
            """
            try? sample.write(to: readme, atomically: true, encoding: .utf8)
        }
    }

    private func restorePersistedFolder() {
        if let bookmarkData = UserDefaults.standard.data(forKey: bookmarkKey) {
            var isStale = false
            if let url = try? URL(resolvingBookmarkData: bookmarkData, options: [], relativeTo: nil, bookmarkDataIsStale: &isStale) {
                if url.startAccessingSecurityScopedResource() {
                    activeSecurityScopedURL = url
                    allowedDirectoryURL = url
                    return
                }
            }
        }
        if let saved = UserDefaults.standard.string(forKey: customPathKey), !saved.isEmpty {
            _ = setAllowedDirectoryFromText(saved)
        }
    }

    func setPickedFolder(url: URL) -> String {
        if let prev = activeSecurityScopedURL {
            prev.stopAccessingSecurityScopedResource()
            activeSecurityScopedURL = nil
        }
        if url.startAccessingSecurityScopedResource() {
            activeSecurityScopedURL = url
        }
        if let bookmark = try? url.bookmarkData(options: [], includingResourceValuesForKeys: nil, relativeTo: nil) {
            UserDefaults.standard.set(bookmark, forKey: bookmarkKey)
        }
        UserDefaults.standard.removeObject(forKey: customPathKey)
        allowedDirectoryURL = url
        return allowedDirectoryDisplayPath
    }

    @discardableResult
    func setAllowedDirectoryFromText(_ raw: String) -> (path: String, exists: Bool) {
        let cleaned = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
        if cleaned.isEmpty {
            if let prev = activeSecurityScopedURL {
                prev.stopAccessingSecurityScopedResource()
                activeSecurityScopedURL = nil
            }
            UserDefaults.standard.removeObject(forKey: bookmarkKey)
            UserDefaults.standard.removeObject(forKey: customPathKey)
            allowedDirectoryURL = defaultAADirectoryURL
            try? fm.createDirectory(at: allowedDirectoryURL, withIntermediateDirectories: true)
            return (allowedDirectoryDisplayPath, true)
        }

        let targetURL: URL
        if cleaned.hasPrefix("/") {
            targetURL = URL(fileURLWithPath: cleaned, isDirectory: true)
        } else if cleaned.lowercased().hasPrefix("documents/") {
            let sub = String(cleaned.dropFirst("documents/".count))
            targetURL = documentsURL.appendingPathComponent(sub, isDirectory: true)
        } else if cleaned.lowercased() == "documents" {
            targetURL = documentsURL
        } else if cleaned.lowercased() == "c:\\aa" || cleaned.lowercased() == "c:/aa" {
            targetURL = defaultAADirectoryURL
        } else {
            targetURL = documentsURL.appendingPathComponent(cleaned, isDirectory: true)
        }

        if !fm.fileExists(atPath: targetURL.path) {
            try? fm.createDirectory(at: targetURL, withIntermediateDirectories: true)
        }
        let exists = fm.fileExists(atPath: targetURL.path)
        if exists {
            if let prev = activeSecurityScopedURL {
                prev.stopAccessingSecurityScopedResource()
                activeSecurityScopedURL = nil
            }
            UserDefaults.standard.removeObject(forKey: bookmarkKey)
            UserDefaults.standard.set(cleaned, forKey: customPathKey)
            allowedDirectoryURL = targetURL
        }
        return (allowedDirectoryDisplayPath, exists)
    }

    func getUltraBaseDir() -> URL {
        // Prefer AllowedDirectory/Ultra if writable, else Documents/AA/Ultra (always visible in iOS Files app)
        let candidate = allowedDirectoryURL.appendingPathComponent("Ultra", isDirectory: true)
        if (try? fm.createDirectory(at: candidate, withIntermediateDirectories: true)) != nil {
            return candidate
        }
        let fallback = defaultAADirectoryURL.appendingPathComponent("Ultra", isDirectory: true)
        try? fm.createDirectory(at: fallback, withIntermediateDirectories: true)
        return fallback
    }

    // MARK: - Search Indexing & File Lookup

    private func rememberSearchEntry(id: String, entry: LocalSearchFileEntry) {
        if localSearchFileMap[id] == nil {
            localSearchOrder.append(id)
        }
        localSearchFileMap[id] = entry
        while localSearchOrder.count > 500 {
            let oldest = localSearchOrder.removeFirst()
            localSearchFileMap.removeValue(forKey: oldest)
        }
    }

    func getSearchEntry(id: String) -> LocalSearchFileEntry? {
        return localSearchFileMap[id]
    }

    func getReceivedFile(downloadId: String) -> ReceivedRingFileRecord? {
        return receivedRingFiles[downloadId]
    }

    func collectDirectorySummary(dirURL: URL) -> (fileCount: Int, totalBytes: Int) {
        var fileCount = 0
        var totalBytes = 0
        func walk(_ d: URL) {
            guard fileCount < 500 else { return }
            guard let items = try? fm.contentsOfDirectory(
                at: d,
                includingPropertiesForKeys: [.isDirectoryKey, .isRegularFileKey, .fileSizeKey],
                options: [.skipsHiddenFiles]
            ) else { return }
            for item in items {
                guard fileCount < 500 else { return }
                let vals = try? item.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey, .fileSizeKey])
                if vals?.isDirectory == true {
                    if skipDirs.contains(item.lastPathComponent.lowercased()) { continue }
                    walk(item)
                } else if vals?.isRegularFile == true {
                    fileCount += 1
                    totalBytes += vals?.fileSize ?? 0
                }
            }
        }
        walk(dirURL)
        return (fileCount, totalBytes)
    }

    func searchLocalGatewayFiles(
        query: String,
        dirOverride: String,
        myOwner: String,
        sessionGatewayId: String,
        imprintFpga: String,
        discoveredNodes: [(nodeId: String, publicIp: String, publicPort: UInt16)]
    ) -> [Any] {
        let q = query.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        var matches: [Any] = []
        guard !q.isEmpty else { return matches }

        var visitedDirs = Set<String>()

        func scanDir(rootURL: URL, label: String) {
            guard fm.fileExists(atPath: rootURL.path) else { return }
            let canonical = rootURL.standardizedFileURL.resolvingSymlinksInPath().path.lowercased()
            guard !visitedDirs.contains(canonical) else { return }
            visitedDirs.insert(canonical)

            // Match folder name itself -> return whole directory as a single hit
            let rootBase = rootURL.lastPathComponent
            if !rootBase.isEmpty && q.count >= 2 && rootBase.lowercased() == q {
                let summary = collectDirectorySummary(dirURL: rootURL)
                if summary.fileCount > 0 {
                    let display = "\(label)/ [DIR: \(summary.fileCount) file(s)]"
                    let dirId = AAProtocol.sha256Hex("DIR:" + rootURL.path, prefixLength: 10)
                    rememberSearchEntry(id: dirId, entry: LocalSearchFileEntry(
                        fullURL: rootURL,
                        isDirectory: true,
                        dirName: rootBase,
                        display: display,
                        size: summary.totalBytes,
                        fileCount: summary.fileCount
                    ))
                    matches.append([
                        "id": dirId,
                        "kind": "directory",
                        "display": display,
                        "size": summary.totalBytes,
                        "fileCount": summary.fileCount,
                        "owner": myOwner,
                        "ownerSession": sessionGatewayId
                    ])
                    return
                }
            }

            let rootPathPrefix = rootURL.standardizedFileURL.path.hasSuffix("/")
                ? rootURL.standardizedFileURL.path
                : rootURL.standardizedFileURL.path + "/"

            func walk(_ dir: URL) {
                guard matches.count < 20 else { return }
                guard let items = try? fm.contentsOfDirectory(
                    at: dir,
                    includingPropertiesForKeys: [.isDirectoryKey, .isRegularFileKey, .fileSizeKey],
                    options: [.skipsHiddenFiles]
                ) else { return }

                for item in items {
                    guard matches.count < 20 else { return }
                    let vals = try? item.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey, .fileSizeKey])
                    let itemPath = item.standardizedFileURL.path
                    let rel = itemPath.hasPrefix(rootPathPrefix)
                        ? String(itemPath.dropFirst(rootPathPrefix.count))
                        : item.lastPathComponent

                    if vals?.isDirectory == true {
                        let lowerName = item.lastPathComponent.lowercased()
                        if skipDirs.contains(lowerName) { continue }
                        if lowerName.contains(q) || rel.lowercased().contains(q) {
                            let summary = collectDirectorySummary(dirURL: item)
                            if summary.fileCount > 0 {
                                let display = "\(label)/\(rel)/ [DIR: \(summary.fileCount) file(s)]"
                                let dirId = AAProtocol.sha256Hex("DIR:" + item.path, prefixLength: 10)
                                rememberSearchEntry(id: dirId, entry: LocalSearchFileEntry(
                                    fullURL: item,
                                    isDirectory: true,
                                    dirName: item.lastPathComponent,
                                    display: display,
                                    size: summary.totalBytes,
                                    fileCount: summary.fileCount
                                ))
                                matches.append([
                                    "id": dirId,
                                    "kind": "directory",
                                    "display": display,
                                    "size": summary.totalBytes,
                                    "fileCount": summary.fileCount,
                                    "owner": myOwner,
                                    "ownerSession": sessionGatewayId
                                ])
                                continue
                            }
                        }
                        walk(item)
                    } else if vals?.isRegularFile == true {
                        let size = vals?.fileSize ?? 0
                        var matched = rel.lowercased().contains(q)
                        if !matched && size <= AAConstants.maxContentSearchFileBytes {
                            if let data = try? Data(contentsOf: item),
                               let text = String(data: data, encoding: .utf8),
                               text.lowercased().contains(q) {
                                matched = true
                            }
                        }
                        if matched {
                            let display = "\(label)/\(rel)"
                            let fileId = AAProtocol.sha256Hex(item.path, prefixLength: 10)
                            rememberSearchEntry(id: fileId, entry: LocalSearchFileEntry(
                                fullURL: item,
                                isDirectory: false,
                                dirName: "",
                                display: display,
                                size: size,
                                fileCount: 1
                            ))
                            matches.append([
                                "id": fileId,
                                "kind": "file",
                                "display": display,
                                "size": size,
                                "owner": myOwner,
                                "ownerSession": sessionGatewayId
                            ])
                        }
                    }
                }
            }
            walk(rootURL)
        }

        let trimmedOverride = dirOverride.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmedOverride.isEmpty {
            let overrideURL: URL
            if trimmedOverride.hasPrefix("/") {
                overrideURL = URL(fileURLWithPath: trimmedOverride, isDirectory: true)
            } else if trimmedOverride.lowercased().hasPrefix("documents/") {
                overrideURL = documentsURL.appendingPathComponent(String(trimmedOverride.dropFirst("documents/".count)), isDirectory: true)
            } else {
                overrideURL = documentsURL.appendingPathComponent(trimmedOverride, isDirectory: true)
            }
            if fm.fileExists(atPath: overrideURL.path) {
                scanDir(rootURL: overrideURL, label: overrideURL.lastPathComponent.isEmpty ? "Dir" : overrideURL.lastPathComponent)
            }
        }

        scanDir(rootURL: allowedDirectoryURL, label: allowedDirectoryURL.lastPathComponent.isEmpty ? "AA" : allowedDirectoryURL.lastPathComponent)

        if !imprintFpga.isEmpty {
            let fpgaTag = "FPGA:\(imprintFpga)"
            if fpgaTag.lowercased().contains(q) || "fpga".contains(q) {
                matches.append(fpgaTag)
            }
        }
        for node in discoveredNodes {
            let addr = "\(node.publicIp):\(node.publicPort)"
            if node.nodeId.lowercased().contains(q) || addr.contains(q) {
                let tag = "Node:\(node.nodeId)@\(addr)"
                matches.append(tag)
            }
        }

        return Array(matches.prefix(20))
    }

    // MARK: - Packaging Local Files & Whole Directories

    func collectPackagedFiles(forFileHits fileHits: [[String: Any]], autoCap: Bool) -> [[String: Any]] {
        var files: [[String: Any]] = []
        var totalRawBytes = 0

        func addOneFile(fullURL: URL, relPath: String, displayLabel: String) {
            let vals = try? fullURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
            guard vals?.isRegularFile == true else { return }
            let sz = vals?.fileSize ?? 0
            if autoCap {
                if files.count >= AAConstants.maxAutoSearchFiles { return }
                if totalRawBytes + sz > AAConstants.maxAutoSearchBytes { return }
            }
            guard let raw = try? Data(contentsOf: fullURL) else { return }
            totalRawBytes += raw.count
            files.append([
                "path": relPath,
                "display": displayLabel,
                "size": raw.count,
                "content": raw.base64EncodedString()
            ])
        }

        func addWholeDirectory(dirURL: URL, rootFolderName: String, displayPrefix: String) {
            let rootPrefix = dirURL.standardizedFileURL.path.hasSuffix("/")
                ? dirURL.standardizedFileURL.path
                : dirURL.standardizedFileURL.path + "/"
            let cleanedPrefix = displayPrefix.replacingOccurrences(of: #"/?\s*\[DIR:.*\]$"#, with: "", options: .regularExpression)

            func walkDir(_ d: URL) {
                guard let items = try? fm.contentsOfDirectory(
                    at: d,
                    includingPropertiesForKeys: [.isDirectoryKey, .isRegularFileKey],
                    options: [.skipsHiddenFiles]
                ) else { return }
                for item in items {
                    if autoCap && files.count >= AAConstants.maxAutoSearchFiles { return }
                    let vals = try? item.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey])
                    if vals?.isDirectory == true {
                        if skipDirs.contains(item.lastPathComponent.lowercased()) { continue }
                        walkDir(item)
                    } else if vals?.isRegularFile == true {
                        let p = item.standardizedFileURL.path
                        let rel = p.hasPrefix(rootPrefix) ? String(p.dropFirst(rootPrefix.count)) : item.lastPathComponent
                        let outRel = rootFolderName.isEmpty ? rel : "\(rootFolderName)/\(rel)"
                        let disp = cleanedPrefix.isEmpty ? rel : "\(cleanedPrefix)/\(rel)"
                        addOneFile(fullURL: item, relPath: outRel, displayLabel: disp)
                    }
                }
            }
            walkDir(dirURL)
        }

        for hit in fileHits {
            let fileId = AAProtocol.jsonString(hit, "id")
            guard !fileId.isEmpty, let entry = localSearchFileMap[fileId], fm.fileExists(atPath: entry.fullURL.path) else {
                continue
            }
            let vals = try? entry.fullURL.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey])
            if entry.isDirectory || vals?.isDirectory == true {
                addWholeDirectory(
                    dirURL: entry.fullURL,
                    rootFolderName: entry.dirName.isEmpty ? entry.fullURL.lastPathComponent : entry.dirName,
                    displayPrefix: entry.display
                )
            } else if vals?.isRegularFile == true {
                addOneFile(
                    fullURL: entry.fullURL,
                    relPath: entry.fullURL.lastPathComponent,
                    displayLabel: entry.display.isEmpty ? entry.fullURL.lastPathComponent : entry.display
                )
            }
        }
        return files
    }

    func scanDirectoryPackage(rawPath: String) throws -> [String: Any] {
        let targetURL: URL
        let cleaned = rawPath.trimmingCharacters(in: .whitespacesAndNewlines)
        if cleaned.isEmpty || cleaned == allowedDirectoryDisplayPath || cleaned.lowercased() == "c:\\aa" || cleaned.lowercased() == "c:/aa" {
            targetURL = allowedDirectoryURL
        } else if cleaned.hasPrefix("/") {
            targetURL = URL(fileURLWithPath: cleaned)
        } else if cleaned.lowercased().hasPrefix("documents/") {
            targetURL = documentsURL.appendingPathComponent(String(cleaned.dropFirst("documents/".count)))
        } else {
            targetURL = documentsURL.appendingPathComponent(cleaned)
        }

        var isDir: ObjCBool = false
        guard fm.fileExists(atPath: targetURL.path, isDirectory: &isDir) else {
            throw NSError(domain: "AAFileManager", code: 404, userInfo: [NSLocalizedDescriptionKey: "Path not found: \(cleaned)"])
        }

        if !isDir.boolValue {
            let raw = try Data(contentsOf: targetURL)
            return [
                "type": "directory",
                "root": targetURL.deletingLastPathComponent().lastPathComponent,
                "singleFile": true,
                "timestamp": AAProtocol.nowMs(),
                "files": [[
                    "path": targetURL.lastPathComponent,
                    "size": raw.count,
                    "content": raw.base64EncodedString()
                ]]
            ]
        }

        var files: [[String: Any]] = []
        let rootPrefix = targetURL.standardizedFileURL.path.hasSuffix("/")
            ? targetURL.standardizedFileURL.path
            : targetURL.standardizedFileURL.path + "/"

        func recurse(_ dir: URL) {
            guard let items = try? fm.contentsOfDirectory(
                at: dir,
                includingPropertiesForKeys: [.isDirectoryKey, .isRegularFileKey],
                options: [.skipsHiddenFiles]
            ) else { return }
            for item in items {
                let vals = try? item.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey])
                if vals?.isDirectory == true {
                    if skipDirs.contains(item.lastPathComponent.lowercased()) { continue }
                    recurse(item)
                } else if vals?.isRegularFile == true {
                    if let raw = try? Data(contentsOf: item) {
                        let p = item.standardizedFileURL.path
                        let rel = p.hasPrefix(rootPrefix) ? String(p.dropFirst(rootPrefix.count)) : item.lastPathComponent
                        files.append([
                            "path": rel,
                            "size": raw.count,
                            "content": raw.base64EncodedString()
                        ])
                    }
                }
            }
        }
        recurse(targetURL)

        return [
            "type": "directory",
            "root": targetURL.lastPathComponent,
            "timestamp": AAProtocol.nowMs(),
            "files": files
        ]
    }

    // MARK: - Safe Reassembly Output (Ultra/ & Ultra/RingFiles/)

    private func sanitizeRelativePath(_ rawPath: String) -> String {
        let unified = rawPath.replacingOccurrences(of: "\\", with: "/")
        let components = unified.split(separator: "/").filter { part in
            !part.isEmpty && part != "." && part != ".."
        }
        return components.isEmpty ? "file.bin" : components.joined(separator: "/")
    }

    func rebuildDirectory(directoryObject: [String: Any]) -> (outDir: String, fileCount: Int) {
        let rootURL = getUltraBaseDir()
        try? fm.createDirectory(at: rootURL, withIntermediateDirectories: true)
        let files = (directoryObject["files"] as? [[String: Any]]) ?? []
        var written = 0
        for file in files {
            let safeRel = sanitizeRelativePath(AAProtocol.jsonString(file, "path", default: "file.bin"))
            let fullURL = rootURL.appendingPathComponent(safeRel).standardizedFileURL
            guard fullURL.path.hasPrefix(rootURL.standardizedFileURL.path + "/") else { continue }
            let contentB64 = AAProtocol.jsonString(file, "content")
            guard let data = Data(base64Encoded: contentB64) else { continue }
            try? fm.createDirectory(at: fullURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            if (try? data.write(to: fullURL, options: .atomic)) != nil {
                written += 1
            }
        }
        return (rootURL.path, written)
    }

    func saveRingFiles(
        filesArray: [[String: Any]],
        owner: String,
        searchId: String,
        reqId: String
    ) -> (savedDir: String, savedFiles: [[String: Any]]) {
        let rawTag = !searchId.isEmpty ? searchId : (!reqId.isEmpty ? reqId : "\(AAProtocol.nowMs())")
        let subTag = rawTag.filter { $0.isLetter || $0.isNumber || $0 == "_" || $0 == "-" }
        let targetRoot = getUltraBaseDir()
            .appendingPathComponent("RingFiles", isDirectory: true)
            .appendingPathComponent(subTag.isEmpty ? "ring" : subTag, isDirectory: true)
        try? fm.createDirectory(at: targetRoot, withIntermediateDirectories: true)

        var savedList: [[String: Any]] = []
        for file in filesArray {
            let safeRel = sanitizeRelativePath(AAProtocol.jsonString(file, "path", default: "file.bin"))
            let fullURL = targetRoot.appendingPathComponent(safeRel).standardizedFileURL
            guard fullURL.path.hasPrefix(targetRoot.standardizedFileURL.path + "/") else { continue }
            let contentB64 = AAProtocol.jsonString(file, "content")
            let data = Data(base64Encoded: contentB64) ?? Data()
            try? fm.createDirectory(at: fullURL.deletingLastPathComponent(), withIntermediateDirectories: true)
            try? data.write(to: fullURL, options: .atomic)

            let downloadId = AAProtocol.randomHex(byteCount: 6)
            let mimeType = AAProtocol.mimeTypeForFilename(safeRel)
            var textPreview = ""
            if mimeType.hasPrefix("text/") && data.count <= 4096,
               let decoded = String(data: data, encoding: .utf8) {
                textPreview = String(decoded.prefix(500))
            }
            let display = AAProtocol.jsonString(file, "display", default: safeRel)
            let rec = ReceivedRingFileRecord(
                downloadId: downloadId,
                name: safeRel,
                display: display,
                size: data.count,
                fullURL: fullURL,
                mimeType: mimeType,
                owner: owner,
                searchId: searchId,
                reqId: reqId,
                savedAt: AAProtocol.nowMs()
            )
            receivedRingFiles[downloadId] = rec
            receivedOrder.append(downloadId)
            while receivedOrder.count > 200 {
                let oldest = receivedOrder.removeFirst()
                receivedRingFiles.removeValue(forKey: oldest)
            }
            savedList.append([
                "downloadId": downloadId,
                "name": rec.name,
                "display": rec.display,
                "size": rec.size,
                "mimeType": rec.mimeType,
                "textPreview": textPreview
            ])
        }
        return (targetRoot.path, savedList)
    }

    func saveBramCapture(buffer: Data, decodedText: String) -> String {
        let dir = getUltraBaseDir()
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        let binURL = dir.appendingPathComponent("BRAM_Capture_1024x512B.bin")
        let txtURL = dir.appendingPathComponent("BRAM_Capture_1024x512B.txt")
        try? buffer.write(to: binURL, options: .atomic)
        try? decodedText.write(to: txtURL, atomically: true, encoding: .utf8)
        return txtURL.path
    }

    func saveCorruptTransfer(key: String, text: String) -> String {
        let dir = defaultAADirectoryURL.appendingPathComponent("Received", isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        let url = dir.appendingPathComponent("corrupt_transfer_\(key).txt")
        try? text.write(to: url, atomically: true, encoding: .utf8)
        return url.path
    }

    // MARK: - iOS Files Sheet Helpers

    func listFiles(in rootURL: URL, includeUltra: Bool) -> [LocalListedFile] {
        var result: [LocalListedFile] = []
        let rootPrefix = rootURL.standardizedFileURL.path.hasSuffix("/")
            ? rootURL.standardizedFileURL.path
            : rootURL.standardizedFileURL.path + "/"

        func walk(_ d: URL) {
            guard let items = try? fm.contentsOfDirectory(
                at: d,
                includingPropertiesForKeys: [.isDirectoryKey, .isRegularFileKey, .fileSizeKey, .contentModificationDateKey],
                options: [.skipsHiddenFiles]
            ) else { return }
            for item in items {
                let vals = try? item.resourceValues(forKeys: [.isDirectoryKey, .isRegularFileKey, .fileSizeKey, .contentModificationDateKey])
                if vals?.isDirectory == true {
                    if !includeUltra && skipDirs.contains(item.lastPathComponent.lowercased()) { continue }
                    walk(item)
                } else if vals?.isRegularFile == true {
                    let p = item.standardizedFileURL.path
                    let rel = p.hasPrefix(rootPrefix) ? String(p.dropFirst(rootPrefix.count)) : item.lastPathComponent
                    result.append(LocalListedFile(
                        id: item.path,
                        name: item.lastPathComponent,
                        relativePath: rel,
                        url: item,
                        size: vals?.fileSize ?? 0,
                        modifiedAt: vals?.contentModificationDate ?? Date()
                    ))
                }
            }
        }
        walk(rootURL)
        return result.sorted { $0.modifiedAt > $1.modifiedAt }
    }

    func createQuickTestFile(name: String, content: String) throws -> URL {
        let cleanName = sanitizeRelativePath(name.isEmpty ? "Order.txt" : name)
        let dst = allowedDirectoryURL.appendingPathComponent(cleanName)
        try fm.createDirectory(at: dst.deletingLastPathComponent(), withIntermediateDirectories: true)
        try content.write(to: dst, atomically: true, encoding: .utf8)
        return dst
    }

    func importFile(from sourceURL: URL) throws -> URL {
        let scoped = sourceURL.startAccessingSecurityScopedResource()
        defer { if scoped { sourceURL.stopAccessingSecurityScopedResource() } }
        let dst = allowedDirectoryURL.appendingPathComponent(sourceURL.lastPathComponent)
        if fm.fileExists(atPath: dst.path) {
            try fm.removeItem(at: dst)
        }
        try fm.copyItem(at: sourceURL, to: dst)
        return dst
    }
}
