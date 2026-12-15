import Foundation
import Network

// ============================================================================
// Lightweight Native Swift HTTP/1.1 + SSE Server (Zero Dependencies)
// Serves the familiar AA Service Port & AA Lighthouse UI to WKWebView on
// http://127.0.0.1:<port>/ and exposes all REST endpoints matching server.js.
// ============================================================================

final class LocalWebServer {
    private let queue = DispatchQueue(label: "com.xlyns.ultraweb.http", qos: .userInitiated)
    private let engine: AAEngine
    private var listener: NWListener?
    private var sseClients: [ObjectIdentifier: NWConnection] = [:]
    private(set) var port: UInt16 = 0

    init(engine: AAEngine) {
        self.engine = engine
        self.engine.onEvent = { [weak self] payload in
            self?.broadcastSSE(payload)
        }
    }

    func start(preferredPort: UInt16 = AAConstants.defaultHttpPort, completion: @escaping (UInt16, String?) -> Void) {
        queue.async { [weak self] in
            guard let self = self else { return }
            self.startListener(port: preferredPort, allowFallback: true, completion: completion)
        }
    }

    func stop() {
        queue.sync {
            self.listener?.cancel()
            self.listener = nil
            for conn in self.sseClients.values {
                conn.cancel()
            }
            self.sseClients.removeAll()
        }
    }

    private func startListener(port desiredPort: UInt16, allowFallback: Bool, completion: @escaping (UInt16, String?) -> Void) {
        listener?.cancel()
        listener = nil

        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true

        let newListener: NWListener
        do {
            if desiredPort > 0, let nwPort = NWEndpoint.Port(rawValue: desiredPort) {
                newListener = try NWListener(using: params, on: nwPort)
            } else {
                newListener = try NWListener(using: params)
            }
        } catch {
            if allowFallback && desiredPort != 0 {
                startListener(port: 0, allowFallback: false, completion: completion)
            } else {
                completion(0, error.localizedDescription)
            }
            return
        }

        var completed = false
        newListener.stateUpdateHandler = { [weak self] state in
            guard let self = self else { return }
            switch state {
            case .ready:
                let actual = newListener.port?.rawValue ?? desiredPort
                self.port = actual
                if !completed {
                    completed = true
                    completion(actual, nil)
                }
            case .failed(let err):
                if !completed {
                    completed = true
                    if allowFallback && desiredPort != 0 {
                        self.startListener(port: 0, allowFallback: false, completion: completion)
                    } else {
                        completion(0, err.localizedDescription)
                    }
                }
            default:
                break
            }
        }

        newListener.newConnectionHandler = { [weak self] conn in
            self?.handleConnection(conn)
        }

        self.listener = newListener
        newListener.start(queue: queue)
    }

    // MARK: - Connection & HTTP Request Framing

    private func handleConnection(_ conn: NWConnection) {
        conn.start(queue: queue)
        receiveRequest(on: conn, buffer: Data())
    }

    private func receiveRequest(on conn: NWConnection, buffer: Data) {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] chunk, _, isComplete, error in
            guard let self = self else { return }
            if error != nil {
                conn.cancel()
                return
            }
            var accumulated = buffer
            if let chunk = chunk {
                accumulated.append(chunk)
            }

            if let headerEnd = accumulated.range(of: Data("\r\n\r\n".utf8)) {
                let headerData = accumulated.subdata(in: accumulated.startIndex..<headerEnd.lowerBound)
                let bodyStart = headerEnd.upperBound
                let headerText = String(data: headerData, encoding: .utf8) ?? ""
                let lines = headerText.components(separatedBy: "\r\n")
                guard let requestLine = lines.first else {
                    conn.cancel()
                    return
                }
                let parts = requestLine.split(separator: " ")
                guard parts.count >= 2 else {
                    conn.cancel()
                    return
                }
                let method = String(parts[0]).uppercased()
                let rawTarget = String(parts[1])
                let pathOnly = rawTarget.split(separator: "?", maxSplits: 1).first.map(String.init) ?? rawTarget

                var headers: [String: String] = [:]
                for line in lines.dropFirst() {
                    if let colon = line.firstIndex(of: ":") {
                        let k = line[..<colon].trimmingCharacters(in: .whitespaces).lowercased()
                        let v = line[line.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                        headers[k] = v
                    }
                }

                let contentLength = Int(headers["content-length"] ?? "0") ?? 0
                let currentBodyCount = accumulated.count - bodyStart
                if currentBodyCount < contentLength && !isComplete && accumulated.count < 25 * 1024 * 1024 {
                    self.receiveRequest(on: conn, buffer: accumulated)
                    return
                }

                let bodyData: Data
                if contentLength > 0 && accumulated.count >= bodyStart + contentLength {
                    bodyData = accumulated.subdata(in: bodyStart..<(bodyStart + contentLength))
                } else if bodyStart < accumulated.count {
                    bodyData = accumulated.subdata(in: bodyStart..<accumulated.count)
                } else {
                    bodyData = Data()
                }

                self.routeRequest(method: method, path: pathOnly, headers: headers, body: bodyData, conn: conn)
                return
            }

            if isComplete || accumulated.count > 65536 {
                conn.cancel()
            } else {
                self.receiveRequest(on: conn, buffer: accumulated)
            }
        }
    }

    // MARK: - Routing

    private func routeRequest(method: String, path: String, headers: [String: String], body: Data, conn: NWConnection) {
        if method == "OPTIONS" {
            sendResponse(conn: conn, status: 204, statusText: "No Content", contentType: "text/plain", body: Data())
            return
        }

        if method == "GET" && path == "/events" {
            registerSSEClient(conn)
            return
        }

        if method == "GET" && (path == "/" || path == "/index.html") {
            serveBundledResource(conn: conn, filename: "index.html", contentType: "text/html; charset=utf-8")
            return
        }

        if method == "GET" && path == "/FPGA-feeder.html" {
            serveBundledResource(conn: conn, filename: "FPGA-feeder.html", contentType: "text/html; charset=utf-8")
            return
        }

        if method == "GET" && path == "/topology" {
            sendJSON(conn: conn, status: 200, obj: engine.getTopologySnapshot())
            return
        }

        if method == "GET" && path == "/nodes" {
            sendJSON(conn: conn, status: 200, obj: engine.getNodesSnapshot())
            return
        }

        if method == "GET" && path == "/ws-test" {
            let topo = engine.getTopologySnapshot()
            let gw = topo["gateway"] as? [String: Any] ?? [:]
            let imp = AAProtocol.jsonString(gw, "imprintFpga", default: "pending Lighthouse")
            let html = "<h2>AA iOS Gateway OK</h2><p>Native UDP engine active.</p><p>Imprinted FPGA: \(imp)</p>"
            sendResponse(conn: conn, status: 200, statusText: "OK", contentType: "text/html; charset=utf-8", body: Data(html.utf8))
            return
        }

        if method == "GET" && path.hasPrefix("/ring-file-download/") {
            let rawId = String(path.dropFirst("/ring-file-download/".count))
            let fileId = rawId.removingPercentEncoding ?? rawId
            guard let rec = engine.fileManager.getReceivedFile(downloadId: fileId),
                  let data = try? Data(contentsOf: rec.fullURL) else {
                sendResponse(conn: conn, status: 404, statusText: "Not Found", contentType: "text/plain", body: Data("File not found or expired".utf8))
                return
            }
            let baseName = URL(fileURLWithPath: rec.name).lastPathComponent.replacingOccurrences(of: "\"", with: "")
            sendResponse(
                conn: conn,
                status: 200,
                statusText: "OK",
                contentType: rec.mimeType,
                extraHeaders: ["Content-Disposition": "attachment; filename=\"\(baseName)\""],
                body: data
            )
            return
        }

        // Static bundled assets (logo, favicons, manifest)
        if method == "GET" {
            let cleanName = path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            if !cleanName.isEmpty && !cleanName.contains("..") && !cleanName.contains("/") {
                let ct: String
                if cleanName.hasSuffix(".webmanifest") || cleanName.hasSuffix(".json") {
                    ct = "application/manifest+json; charset=utf-8"
                } else if cleanName.hasSuffix(".ico") {
                    ct = "image/x-icon"
                } else {
                    ct = AAProtocol.mimeTypeForFilename(cleanName)
                }
                if serveBundledResource(conn: conn, filename: cleanName, contentType: ct, send404IfMissing: false) {
                    return
                }
            }
        }

        let jsonBody = AAProtocol.jsonDecodeDict(body) ?? [:]

        // Role switch endpoint (iOS supports live switching between AA_SERVICE_PORT and AA_LIGHTHOUSE!)
        if method == "POST" && path == "/role" {
            let rawRole = AAProtocol.jsonString(jsonBody, "role").uppercased()
            let newRole: AARole = (rawRole == "AA_LIGHTHOUSE" || rawRole == "LIGHTHOUSE") ? .lighthouse : .servicePort
            engine.switchRole(to: newRole)
            queue.asyncAfter(deadline: .now() + 0.05) { [weak self] in
                guard let self = self else { return }
                self.sendJSON(conn: conn, status: 200, obj: self.engine.getTopologySnapshot())
            }
            return
        }

        let currentRole = engine.getCurrentRole()

        // Service Port endpoints
        if method == "POST" && path == "/gateway-config" {
            guard currentRole == .servicePort else { sendRoleError(conn, expected: "AA_SERVICE_PORT", actual: currentRole); return }
            sendJSON(conn: conn, status: 200, obj: engine.handleGatewayConfig(jsonBody))
            return
        }

        if method == "POST" && path == "/allowed-directory" {
            guard currentRole == .servicePort else { sendRoleError(conn, expected: "AA_SERVICE_PORT", actual: currentRole); return }
            sendJSON(conn: conn, status: 200, obj: engine.handleSetAllowedDirectory(jsonBody))
            return
        }

        if method == "POST" && path == "/gateway-beacon" {
            guard currentRole == .servicePort else { sendRoleError(conn, expected: "AA_SERVICE_PORT", actual: currentRole); return }
            sendJSON(conn: conn, status: 200, obj: engine.handleGatewayBeacon(jsonBody))
            return
        }

        if method == "POST" && path == "/ring-search" {
            guard currentRole == .servicePort else { sendRoleError(conn, expected: "AA_SERVICE_PORT", actual: currentRole); return }
            sendJSON(conn: conn, status: 200, obj: engine.handleRingSearch(jsonBody))
            return
        }

        if method == "POST" && path == "/ring-file-request" {
            guard currentRole == .servicePort else { sendRoleError(conn, expected: "AA_SERVICE_PORT", actual: currentRole); return }
            let res = engine.handleRingFileRequest(jsonBody)
            let ok = AAProtocol.jsonBool(res, "ok")
            sendJSON(conn: conn, status: ok ? 200 : 400, obj: res)
            return
        }

        if method == "POST" && path == "/ring-share" {
            guard currentRole == .servicePort else { sendRoleError(conn, expected: "AA_SERVICE_PORT", actual: currentRole); return }
            sendJSON(conn: conn, status: 200, obj: engine.handleRingShare(jsonBody))
            return
        }

        if method == "POST" && path == "/remote-node" {
            guard currentRole == .servicePort else { sendRoleError(conn, expected: "AA_SERVICE_PORT", actual: currentRole); return }
            let txt = engine.handleRemoteNode(jsonBody)
            sendResponse(conn: conn, status: 200, statusText: "OK", contentType: "text/plain; charset=utf-8", body: Data(txt.utf8))
            return
        }

        if method == "POST" && path == "/fpga" {
            guard currentRole == .servicePort else { sendRoleError(conn, expected: "AA_SERVICE_PORT", actual: currentRole); return }
            engine.handlePostFpga(jsonBody) { [weak self] status, text in
                self?.queue.async {
                    self?.sendResponse(conn: conn, status: status, statusText: status == 200 ? "OK" : "Error", contentType: "text/plain; charset=utf-8", body: Data(text.utf8))
                }
            }
            return
        }

        // Lighthouse endpoints
        if method == "POST" && path == "/lighthouse-config" {
            guard currentRole == .lighthouse else { sendRoleError(conn, expected: "AA_LIGHTHOUSE", actual: currentRole); return }
            sendJSON(conn: conn, status: 200, obj: engine.handleLighthouseConfig(jsonBody))
            return
        }

        if method == "POST" && path == "/lighthouse-register-fpga" {
            guard currentRole == .lighthouse else { sendRoleError(conn, expected: "AA_LIGHTHOUSE", actual: currentRole); return }
            engine.handleLighthouseRegisterFpga(jsonBody) { [weak self] status, obj in
                self?.queue.async {
                    self?.sendJSON(conn: conn, status: status, obj: obj)
                }
            }
            return
        }

        if method == "POST" && path == "/lighthouse-register-gateway" {
            guard currentRole == .lighthouse else { sendRoleError(conn, expected: "AA_LIGHTHOUSE", actual: currentRole); return }
            let xff = (headers["x-forwarded-for"] ?? "").split(separator: ",").first.map { String($0).trimmingCharacters(in: .whitespaces) } ?? ""
            let remoteIp = !xff.isEmpty ? xff : extractRemoteIP(from: conn)
            engine.handleLighthouseRegisterGatewayHttp(jsonBody, remoteIp: remoteIp) { [weak self] ack in
                self?.queue.async {
                    self?.sendJSON(conn: conn, status: 200, obj: ack)
                }
            }
            return
        }

        if method == "POST" && path == "/lighthouse-punch" {
            guard currentRole == .lighthouse else { sendRoleError(conn, expected: "AA_LIGHTHOUSE", actual: currentRole); return }
            sendJSON(conn: conn, status: 200, obj: engine.handleLighthousePunch())
            return
        }

        if method == "POST" && path == "/lighthouse-stop" {
            guard currentRole == .lighthouse else { sendRoleError(conn, expected: "AA_LIGHTHOUSE", actual: currentRole); return }
            sendJSON(conn: conn, status: 200, obj: engine.handleLighthouseStop())
            return
        }

        if method == "POST" && path == "/lighthouse-ring" {
            guard currentRole == .lighthouse else { sendRoleError(conn, expected: "AA_LIGHTHOUSE", actual: currentRole); return }
            engine.handleLighthouseRing { [weak self] topo in
                self?.queue.async {
                    self?.sendJSON(conn: conn, status: 200, obj: topo)
                }
            }
            return
        }

        sendResponse(conn: conn, status: 404, statusText: "Not Found", contentType: "text/plain", body: Data("Not Found".utf8))
    }

    // MARK: - SSE Event Streaming

    private func registerSSEClient(_ conn: NWConnection) {
        let key = ObjectIdentifier(conn)
        sseClients[key] = conn
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .cancelled, .failed:
                self?.sseClients.removeValue(forKey: key)
            default:
                break
            }
        }

        let header = [
            "HTTP/1.1 200 OK",
            "Content-Type: text/event-stream",
            "Cache-Control: no-cache",
            "Connection: keep-alive",
            "Access-Control-Allow-Origin: *",
            "",
            ""
        ].joined(separator: "\r\n")

        var initialData = Data(header.utf8)
        for log in engine.getRecentLogsSnapshot() {
            if let encoded = AAProtocol.jsonEncode(log), let str = String(data: encoded, encoding: .utf8) {
                initialData.append(Data("data: \(str)\n\n".utf8))
            }
        }

        conn.send(content: initialData, completion: .contentProcessed { [weak self] err in
            if err != nil {
                self?.sseClients.removeValue(forKey: key)
                conn.cancel()
            }
        })
    }

    private func broadcastSSE(_ payload: [String: Any]) {
        guard let encoded = AAProtocol.jsonEncode(payload),
              let jsonStr = String(data: encoded, encoding: .utf8) else { return }
        let frame = Data("data: \(jsonStr)\n\n".utf8)
        queue.async { [weak self] in
            guard let self = self else { return }
            for (key, conn) in self.sseClients {
                conn.send(content: frame, completion: .contentProcessed { [weak self] err in
                    if err != nil {
                        self?.sseClients.removeValue(forKey: key)
                        conn.cancel()
                    }
                })
            }
        }
    }

    // MARK: - Response Helpers

    private func extractRemoteIP(from conn: NWConnection) -> String {
        if case let .hostPort(host, _) = conn.endpoint {
            switch host {
            case .ipv4(let addr):
                let b = addr.rawValue
                if b.count == 4 {
                    return "\(b[0]).\(b[1]).\(b[2]).\(b[3])"
                }
            case .ipv6(let addr6):
                if let v4 = addr6.asIPv4 {
                    let b = v4.rawValue
                    if b.count == 4 {
                        return "\(b[0]).\(b[1]).\(b[2]).\(b[3])"
                    }
                }
            default:
                break
            }
        }
        return ""
    }

    private func sendRoleError(_ conn: NWConnection, expected: String, actual: AARole) {
        sendJSON(conn: conn, status: 403, obj: [
            "error": "Endpoint only available in \(expected) mode",
            "role": actual.rawValue
        ])
    }

    private func sendJSON(conn: NWConnection, status: Int, obj: Any) {
        let data = AAProtocol.jsonEncode(obj) ?? Data("{}".utf8)
        sendResponse(conn: conn, status: status, statusText: status < 400 ? "OK" : "Error", contentType: "application/json; charset=utf-8", body: data)
    }

    @discardableResult
    private func serveBundledResource(conn: NWConnection, filename: String, contentType: String, send404IfMissing: Bool = true) -> Bool {
        let ns = filename as NSString
        let name = ns.deletingPathExtension
        let ext = ns.pathExtension
        let url = Bundle.main.url(forResource: name, withExtension: ext.isEmpty ? nil : ext, subdirectory: "Resources")
            ?? Bundle.main.url(forResource: name, withExtension: ext.isEmpty ? nil : ext)

        if let fileURL = url, let data = try? Data(contentsOf: fileURL) {
            sendResponse(conn: conn, status: 200, statusText: "OK", contentType: contentType, body: data)
            return true
        }
        if send404IfMissing {
            sendResponse(conn: conn, status: 404, statusText: "Not Found", contentType: "text/plain", body: Data("Resource not found: \(filename)".utf8))
        }
        return false
    }

    private func sendResponse(
        conn: NWConnection,
        status: Int,
        statusText: String,
        contentType: String,
        extraHeaders: [String: String] = [:],
        body: Data
    ) {
        var headerLines = [
            "HTTP/1.1 \(status) \(statusText)",
            "Content-Type: \(contentType)",
            "Content-Length: \(body.count)",
            "Access-Control-Allow-Origin: *",
            "Access-Control-Allow-Methods: GET, POST, OPTIONS",
            "Access-Control-Allow-Headers: Content-Type",
            "X-Content-Type-Options: nosniff",
            "Connection: close"
        ]
        for (k, v) in extraHeaders {
            headerLines.append("\(k): \(v)")
        }
        headerLines.append("")
        headerLines.append("")
        var payload = Data(headerLines.joined(separator: "\r\n").utf8)
        payload.append(body)

        conn.send(content: payload, completion: .contentProcessed { _ in
            conn.cancel()
        })
    }
}
