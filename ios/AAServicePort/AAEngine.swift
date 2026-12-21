import Foundation
import Security

// ============================================================================
// AAEngine — Native iOS Protocol Engine for BOTH AA Service Port Gateway &
// AA Lighthouse (Wire-compatible with server.js v2.6.1 & AA_wrapper_stableAA_E.bit)
// ============================================================================

private final class CaddyTrustDelegate: NSObject, URLSessionDelegate {
    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        if challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
           let trust = challenge.protectionSpace.serverTrust {
            completionHandler(.useCredential, URLCredential(trust: trust))
        } else {
            completionHandler(.performDefaultHandling, nil)
        }
    }
}

final class AAEngine {
    let engineQueue = DispatchQueue(label: "com.xlyns.ultraweb.engine", qos: .userInitiated)
    let fileManager = AAFileManager()
    private let udp = UDPTransport()
    private let caddyDelegate = CaddyTrustDelegate()
    private lazy var caddySession: URLSession = {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 4.0
        cfg.timeoutIntervalForResource = 5.0
        return URLSession(configuration: cfg, delegate: caddyDelegate, delegateQueue: nil)
    }()

    private let roleDefaultsKey = "AARolePreference"
    private let sessionGatewayId = "gw-" + AAProtocol.randomHex(byteCount: 3)

    private(set) var role: AARole
    private var httpPort: UInt16 = AAConstants.defaultHttpPort
    private var udpPort: UInt16 = AAConstants.defaultUdpPort
    private var allowLocalFpgaLan = false

    private var externalPublicIp = ""
    private var stunPublicIp = ""
    private var stunPublicPort: UInt16 = 0
    private var remoteFpgaIp = ""
    private var remoteFpgaPort: UInt16 = AAConstants.defaultFpgaPort
    private var activeNatMethod = "TRAVERSAL"

    private var lastUdpTxTime: Int64 = 0
    private var lastUdpRxTime: Int64 = 0

    // Adaptive intercontinental RTT & FPGA BRAM slowdown backpressure
    private var ringRttEwmaMs = 0
    private var fpgaSlowdownUntil: Int64 = 0
    private var fpgaTxPaceMs = 0
    private var fpgaSlowdownCount = 0

    // Service Port Gateway State
    private struct GatewayConfigState {
        var lighthouseAddr = "\(AAConstants.defaultLighthouseHost):\(AAConstants.defaultLighthousePort)"
        var imprintFpga = ""
        var imprintDirectAddr = "" // Live CGNAT-translated IP:Port learned directly from imprinted FPGA replies
        var connectFpga = ""
        var assignedRingPeer = ""
        var upstreamFpga = ""
        var upstreamFpgaAckTs: Int64?
        var recommendedFpga = ""
        var userDisconnected = false
        var connected = false
        var stage4Autonomous = false
        var observedPublicAddr = ""
        var lastLighthouseAddr = ""
        var lastStage1Ts: Int64?
        var lastStage2Ts: Int64?
        var lastStage3Ts: Int64?
        var imprintFpgaAckTs: Int64?
        var peerFpgaAckTs: Int64?
        var peerFpgaRxTs: Int64?
        var availableFpgas: [[String: Any]] = []
    }
    private var gatewayConfig = GatewayConfigState()

    // Lighthouse State
    private struct LighthouseConfigState {
        var aaPortsList: [AddressEntry] = []
        var servantFpgaList: [AddressEntry] = []
        var intervalSec = 15
        var scheduledTime = "NOW"
        var autoStopOnStage4 = true
        var stage4AllReady = false
        var active = false
        var nextPunchAt: Int64?
        var lastStage1Ts: Int64?
        var lastStage2Ts: Int64?
        var lastStage3Ts: Int64?
        var cycleCount = 0
    }
    private var lighthouseConfig = LighthouseConfigState()
    private var lighthouseTopology: [String: [String: Any]] = [:]
    private var onlineFpgas: [String: [String: Any]] = [:]
    private var servantFpgaStatus: [String: [String: Any]] = [:]
    private var nodeRegistry: [String: [String: Any]] = [:]

    // Ring Search, File Delivery & Deduplication Maps
    private final class SearchRecord {
        let searchId: String
        let query: String
        let includeFiles: Bool
        let startedAt: Int64
        var localMatches: [Any]
        var results: [[String: Any]] = []
        init(searchId: String, query: String, includeFiles: Bool, localMatches: [Any]) {
            self.searchId = searchId
            self.query = query
            self.includeFiles = includeFiles
            self.startedAt = AAProtocol.nowMs()
            self.localMatches = localMatches
        }
    }
    private var ringSearchResults: [String: SearchRecord] = [:]
    private var pendingFileRequests: [String: [String: Any]] = [:]
    private var pendingPlainLoopbacks: [String: (count: Int, expiresAt: Int64)] = [:]
    private var recentOwnTransferKeys: [String: (expiresAt: Int64, selfLoopTest: Bool)] = [:]
    private var completedRingTransferKeys: [String: Int64] = [:]
    private var seenControlIds: [String: Int64] = [:]

    // Chunked Stop-and-Wait TX & Reassembly
    private final class ReassemblyEntry {
        let magic: UInt16
        let transferId: Int
        let totalPackets: Int
        var packets: [Data?]
        var received = 0
        var lastSeen: Int64
        var lastLoggedPct = 0
        init(magic: UInt16, transferId: Int, totalPackets: Int) {
            self.magic = magic
            self.transferId = transferId
            self.totalPackets = totalPackets
            self.packets = Array(repeating: nil, count: totalPackets)
            self.lastSeen = AAProtocol.nowMs()
        }
    }
    private var reassemblyMap: [String: ReassemblyEntry] = [:]

    private final class ActiveTransferState {
        let transferId: Int
        let magic: UInt16
        let payload: Data
        let totalPackets: Int
        var currentPacketIndex = 0
        var retries = 0
        var consecutiveFailures = 0
        var targetIp = ""
        var targetPort: UInt16 = 5000
        let sourceTag: String
        let selfLoopTest: Bool
        var retryWorkItem: DispatchWorkItem?
        var paceWorkItem: DispatchWorkItem?
        var packetSentAt: Int64 = 0
        var lastProgressPct = 0
        var aborted = false
        let startedAt: Int64 = AAProtocol.nowMs()

        init(transferId: Int, magic: UInt16, payload: Data, totalPackets: Int, sourceTag: String, selfLoopTest: Bool) {
            self.transferId = transferId
            self.magic = magic
            self.payload = payload
            self.totalPackets = totalPackets
            self.sourceTag = sourceTag
            self.selfLoopTest = selfLoopTest
        }
    }
    private var activeTransfers: [Int: ActiveTransferState] = [:]
    private var nextTransferId = Int.random(in: 0..<32)

    private struct QueuedFragmentJob {
        let payload: Data
        let rawHost: String
        let rawPort: UInt16
        let sourceTag: String
        let magic: UInt16
        let selfLoopTest: Bool
        let onAccepted: ((Error?, [String: Any]?) -> Void)?
    }
    private var fragmentTxQueue: [QueuedFragmentJob] = []

    // BRAM Capture State ('?' Trigger Flush)
    private final class BramCaptureState {
        let totalChunks: Int
        var receivedChunks = 0
        var seen: [Bool]
        var buffer: Data
        var lastLogPct = 0
        var timeoutItem: DispatchWorkItem?
        init(totalChunks: Int) {
            self.totalChunks = totalChunks
            self.seen = Array(repeating: false, count: totalChunks)
            self.buffer = Data(count: 1024 * 512)
        }
    }
    private var bramCaptureState: BramCaptureState?

    // Timers
    private var sweeperTimer: DispatchSourceTimer?
    private var gatewayKeepaliveTimer: DispatchSourceTimer?
    private var lighthouseStartWork: DispatchWorkItem?
    private var lighthouseIntervalTimer: DispatchSourceTimer?

    // Event Hooks & Recent Log Ring Buffer (for late-connecting UI / SSE)
    private var recentLogs: [AALogEntry] = []
    var onEvent: (([String: Any]) -> Void)?
    var onRoleChanged: ((AARole) -> Void)?

    private var isLighthouse: Bool { role == .lighthouse }
    private var isServicePort: Bool { role == .servicePort }

    private let stunServers: [(host: String, port: UInt16)] = [
        ("stun.l.google.com", 19302),
        ("stun.cloudflare.com", 3478)
    ]

    init() {
        if let savedRole = UserDefaults.standard.string(forKey: roleDefaultsKey),
           let parsed = AARole(rawValue: savedRole) {
            self.role = parsed
        } else {
            self.role = .servicePort
        }
    }

    // MARK: - Lifecycle

    func start(httpPort: UInt16) {
        engineQueue.async { [weak self] in
            guard let self = self else { return }
            self.httpPort = httpPort
            self.udp.onMessage = { [weak self] data, rinfo in
                self?.engineQueue.async {
                    self?.handleUdpMessage(data, rinfo: rinfo)
                }
            }
            self.udp.onError = { [weak self] errMsg in
                self?.engineQueue.async {
                    self?.pushLog("UDP", 0, "Error", errMsg)
                }
            }

            self.udp.start(preferredPort: AAConstants.defaultUdpPort) { [weak self] boundPort, errMsg in
                guard let self = self else { return }
                self.engineQueue.async {
                    if let errMsg = errMsg {
                        self.pushLog("UDP", 0, "Error", errMsg)
                        return
                    }
                    self.udpPort = boundPort
                    self.pushLog("Startup", 0, "Ready", "\(self.role.rawValue) UDP listening on 0.0.0.0:\(boundPort) (Dual-Stack IPv4/NAT64)")
                    self.startSweeperTimer()
                    self.probeStunPublicEndpoint()
                    self.probeHttpsPublicIp()
                    if self.isServicePort {
                        self.startGatewayKeepaliveLoop()
                        self.engineQueue.asyncAfter(deadline: .now() + 0.5) {
                            self.sendGatewayStage1Beacon(reason: "STARTUP")
                        }
                    }
                    self.broadcastTopology()
                }
            }
        }
    }

    func stop() {
        engineQueue.sync {
            self.stopLighthouseScheduleInternal()
            self.sweeperTimer?.cancel()
            self.sweeperTimer = nil
            self.gatewayKeepaliveTimer?.cancel()
            self.gatewayKeepaliveTimer = nil
            self.udp.stop()
        }
    }

    func handleAppBecameActive() {
        engineQueue.async { [weak self] in
            guard let self = self else { return }
            self.probeStunPublicEndpoint()
            self.probeHttpsPublicIp()
            if self.isServicePort {
                if self.gatewayConfig.connected && !self.gatewayConfig.imprintFpga.isEmpty {
                    self.sendDirectFpgaStage3Punch(reason: "FOREGROUND_RESUME")
                    self.sendUpstreamFpgaPunch(reason: "FOREGROUND_RESUME")
                }
                if !self.isLighthouseNoLongerNeeded() {
                    self.sendGatewayStage1Beacon(reason: "FOREGROUND_RESUME")
                }
            }
        }
    }

    func switchRole(to newRole: AARole) {
        engineQueue.async { [weak self] in
            guard let self = self, self.role != newRole else { return }
            self.stopLighthouseScheduleInternal()
            self.gatewayKeepaliveTimer?.cancel()
            self.gatewayKeepaliveTimer = nil

            self.role = newRole
            UserDefaults.standard.set(newRole.rawValue, forKey: self.roleDefaultsKey)
            self.pushLog("Role", 0, "Switched", "Active role switched to \(newRole.rawValue)")

            self.probeStunPublicEndpoint()
            if self.isServicePort {
                self.startGatewayKeepaliveLoop()
                self.sendGatewayStage1Beacon(reason: "ROLE_SWITCH")
            }
            self.broadcastTopology()
            let cb = self.onRoleChanged
            DispatchQueue.main.async {
                cb?(newRole)
            }
        }
    }

    func getCurrentRole() -> AARole {
        return engineQueue.sync { self.role }
    }

    func getRecentLogsSnapshot() -> [[String: Any]] {
        return engineQueue.sync { self.recentLogs.map { $0.toDict() } }
    }

    // MARK: - Event Emission & Deduplication

    private func pushEvent(_ payload: [String: Any]) {
        onEvent?(payload)
    }

    private func pushLog(_ operation: String, _ bytes: Int, _ status: String, _ message: String) {
        let entry = AALogEntry(
            ts: AAProtocol.nowMs(),
            operation: operation,
            bytes: bytes >= 0 ? String(bytes) : "-",
            status: status,
            message: message
        )
        recentLogs.append(entry)
        if recentLogs.count > 250 {
            recentLogs.removeFirst(recentLogs.count - 250)
        }
        pushEvent(entry.toDict())
    }

    private func rememberControlKey(_ key: String, ttlMs: Int64 = 30000) -> Bool {
        let now = AAProtocol.nowMs()
        if seenControlIds.count > 512 {
            seenControlIds = seenControlIds.filter { $0.value > now }
        }
        if let exp = seenControlIds[key], exp > now {
            return false
        }
        seenControlIds[key] = now + ttlMs
        return true
    }

    private func getEffectiveRetryTimeoutMs() -> Int {
        let adaptive = ringRttEwmaMs > 0 ? ringRttEwmaMs * 3 : AAConstants.retryTimeoutMs
        let base = max(AAConstants.retryTimeoutMs, min(AAConstants.maxRetryTimeoutMs, adaptive))
        return AAProtocol.nowMs() < fpgaSlowdownUntil ? min(AAConstants.maxRetryTimeoutMs, base + 400) : base
    }

    private func getEffectiveTxPaceMs() -> Int {
        if AAProtocol.nowMs() < fpgaSlowdownUntil {
            return max(15, fpgaTxPaceMs > 0 ? fpgaTxPaceMs : 25)
        }
        if fpgaTxPaceMs > 0 { fpgaTxPaceMs = 0 }
        return 0
    }

    private func getEffectiveGatewayEndpoint() -> String {
        if !gatewayConfig.observedPublicAddr.isEmpty,
           let obs = AAProtocol.parseAddressEntry(gatewayConfig.observedPublicAddr, defaultPort: udpPort),
           !AAProtocol.isLocalhostHost(obs.host),
           (!AAProtocol.isPrivateIpv4(obs.host) || allowLocalFpgaLan) {
            return obs.address
        }
        if !stunPublicIp.isEmpty && stunPublicPort > 0 && !AAProtocol.isPrivateIpv4(stunPublicIp) {
            return "\(stunPublicIp):\(stunPublicPort)"
        }
        if !externalPublicIp.isEmpty && !AAProtocol.isPrivateIpv4(externalPublicIp) {
            return "\(externalPublicIp):\(stunPublicPort > 0 ? stunPublicPort : udpPort)"
        }
        return sessionGatewayId
    }

    private func getImprintFpgaEntry() -> AddressEntry? {
        let raw = !gatewayConfig.imprintDirectAddr.isEmpty ? gatewayConfig.imprintDirectAddr : gatewayConfig.imprintFpga
        guard let parsed = AAProtocol.parseAddressEntry(raw, defaultPort: 5000) else {
            return nil
        }
        if AAProtocol.isLocalhostHost(parsed.host) { return nil }
        if AAProtocol.isPrivateIpv4(parsed.host) && !allowLocalFpgaLan { return nil }
        return parsed
    }

    private func isFromImprintFpga(_ rinfo: UDPRemoteInfo) -> Bool {
        guard isServicePort else { return false }
        if !gatewayConfig.imprintFpga.isEmpty && rinfo.endpoint == gatewayConfig.imprintFpga { return true }
        if !gatewayConfig.imprintDirectAddr.isEmpty && rinfo.endpoint == gatewayConfig.imprintDirectAddr { return true }
        return false
    }

    private func latchImprintFpgaLivePort(_ rinfo: UDPRemoteInfo, sourceTag: String) {
        guard isServicePort, gatewayConfig.connected, rinfo.port > 0, rinfo.port != udpPort else { return }
        guard let imp = AAProtocol.parseAddressEntry(gatewayConfig.imprintFpga, defaultPort: 5000) else { return }
        guard rinfo.address == imp.host else { return }
        if rinfo.port != imp.port {
            let liveAddr = rinfo.endpoint
            if gatewayConfig.imprintDirectAddr != liveAddr {
                gatewayConfig.imprintDirectAddr = liveAddr
                remoteFpgaIp = rinfo.address
                remoteFpgaPort = rinfo.port
                pushLog("CGNAT-Port", 0, "Latched", "Direct FPGA port \(imp.address) -> \(liveAddr) (\(sourceTag))")
            }
        } else if !gatewayConfig.imprintDirectAddr.isEmpty {
            gatewayConfig.imprintDirectAddr = ""
            remoteFpgaIp = imp.host
            remoteFpgaPort = imp.port
        }
    }

    private func isLighthouseSelfIp(_ hostOrIp: String, port: UInt16 = 5000) -> Bool {
        guard isLighthouse, !hostOrIp.isEmpty else { return false }
        let h = hostOrIp.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if AAProtocol.isLocalhostHost(h) { return true }
        if AAProtocol.isPrivateIpv4(h) && !allowLocalFpgaLan { return true }
        if port == udpPort {
            let localIps = Set(UDPTransport.getLocalPrimaryIPv4s().map { $0.lowercased() })
            if localIps.contains(h) { return true }
            if !externalPublicIp.isEmpty && h == externalPublicIp.lowercased() { return true }
            if !stunPublicIp.isEmpty && h == stunPublicIp.lowercased() { return true }
        }
        return false
    }

    private func isFromUpstreamRingFpga(_ rinfo: UDPRemoteInfo) -> Bool {
        guard isServicePort else { return false }
        guard let fpga = getImprintFpgaEntry() else { return false }
        if isFromImprintFpga(rinfo) { return false }
        // Match 1: exact upstream FPGA IP:Port assigned by Lighthouse (supports CGNAT ports like :17550)
        if let up = AAProtocol.parseAddressEntry(gatewayConfig.upstreamFpga, defaultPort: 5000) {
            if rinfo.endpoint == up.address { return true }
            // Match 2: same host IP as upstream FPGA on a Symmetric-CGNAT shifted port (distinct from imprinted FPGA IP)
            if rinfo.address == up.host && rinfo.address != fpga.host && rinfo.port != udpPort { return true }
        }
        // Match 3: standard port 5000 from any other ring FPGA
        return rinfo.port == 5000
    }

    // MARK: - Timers

    private func startSweeperTimer() {
        sweeperTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: engineQueue)
        timer.schedule(deadline: .now() + 5.0, repeating: 5.0)
        timer.setEventHandler { [weak self] in
            guard let self = self else { return }
            let now = AAProtocol.nowMs()
            let expiredKeys = self.reassemblyMap.filter { now - $0.value.lastSeen > AAConstants.transferTimeoutMs }.map { $0.key }
            for key in expiredKeys {
                self.finalizeIncompleteTransfer(key: key)
            }
        }
        timer.resume()
        sweeperTimer = timer
    }

    private func startGatewayKeepaliveLoop() {
        gatewayKeepaliveTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: engineQueue)
        timer.schedule(deadline: .now() + 12.0, repeating: 12.0)
        timer.setEventHandler { [weak self] in
            guard let self = self, self.isServicePort else { return }
            if self.isLighthouseNoLongerNeeded() {
                self.sendDirectFpgaStage3Punch(reason: "STAGE4_KEEPALIVE")
                self.sendUpstreamFpgaPunch(reason: "STAGE4_KEEPALIVE")
            } else if self.gatewayConfig.connected && !self.gatewayConfig.imprintFpga.isEmpty {
                self.sendGatewayStage1Beacon(reason: "KEEPALIVE")
                self.sendDirectFpgaStage3Punch(reason: "STAGE3_RETRY")
                self.sendUpstreamFpgaPunch(reason: "KEEPALIVE")
            } else {
                self.sendGatewayStage1Beacon(reason: "KEEPALIVE")
            }
        }
        timer.resume()
        gatewayKeepaliveTimer = timer
    }

    // MARK: - STUN & Public IP Discovery

    private func probeStunPublicEndpoint() {
        let req = AAProtocol.buildStunBindingRequest()
        for srv in stunServers {
            udp.send(req, toHost: srv.host, port: srv.port, allowPrivate: false, completion: nil)
        }
    }

    private func probeHttpsPublicIp() {
        guard let url = URL(string: "https://api.ipify.org?format=json") else { return }
        let task = URLSession.shared.dataTask(with: url) { [weak self] data, _, _ in
            guard let self = self, let data = data,
                  let dict = AAProtocol.jsonDecodeDict(data) else { return }
            let ip = AAProtocol.jsonString(dict, "ip").trimmingCharacters(in: .whitespacesAndNewlines)
            guard AAProtocol.isIpv4Literal(ip) else { return }
            self.engineQueue.async {
                if self.externalPublicIp.isEmpty {
                    self.externalPublicIp = ip
                    if self.isServicePort && self.gatewayConfig.observedPublicAddr.isEmpty {
                        let p = self.stunPublicPort > 0 ? self.stunPublicPort : self.udpPort
                        self.gatewayConfig.observedPublicAddr = "\(ip):\(p)"
                    }
                    self.pushLog("PublicIP", 0, "Discovered", "External IP: \(ip)")
                    self.broadcastTopology()
                }
            }
        }
        task.resume()
    }

    // MARK: - Control UDP TX Helper

    private func sendControlUdp(
        _ payloadObj: [String: Any],
        targetHost: String,
        targetPort: UInt16,
        sourceTag: String,
        completion: ((Error?, String, UInt16) -> Void)? = nil
    ) {
        guard let data = AAProtocol.jsonEncode(payloadObj) else {
            completion?(NSError(domain: "AAEngine", code: 1, userInfo: [NSLocalizedDescriptionKey: "Failed to encode JSON"]), "", targetPort)
            return
        }
        lastUdpTxTime = AAProtocol.nowMs()
        udp.send(data, toHost: targetHost, port: targetPort, allowPrivate: allowLocalFpgaLan) { [weak self] err, resolvedIp, port in
            self?.engineQueue.async {
                if let err = err {
                    self?.pushLog(sourceTag, data.count, "Error", "-> \(targetHost):\(targetPort) (\(err.localizedDescription))")
                }
                completion?(err, resolvedIp, port)
            }
        }
    }

    private func relayRawBufferToImprintFpga(_ data: Data, sourceTag: String, dedupKey: String, dedupTtlMs: Int64 = 2000) -> Bool {
        guard isServicePort, !data.isEmpty, let fpga = getImprintFpgaEntry() else { return false }
        if !dedupKey.isEmpty && !rememberControlKey(dedupKey, ttlMs: dedupTtlMs) { return false }
        lastUdpTxTime = AAProtocol.nowMs()
        udp.send(data, toHost: fpga.host, port: fpga.port, allowPrivate: allowLocalFpgaLan) { [weak self] err, _, _ in
            if let err = err {
                self?.engineQueue.async {
                    self?.pushLog(sourceTag, data.count, "Relay Error", "-> FPGA \(fpga.address) (\(err.localizedDescription))")
                }
            }
        }
        return true
    }

    // MARK: - Stage 1 / 2 / 3 / 4 Gateway Helpers

    private func getActiveLighthouseTarget() -> AddressEntry? {
        let raw = !gatewayConfig.lighthouseAddr.isEmpty
            ? gatewayConfig.lighthouseAddr
            : (!gatewayConfig.lastLighthouseAddr.isEmpty
                ? gatewayConfig.lastLighthouseAddr
                : "\(AAConstants.defaultLighthouseHost):\(AAConstants.defaultLighthousePort)")
        return AAProtocol.parseAddressEntry(raw, defaultPort: AAConstants.defaultLighthousePort)
    }

    private func isLighthouseNoLongerNeeded() -> Bool {
        guard gatewayConfig.stage4Autonomous else { return false }
        guard gatewayConfig.lastStage1Ts != nil else { return false }
        let isMultiFpga = gatewayConfig.availableFpgas.count >= 2 || !gatewayConfig.upstreamFpga.isEmpty
        if isMultiFpga && gatewayConfig.upstreamFpgaAckTs == nil { return false }
        return true
    }

    private func syncGatewayImprint(imprintRaw: String?, connectRaw: String?, lighthouseRaw: String?, userDisconnected: Bool = false) {
        if let lhRaw = lighthouseRaw {
            if let lh = AAProtocol.parseAddressEntry(lhRaw, defaultPort: AAConstants.defaultLighthousePort) {
                if !AAProtocol.isLocalhostHost(lh.host) && (!AAProtocol.isPrivateIpv4(lh.host) || allowLocalFpgaLan) {
                    gatewayConfig.lighthouseAddr = lh.address
                } else {
                    pushLog("Internet-Only", 0, "Blocked", "Rejected non-public Lighthouse address \(lh.address)")
                }
            }
        }
        var imprintParsed = AAProtocol.parseAddressEntry(imprintRaw, defaultPort: 5000)
        if let imp = imprintParsed,
           AAProtocol.isLocalhostHost(imp.host) || (AAProtocol.isPrivateIpv4(imp.host) && !allowLocalFpgaLan) {
            pushLog("Internet-Only", 0, "Blocked", "Rejected non-public FPGA target \(imp.address) (must use public Internet IP)")
            imprintParsed = nil
        }
        var connectParsed = AAProtocol.parseAddressEntry(connectRaw, defaultPort: 5000)
        if let conn = connectParsed,
           AAProtocol.isLocalhostHost(conn.host) || (AAProtocol.isPrivateIpv4(conn.host) && !allowLocalFpgaLan) {
            connectParsed = nil
        }

        let prevImprint = gatewayConfig.imprintFpga
        gatewayConfig.imprintFpga = imprintParsed?.address ?? ""
        if connectRaw != nil {
            gatewayConfig.connectFpga = connectParsed?.address ?? ""
        }
        gatewayConfig.connected = imprintParsed != nil
        if imprintParsed != nil {
            gatewayConfig.userDisconnected = false
        } else if userDisconnected {
            gatewayConfig.userDisconnected = true
        }
        if imprintParsed == nil || imprintParsed?.address != prevImprint {
            gatewayConfig.imprintDirectAddr = ""
            gatewayConfig.imprintFpgaAckTs = nil
            gatewayConfig.stage4Autonomous = false
        }
        if let imp = imprintParsed {
            remoteFpgaIp = imp.host
            remoteFpgaPort = imp.port
        } else {
            remoteFpgaIp = ""
        }
    }

    private func buildGatewayStage1HelloPacket(typeOverride: String = "AA_GATEWAY_STAGE1_HELLO", isKeepalive: Bool = false) -> [String: Any] {
        let imprintParsed = AAProtocol.parseAddressEntry(gatewayConfig.imprintFpga, defaultPort: 5000)
        let connectStr = !gatewayConfig.assignedRingPeer.isEmpty ? gatewayConfig.assignedRingPeer : gatewayConfig.connectFpga
        let connectParsed = AAProtocol.parseAddressEntry(connectStr, defaultPort: 5000)
        let publicIpOut = (!stunPublicIp.isEmpty && !AAProtocol.isPrivateIpv4(stunPublicIp))
            ? stunPublicIp
            : ((!externalPublicIp.isEmpty && !AAProtocol.isPrivateIpv4(externalPublicIp)) ? externalPublicIp : "")
        let effPort = Int(stunPublicPort > 0 ? stunPublicPort : udpPort)
        let obsAddr = !gatewayConfig.observedPublicAddr.isEmpty
            ? gatewayConfig.observedPublicAddr
            : (publicIpOut.isEmpty ? "" : "\(publicIpOut):\(effPort)")

        return [
            "type": typeOverride,
            "stage": 1,
            "publicIp": publicIpOut,
            "publicUdpPort": effPort,
            "gatewayHost": publicIpOut,
            "gatewayHttpPort": Int(httpPort),
            "gatewayUdpPort": effPort,
            "observedPublicAddr": obsAddr,
            "localIps": UDPTransport.getLocalPrimaryIPv4s(),
            "action": imprintParsed != nil ? "CONNECT" : "DISCONNECT",
            "imprintFpga": imprintParsed?.address ?? "",
            "connectFpga": connectParsed?.address ?? "",
            "stage4Autonomous": gatewayConfig.stage4Autonomous,
            "isKeepalive": isKeepalive,
            "platform": "iOS",
            "ts": AAProtocol.nowMs()
        ]
    }

    private func registerGatewayViaHttpCaddy(reason: String = "AUTO") {
        guard isServicePort else { return }
        if isLighthouseNoLongerNeeded() && reason == "KEEPALIVE" { return }
        guard let lhTarget = getActiveLighthouseTarget() else { return }
        if AAProtocol.isLocalhostHost(lhTarget.host) || (AAProtocol.isPrivateIpv4(lhTarget.host) && !allowLocalFpgaLan) { return }

        let imprintParsed = AAProtocol.parseAddressEntry(gatewayConfig.imprintFpga, defaultPort: 5000)
        let connectStr = !gatewayConfig.assignedRingPeer.isEmpty ? gatewayConfig.assignedRingPeer : gatewayConfig.connectFpga
        let connectParsed = AAProtocol.parseAddressEntry(connectStr, defaultPort: 5000)
        let publicIpOut = (!stunPublicIp.isEmpty && !AAProtocol.isPrivateIpv4(stunPublicIp))
            ? stunPublicIp
            : ((!externalPublicIp.isEmpty && !AAProtocol.isPrivateIpv4(externalPublicIp)) ? externalPublicIp : "")
        let effPort = Int(stunPublicPort > 0 ? stunPublicPort : udpPort)
        let obsAddr = !gatewayConfig.observedPublicAddr.isEmpty
            ? gatewayConfig.observedPublicAddr
            : (publicIpOut.isEmpty ? "" : "\(publicIpOut):\(effPort)")

        let bodyObj: [String: Any] = [
            "type": "AA_GATEWAY_CADDY_REGISTER",
            "reason": reason,
            "publicIp": publicIpOut,
            "publicUdpPort": effPort,
            "observedPublicAddr": obsAddr,
            "gatewayHost": publicIpOut,
            "gatewayHttpPort": Int(httpPort),
            "gatewayUdpPort": effPort,
            "localIps": UDPTransport.getLocalPrimaryIPv4s(),
            "action": imprintParsed != nil ? "CONNECT" : "DISCONNECT",
            "imprintFpga": imprintParsed?.address ?? "",
            "connectFpga": connectParsed?.address ?? "",
            "stage4Autonomous": gatewayConfig.stage4Autonomous,
            "platform": "iOS",
            "ts": AAProtocol.nowMs()
        ]
        guard let bodyData = AAProtocol.jsonEncode(bodyObj) else { return }

        func tryPost(scheme: String, port: UInt16, onFail: (() -> Void)?) {
            guard let url = URL(string: "\(scheme)://\(lhTarget.host):\(port)/lighthouse-register-gateway") else {
                onFail?()
                return
            }
            var req = URLRequest(url: url, timeoutInterval: 3.5)
            req.httpMethod = "POST"
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
            req.httpBody = bodyData

            let task = caddySession.dataTask(with: req) { [weak self] data, response, error in
                guard let self = self else { return }
                let statusCode = (response as? HTTPURLResponse)?.statusCode ?? 0
                if error == nil, statusCode >= 200, statusCode < 300, let data = data,
                   let ack = AAProtocol.jsonDecodeDict(data) {
                    self.engineQueue.async {
                        self.applyLighthouseStage1AckPayload(ack, senderAddr: "\(lhTarget.host):\(port)")
                        if reason != "KEEPALIVE" {
                            let obs = AAProtocol.jsonString(ack, "observedAddr", default: self.getEffectiveGatewayEndpoint())
                            self.pushLog("Caddy-HTTPS", bodyData.count, "Registered", "Informed Lighthouse \(scheme)://\(lhTarget.host):\(port) of \(obs)")
                        }
                    }
                } else {
                    onFail?()
                }
            }
            task.resume()
        }

        tryPost(scheme: "https", port: AAConstants.lighthouseCaddyPort) {
            tryPost(scheme: "http", port: lhTarget.port, onFail: nil)
        }
    }

    private func sendGatewayStage1Beacon(reason: String = "BEACON") {
        guard isServicePort else { return }
        if isLighthouseNoLongerNeeded() && reason == "KEEPALIVE" { return }
        probeStunPublicEndpoint()
        registerGatewayViaHttpCaddy(reason: reason)
        guard let lhTarget = getActiveLighthouseTarget() else { return }

        let isKeepalive = reason == "KEEPALIVE"
        let pkt = buildGatewayStage1HelloPacket(typeOverride: "AA_GATEWAY_STAGE1_HELLO", isKeepalive: isKeepalive)
        let byteCount = AAProtocol.jsonEncode(pkt)?.count ?? 0
        sendControlUdp(pkt, targetHost: lhTarget.host, targetPort: lhTarget.port, sourceTag: "Stage1-Beacon") { [weak self] err, _, _ in
            guard let self = self, err == nil, !isKeepalive else { return }
            let action = AAProtocol.jsonString(pkt, "action", default: "DISCONNECT")
            let imp = AAProtocol.jsonString(pkt, "imprintFpga")
            self.pushLog(
                "Stage1-Beacon",
                byteCount,
                action,
                "Registered with Lighthouse \(lhTarget.address) (\(reason)): self=\(self.getEffectiveGatewayEndpoint()), imprint=\(imp.isEmpty ? "(blank)" : imp)"
            )
        }
    }

    private func applyLighthouseStage1AckPayload(_ parsed: [String: Any], senderAddr: String) {
        guard isServicePort else { return }
        if !senderAddr.isEmpty,
           let sParsed = AAProtocol.parseAddressEntry(senderAddr, defaultPort: AAConstants.defaultLighthousePort),
           !AAProtocol.isLocalhostHost(sParsed.host),
           (!AAProtocol.isPrivateIpv4(sParsed.host) || allowLocalFpgaLan) {
            gatewayConfig.lastLighthouseAddr = sParsed.address
        }
        gatewayConfig.lastStage1Ts = AAProtocol.nowMs()

        let obsStr = AAProtocol.jsonString(parsed, "observedAddr")
        if !obsStr.isEmpty,
           let obsHost = AAProtocol.parseAddressEntry(obsStr, defaultPort: udpPort),
           AAProtocol.isIpv4Literal(obsHost.host),
           !AAProtocol.isLocalhostHost(obsHost.host),
           (!AAProtocol.isPrivateIpv4(obsHost.host) || allowLocalFpgaLan) {
            gatewayConfig.observedPublicAddr = obsHost.address
            if externalPublicIp.isEmpty { externalPublicIp = obsHost.host }
            if stunPublicIp.isEmpty { stunPublicIp = obsHost.host }
            if stunPublicPort == 0 && obsHost.port > 0 { stunPublicPort = obsHost.port }
        }

        if let rawFpgas = parsed["onlineFpgas"] as? [[String: Any]] {
            let filtered = rawFpgas.filter { f in
                let addr = AAProtocol.jsonString(f, "numericAddr", default: AAProtocol.jsonString(f, "fpgaAddr"))
                guard let p = AAProtocol.parseAddressEntry(addr, defaultPort: 5000) else { return false }
                return !AAProtocol.isLocalhostHost(p.host) && (!AAProtocol.isPrivateIpv4(p.host) || allowLocalFpgaLan)
            }
            gatewayConfig.availableFpgas = filtered
            let selfAddr = getEffectiveGatewayEndpoint()
            let preferred = filtered.first(where: { AAProtocol.jsonBool($0, "online", default: true) && (AAProtocol.jsonString($0, "assignedGateway").isEmpty || AAProtocol.jsonString($0, "assignedGateway") == selfAddr) })
                ?? filtered.first(where: { AAProtocol.jsonBool($0, "online", default: true) })
                ?? filtered.first(where: { AAProtocol.jsonString($0, "assignedGateway").isEmpty || AAProtocol.jsonString($0, "assignedGateway") == selfAddr })
                ?? filtered.first
            if let pref = preferred {
                let recAddr = AAProtocol.jsonString(pref, "numericAddr", default: AAProtocol.jsonString(pref, "fpgaAddr"))
                gatewayConfig.recommendedFpga = recAddr
                let prefPeer = AAProtocol.jsonString(pref, "ringPeer")
                if gatewayConfig.assignedRingPeer.isEmpty && !prefPeer.isEmpty {
                    gatewayConfig.assignedRingPeer = prefPeer
                    if gatewayConfig.connectFpga.isEmpty {
                        gatewayConfig.connectFpga = prefPeer
                    }
                }
            } else {
                gatewayConfig.recommendedFpga = ""
            }
        }

        if let assignedPeer = parsed["assignedRingPeer"] as? String {
            gatewayConfig.assignedRingPeer = assignedPeer
            if !assignedPeer.isEmpty {
                gatewayConfig.connectFpga = assignedPeer
            } else if !gatewayConfig.connected {
                gatewayConfig.connectFpga = ""
            }
        }

        if let upStr = parsed["upstreamFpga"] as? String {
            let prevUp = gatewayConfig.upstreamFpga
            if let upParsed = AAProtocol.parseAddressEntry(upStr, defaultPort: 5000),
               !AAProtocol.isLocalhostHost(upParsed.host),
               (!AAProtocol.isPrivateIpv4(upParsed.host) || allowLocalFpgaLan) {
                let prevParsed = AAProtocol.parseAddressEntry(prevUp, defaultPort: 5000)
                let recentlyConfirmedSameHost = prevParsed != nil
                    && prevParsed!.host == upParsed.host
                    && gatewayConfig.upstreamFpgaAckTs != nil
                    && (AAProtocol.nowMs() - gatewayConfig.upstreamFpgaAckTs! < 30000)
                if !recentlyConfirmedSameHost {
                    gatewayConfig.upstreamFpga = upParsed.address
                    if upParsed.address != prevUp {
                        sendUpstreamFpgaPunch(reason: "STAGE1_ACK")
                    }
                }
            } else if upStr.isEmpty {
                gatewayConfig.upstreamFpga = ""
            }
        }
        broadcastTopology()
    }

    private func sendDirectFpgaStage3Punch(reason: String = "PUNCH") {
        guard isServicePort, let imp = getImprintFpgaEntry() else { return }
        let canonicalImprint = gatewayConfig.imprintFpga.isEmpty ? imp.address : gatewayConfig.imprintFpga
        let pkt: [String: Any] = [
            "type": "AA_STAGE3_GW_PUNCH",
            "stage": gatewayConfig.stage4Autonomous ? 4 : 3,
            "aaGateway": getEffectiveGatewayEndpoint(),
            "imprintFpga": canonicalImprint,
            "ts": AAProtocol.nowMs()
        ]
        let len = AAProtocol.jsonEncode(pkt)?.count ?? 0
        sendControlUdp(pkt, targetHost: imp.host, targetPort: imp.port, sourceTag: "Stage3-Punch") { [weak self] err, _, _ in
            if err == nil && reason != "STAGE4_KEEPALIVE" && reason != "STAGE3_RETRY" {
                self?.pushLog("Stage3-Punch", len, "Sent", "NAT Punch GW -> \(imp.address)")
            }
        }
    }

    private func sendUpstreamFpgaPunch(reason: String = "PUNCH") {
        guard isServicePort, let up = AAProtocol.parseAddressEntry(gatewayConfig.upstreamFpga, defaultPort: 5000) else { return }
        if AAProtocol.isLocalhostHost(up.host) || (AAProtocol.isPrivateIpv4(up.host) && !allowLocalFpgaLan) { return }
        if let imp = AAProtocol.parseAddressEntry(gatewayConfig.imprintFpga, defaultPort: 5000), up.address == imp.address { return }

        let pkt: [String: Any] = [
            "type": "AA_STAGE2_FPGA_HELLO",
            "stage": 2,
            "fromGateway": getEffectiveGatewayEndpoint(),
            "upstreamFpga": up.address,
            "port": Int(udpPort),
            "ts": AAProtocol.nowMs()
        ]
        let len = AAProtocol.jsonEncode(pkt)?.count ?? 0
        sendControlUdp(pkt, targetHost: up.host, targetPort: up.port, sourceTag: "Stage2-UpstreamPunch") { [weak self] err, _, _ in
            if err == nil && reason != "STAGE4_KEEPALIVE" && reason != "KEEPALIVE" {
                self?.pushLog("Stage2-Punch", len, "Sent", "NAT Punch GW -> Upstream FPGA \(up.address)")
            }
        }
    }

    private func executeGatewayStage3Imprint(reason: String = "MANUAL") {
        let imprintParsed = AAProtocol.parseAddressEntry(gatewayConfig.imprintFpga, defaultPort: 5000)
        let lhTarget = getActiveLighthouseTarget()

        guard let imp = imprintParsed else {
            gatewayConfig.connected = false
            gatewayConfig.imprintFpgaAckTs = nil
            gatewayConfig.stage4Autonomous = false
            remoteFpgaIp = ""
            pushLog("Stage3", 0, "Disconnected", "Imprint FPGA left blank -> disconnected from FPGA")
            if let lh = lhTarget, reason != "STAGE1_POLL" {
                let pubIp = (!stunPublicIp.isEmpty && !AAProtocol.isPrivateIpv4(stunPublicIp))
                    ? stunPublicIp
                    : ((!externalPublicIp.isEmpty && !AAProtocol.isPrivateIpv4(externalPublicIp)) ? externalPublicIp : "")
                let effPort = Int(stunPublicPort > 0 ? stunPublicPort : udpPort)
                let msg: [String: Any] = [
                    "type": "AA_GATEWAY_STAGE3_IMPRINT",
                    "stage": 3,
                    "action": "DISCONNECT",
                    "imprintFpga": "",
                    "publicIp": pubIp,
                    "publicUdpPort": effPort,
                    "gatewayHost": pubIp,
                    "gatewayUdpPort": effPort,
                    "observedPublicAddr": gatewayConfig.observedPublicAddr.isEmpty ? (pubIp.isEmpty ? "" : "\(pubIp):\(effPort)") : gatewayConfig.observedPublicAddr,
                    "ts": AAProtocol.nowMs()
                ]
                sendControlUdp(msg, targetHost: lh.host, targetPort: lh.port, sourceTag: "Stage3-Disconnect")
                registerGatewayViaHttpCaddy(reason: "STAGE3_DISCONNECT")
            }
            broadcastTopology()
            return
        }

        gatewayConfig.connected = true
        gatewayConfig.lastStage3Ts = AAProtocol.nowMs()
        remoteFpgaIp = imp.host
        remoteFpgaPort = imp.port

        sendDirectFpgaStage3Punch(reason: reason)

        if let lh = lhTarget, reason != "STAGE1_POLL" {
            registerGatewayViaHttpCaddy(reason: "STAGE3_IMPRINT")
            let pubIp = (!stunPublicIp.isEmpty && !AAProtocol.isPrivateIpv4(stunPublicIp))
                ? stunPublicIp
                : ((!externalPublicIp.isEmpty && !AAProtocol.isPrivateIpv4(externalPublicIp)) ? externalPublicIp : "")
            let effPort = Int(stunPublicPort > 0 ? stunPublicPort : udpPort)
            let req: [String: Any] = [
                "type": "AA_GATEWAY_STAGE3_IMPRINT",
                "stage": 3,
                "action": "CONNECT",
                "imprintFpga": imp.address,
                "publicIp": pubIp,
                "publicUdpPort": effPort,
                "gatewayHost": pubIp,
                "gatewayUdpPort": effPort,
                "observedPublicAddr": gatewayConfig.observedPublicAddr.isEmpty ? (pubIp.isEmpty ? "" : "\(pubIp):\(effPort)") : gatewayConfig.observedPublicAddr,
                "localIps": UDPTransport.getLocalPrimaryIPv4s(),
                "ts": AAProtocol.nowMs()
            ]
            let len = AAProtocol.jsonEncode(req)?.count ?? 0
            sendControlUdp(req, targetHost: lh.host, targetPort: lh.port, sourceTag: "Stage3-Req") { [weak self] err, _, _ in
                if err == nil {
                    self?.pushLog("Stage3-Req", len, "Requested", "Asked Lighthouse \(lh.address) to imprint \(imp.address)")
                }
                self?.broadcastTopology()
            }
        } else {
            broadcastTopology()
        }
    }

    private func markGatewayStage4Autonomous(sourceTag: String, fpgaAddr: String) {
        guard isServicePort else { return }
        let now = AAProtocol.nowMs()
        let wasAutonomous = gatewayConfig.stage4Autonomous
        gatewayConfig.lastStage3Ts = now
        gatewayConfig.imprintFpgaAckTs = now
        if gatewayConfig.assignedRingPeer.isEmpty && !gatewayConfig.imprintFpga.isEmpty {
            gatewayConfig.assignedRingPeer = gatewayConfig.imprintFpga
            gatewayConfig.connectFpga = gatewayConfig.imprintFpga
        }
        gatewayConfig.stage4Autonomous = true

        if !wasAutonomous {
            let shownFpga = fpgaAddr.isEmpty ? gatewayConfig.imprintFpga : fpgaAddr
            pushLog("Stage4-Ready", 0, "Safe in Port", "Imprinted FPGA \(shownFpga) locked (\(sourceTag)) — Lighthouse can now be disconnected or switched off!")
            if let lh = getActiveLighthouseTarget() {
                let connFpga = !gatewayConfig.assignedRingPeer.isEmpty
                    ? gatewayConfig.assignedRingPeer
                    : (!gatewayConfig.connectFpga.isEmpty ? gatewayConfig.connectFpga : gatewayConfig.imprintFpga)
                let donePkt: [String: Any] = [
                    "type": "AA_GATEWAY_STAGE4_READY",
                    "stage": 4,
                    "gatewayAddr": getEffectiveGatewayEndpoint(),
                    "imprintFpga": gatewayConfig.imprintFpga,
                    "connectFpga": connFpga,
                    "ts": now
                ]
                sendControlUdp(donePkt, targetHost: lh.host, targetPort: lh.port, sourceTag: "Stage4-Notify")
                registerGatewayViaHttpCaddy(reason: "STAGE4_READY")
            }
        }
        broadcastTopology()
    }

    // MARK: - Plain Loopback Tracking

    private func trackOutgoingPlainLoopback(_ data: Data) {
        guard isServicePort, !data.isEmpty, data[0] != 0x3F else { return }
        let key = AAProtocol.sha256Hex(data, prefixLength: 20)
        let now = AAProtocol.nowMs()
        let cur = pendingPlainLoopbacks[key]
        let prevCount = (cur != nil && cur!.expiresAt > now) ? cur!.count : 0
        pendingPlainLoopbacks[key] = (prevCount + 1, now + 15000)
        if pendingPlainLoopbacks.count > 256 {
            pendingPlainLoopbacks = pendingPlainLoopbacks.filter { $0.value.expiresAt > now }
        }
    }

    private func consumeOwnPlainLoopback(_ data: Data) -> Bool {
        let key = AAProtocol.sha256Hex(data, prefixLength: 20)
        let now = AAProtocol.nowMs()
        guard let cur = pendingPlainLoopbacks[key], cur.expiresAt > now, cur.count > 0 else {
            pendingPlainLoopbacks.removeValue(forKey: key)
            return false
        }
        if cur.count <= 1 {
            pendingPlainLoopbacks.removeValue(forKey: key)
        } else {
            pendingPlainLoopbacks[key] = (cur.count - 1, cur.expiresAt)
        }
        return true
    }

    // MARK: - Chunked Transfer Queue & Reassembly (0xAA55 / 0xAA56)

    private func hasReassemblyForTransferId(_ candidate: Int) -> Bool {
        let needle = "_\(candidate)_"
        return reassemblyMap.keys.contains { $0.contains(needle) }
    }

    private func allocateTransferId() -> Int? {
        for offset in 0..<32 {
            let candidate = (nextTransferId + offset) & 0x1F
            if activeTransfers[candidate] == nil && !hasReassemblyForTransferId(candidate) {
                nextTransferId = (candidate + 1) & 0x1F
                return candidate
            }
        }
        for offset in 0..<32 {
            let candidate = (nextTransferId + offset) & 0x1F
            if activeTransfers[candidate] == nil {
                nextTransferId = (candidate + 1) & 0x1F
                return candidate
            }
        }
        return nil
    }

    private func queueFragmentedPayload(
        _ payload: Data,
        rawHost: String,
        rawPort: UInt16,
        sourceTag: String,
        magic: UInt16 = AAConstants.magicLoopbackDir,
        selfLoopTest: Bool = false,
        onAccepted: ((Error?, [String: Any]?) -> Void)? = nil
    ) {
        let job = QueuedFragmentJob(
            payload: payload,
            rawHost: rawHost,
            rawPort: rawPort,
            sourceTag: sourceTag,
            magic: magic,
            selfLoopTest: selfLoopTest,
            onAccepted: onAccepted
        )
        if !activeTransfers.isEmpty {
            fragmentTxQueue.append(job)
            return
        }
        startFragmentedTransfer(job)
    }

    private func pumpFragmentTxQueue() {
        guard activeTransfers.isEmpty, !fragmentTxQueue.isEmpty else { return }
        let job = fragmentTxQueue.removeFirst()
        startFragmentedTransfer(job)
    }

    private func resolveFpgaTarget(rawHost: String, rawPort: UInt16) -> (host: String, port: UInt16, error: String?) {
        let canonicalImprint = AAProtocol.parseAddressEntry(gatewayConfig.imprintFpga, defaultPort: 5000)
        let directImprint = getImprintFpgaEntry() ?? canonicalImprint
        var port: UInt16 = rawPort > 0
            ? rawPort
            : (!remoteFpgaIp.isEmpty ? remoteFpgaPort : (directImprint?.port ?? AAConstants.defaultFpgaPort))
        let trimmedHost = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        let requestedHost = !trimmedHost.isEmpty
            ? trimmedHost
            : (!remoteFpgaIp.isEmpty ? remoteFpgaIp : (directImprint?.host ?? ""))

        // If a Symmetric-CGNAT live direct port was latched for our imprinted FPGA, route canonical-port requests to it
        if let canImp = canonicalImprint, let dirImp = directImprint,
           dirImp.address != canImp.address,
           requestedHost == canImp.host,
           (rawPort == 0 || port == canImp.port) {
            port = dirImp.port
        }

        guard !requestedHost.isEmpty else {
            return ("", port, "No Imprinted FPGA public IP configured yet (waiting for Lighthouse).")
        }
        if AAProtocol.isLocalhostHost(requestedHost) {
            return ("", port, "Blocked localhost target \(requestedHost):\(port) — all transfers must go over the Internet.")
        }
        if AAProtocol.isPrivateIpv4(requestedHost) && !allowLocalFpgaLan {
            return ("", port, "Blocked private LAN target \(requestedHost):\(port) — use the FPGA public Internet IP.")
        }
        return (requestedHost, port, nil)
    }

    private func startFragmentedTransfer(_ job: QueuedFragmentJob) {
        let totalPackets = max(1, (job.payload.count + AAConstants.dataSize - 1) / AAConstants.dataSize)
        if totalPackets > AAConstants.maxPacketCount {
            let err = NSError(domain: "AAEngine", code: 2, userInfo: [NSLocalizedDescriptionKey: "Payload too large (\(totalPackets) packets)"])
            job.onAccepted?(err, nil)
            pumpFragmentTxQueue()
            return
        }
        guard let transferId = allocateTransferId() else {
            let err = NSError(domain: "AAEngine", code: 3, userInfo: [NSLocalizedDescriptionKey: "All 32 concurrent transfer IDs are busy"])
            job.onAccepted?(err, nil)
            return
        }

        let target = resolveFpgaTarget(rawHost: job.rawHost, rawPort: job.rawPort)
        if let errMsg = target.error {
            pushLog("Blocked", 0, "Error", errMsg)
            job.onAccepted?(NSError(domain: "AAEngine", code: 4, userInfo: [NSLocalizedDescriptionKey: errMsg]), nil)
            pumpFragmentTxQueue()
            return
        }

        reassemblyMap.removeValue(forKey: AAProtocol.getReassemblyKey(magic: job.magic, transferId: transferId, totalPackets: totalPackets))

        let state = ActiveTransferState(
            transferId: transferId,
            magic: job.magic,
            payload: job.payload,
            totalPackets: totalPackets,
            sourceTag: job.sourceTag,
            selfLoopTest: job.selfLoopTest
        )
        state.targetIp = target.host
        state.targetPort = target.port
        activeTransfers[transferId] = state

        let magicHex = String(job.magic, radix: 16).uppercased()
        pushLog("directory", job.payload.count, "Sending", "Transfer \(transferId) (0x\(magicHex)): \(totalPackets) packet(s) -> \(state.targetIp):\(state.targetPort)")
        job.onAccepted?(nil, [
            "effectiveIp": state.targetIp,
            "port": Int(state.targetPort),
            "transferId": transferId,
            "magic": Int(job.magic),
            "totalPackets": totalPackets,
            "totalBytes": job.payload.count
        ])
        sendCurrentFragment(state, immediate: false)
    }

    private func sendCurrentFragment(_ state: ActiveTransferState, immediate: Bool) {
        guard !state.aborted, state.currentPacketIndex < state.totalPackets else { return }
        state.paceWorkItem?.cancel()
        state.paceWorkItem = nil

        let paceMs = immediate ? 0 : getEffectiveTxPaceMs()
        if paceMs > 0 {
            let work = DispatchWorkItem { [weak self, weak state] in
                guard let self = self, let st = state else { return }
                st.paceWorkItem = nil
                self.sendCurrentFragment(st, immediate: true)
            }
            state.paceWorkItem = work
            engineQueue.asyncAfter(deadline: .now() + .milliseconds(paceMs), execute: work)
            return
        }

        let idx = state.currentPacketIndex
        let start = idx * AAConstants.dataSize
        let end = min(start + AAConstants.dataSize, state.payload.count)
        let chunk = state.payload.subdata(in: start..<end)
        let packet = AAProtocol.buildDirectoryPacket(
            transferId: state.transferId,
            packetNumber: idx,
            totalPackets: state.totalPackets,
            chunk: chunk,
            magic: state.magic
        )

        state.retryWorkItem?.cancel()
        state.retryWorkItem = nil

        let now = AAProtocol.nowMs()
        lastUdpTxTime = now
        state.packetSentAt = now
        let timeoutMs = getEffectiveRetryTimeoutMs()

        udp.send(packet, toHost: state.targetIp, port: state.targetPort, allowPrivate: allowLocalFpgaLan) { [weak self, weak state] err, _, _ in
            guard let self = self, let st = state else { return }
            self.engineQueue.async {
                if let err = err {
                    st.aborted = true
                    self.activeTransfers.removeValue(forKey: st.transferId)
                    self.pushLog("directory", 0, "Error", "Transfer \(st.transferId) send failed: \(err.localizedDescription)")
                    self.pumpFragmentTxQueue()
                    return
                }
                guard !st.aborted, st.currentPacketIndex == idx else { return }
                let work = DispatchWorkItem { [weak self, weak st] in
                    guard let self = self, let st = st else { return }
                    self.handleFragmentTimeout(st, expectedIndex: idx)
                }
                st.retryWorkItem = work
                self.engineQueue.asyncAfter(deadline: .now() + .milliseconds(timeoutMs), execute: work)
            }
        }
    }

    private func handleFragmentTimeout(_ state: ActiveTransferState, expectedIndex: Int) {
        state.retryWorkItem = nil
        guard !state.aborted, state.currentPacketIndex == expectedIndex else { return }

        if state.retries < AAConstants.maxPacketRetries {
            state.retries += 1
            sendCurrentFragment(state, immediate: false)
            return
        }

        state.consecutiveFailures += 1
        pushLog("directory", 0, "Warn", "Transfer \(state.transferId): packet \(expectedIndex + 1)/\(state.totalPackets) unacknowledged after \(AAConstants.maxPacketRetries) retries")

        if expectedIndex == 0 || state.consecutiveFailures >= AAConstants.maxConsecutiveFailures {
            state.aborted = true
            state.paceWorkItem?.cancel()
            state.paceWorkItem = nil
            activeTransfers.removeValue(forKey: state.transferId)
            reassemblyMap.removeValue(forKey: AAProtocol.getReassemblyKey(magic: state.magic, transferId: state.transferId, totalPackets: state.totalPackets))
            pushLog("directory", 0, "Error", "Transfer \(state.transferId) aborted: FPGA did not respond at packet \(expectedIndex + 1)/\(state.totalPackets)")
            pumpFragmentTxQueue()
            return
        }

        state.retries = 0
        state.currentPacketIndex += 1
        if state.currentPacketIndex >= state.totalPackets {
            activeTransfers.removeValue(forKey: state.transferId)
            pumpFragmentTxQueue()
        } else {
            sendCurrentFragment(state, immediate: false)
        }
    }

    private func onFragmentEchoed(_ pkt: FragmentPacket, rawMsg: Data) -> (isOwnEcho: Bool, selfLoopTest: Bool) {
        let now = AAProtocol.nowMs()
        let rawHash = AAProtocol.sha256Hex(rawMsg, prefixLength: 20)
        if let recent = recentOwnTransferKeys[rawHash], recent.expiresAt > now {
            return (true, recent.selfLoopTest)
        }
        guard let state = activeTransfers[pkt.transferId], !state.aborted else {
            return (false, false)
        }
        guard pkt.magic == state.magic && pkt.totalPackets == state.totalPackets else {
            return (false, false)
        }

        let expectedStart = pkt.packetNumber * AAConstants.dataSize
        let expectedEnd = min(expectedStart + AAConstants.dataSize, state.payload.count)
        guard expectedStart <= expectedEnd else { return (false, false) }
        let expectedChunk = state.payload.subdata(in: expectedStart..<expectedEnd)
        guard pkt.chunk == expectedChunk else {
            return (false, false)
        }

        let selfLoop = state.selfLoopTest
        if pkt.packetNumber < state.currentPacketIndex {
            return (true, selfLoop)
        }
        guard pkt.packetNumber == state.currentPacketIndex else {
            return (false, false)
        }

        recentOwnTransferKeys[rawHash] = (now + 15000, selfLoop)
        if recentOwnTransferKeys.count > 256 {
            recentOwnTransferKeys = recentOwnTransferKeys.filter { $0.value.expiresAt > now }
        }

        state.retryWorkItem?.cancel()
        state.retryWorkItem = nil
        state.paceWorkItem?.cancel()
        state.paceWorkItem = nil

        if state.retries == 0 && state.packetSentAt > 0 {
            let sampleMs = max(1, Int(now - state.packetSentAt))
            ringRttEwmaMs = ringRttEwmaMs > 0
                ? Int((Double(ringRttEwmaMs) * 0.7 + Double(sampleMs) * 0.3).rounded())
                : sampleMs
        }

        state.retries = 0
        state.consecutiveFailures = 0
        state.currentPacketIndex += 1

        let pct = (state.currentPacketIndex * 100) / state.totalPackets
        if state.totalPackets >= 10 && pct >= state.lastProgressPct + 10 && state.currentPacketIndex < state.totalPackets {
            state.lastProgressPct = pct
            pushLog("directory", state.currentPacketIndex * AAConstants.dataSize, "Progress", "Transfer \(state.transferId): \(state.currentPacketIndex)/\(state.totalPackets) (\(pct)%)")
        }

        if state.currentPacketIndex >= state.totalPackets {
            let elapsedMs = now - state.startedAt
            activeTransfers.removeValue(forKey: state.transferId)
            pushLog("directory", state.payload.count, "Sent", "Transfer \(state.transferId): \(state.totalPackets) packets echoed in \(elapsedMs)ms (RTT~\(ringRttEwmaMs)ms)")
            pumpFragmentTxQueue()
        } else {
            sendCurrentFragment(state, immediate: false)
        }
        return (true, selfLoop)
    }

    private func processDirectoryPacket(_ pkt: FragmentPacket) -> Data? {
        let key = AAProtocol.getReassemblyKey(magic: pkt.magic, transferId: pkt.transferId, totalPackets: pkt.totalPackets)
        let transfer: ReassemblyEntry
        if let existing = reassemblyMap[key] {
            transfer = existing
        } else {
            let created = ReassemblyEntry(magic: pkt.magic, transferId: pkt.transferId, totalPackets: pkt.totalPackets)
            reassemblyMap[key] = created
            transfer = created
        }
        guard pkt.totalPackets == transfer.totalPackets, pkt.packetNumber < transfer.totalPackets else {
            return nil
        }
        transfer.lastSeen = AAProtocol.nowMs()
        if transfer.packets[pkt.packetNumber] == nil {
            transfer.packets[pkt.packetNumber] = pkt.chunk
            transfer.received += 1
        }
        guard transfer.received == transfer.totalPackets else {
            return nil
        }
        var assembled = Data()
        for piece in transfer.packets {
            if let piece = piece { assembled.append(piece) }
        }
        reassemblyMap.removeValue(forKey: key)
        return assembled
    }

    private func finalizeIncompleteTransfer(key: String) {
        guard let transfer = reassemblyMap.removeValue(forKey: key) else { return }
        let marker = Data("{MISSING PACKET}".utf8)
        var out = Data()
        for piece in transfer.packets {
            out.append(piece ?? marker)
        }
        let text = String(data: out, encoding: .utf8) ?? out.base64EncodedString()
        let path = fileManager.saveCorruptTransfer(key: key, text: text)
        pushLog("Sweeper", out.count, "Timeout", "Incomplete transfer \(key) dumped to \(path)")
    }

    // MARK: - Ring JSON & Search / File Delivery

    @discardableResult
    private func sendRingJsonPayload(_ obj: [String: Any], sourceTag: String, selfLoopTest: Bool = false) -> String {
        guard let fpga = getImprintFpgaEntry() else {
            pushLog(sourceTag, 0, "Blocked", "No public Imprinted FPGA configured — cannot send onto FPGA ring over the Internet.")
            return "blocked"
        }
        guard let data = AAProtocol.jsonEncode(obj) else { return "error" }
        if data.count <= AAConstants.udpPayloadSize {
            let paceMs = getEffectiveTxPaceMs()
            if paceMs > 0 {
                engineQueue.asyncAfter(deadline: .now() + .milliseconds(paceMs)) { [weak self] in
                    self?.sendControlUdp(obj, targetHost: fpga.host, targetPort: fpga.port, sourceTag: sourceTag)
                }
            } else {
                sendControlUdp(obj, targetHost: fpga.host, targetPort: fpga.port, sourceTag: sourceTag)
            }
            return "direct"
        } else {
            queueFragmentedPayload(data, rawHost: fpga.host, rawPort: fpga.port, sourceTag: sourceTag, magic: AAConstants.magicRingTap, selfLoopTest: selfLoopTest)
            return "chunked"
        }
    }

    private func packageLocalFilesForRing(
        fileHits: [[String: Any]],
        searchId: String = "",
        reqId: String = "",
        requestor: String = "",
        requestorSession: String = "",
        query: String = "",
        autoCap: Bool = true,
        selfLoopTest: Bool = false,
        sourceTag: String = "RingFile-TX"
    ) -> Int {
        guard let fpga = getImprintFpgaEntry() else { return 0 }
        let files = fileManager.collectPackagedFiles(forFileHits: fileHits, autoCap: autoCap)
        guard !files.isEmpty else { return 0 }

        let packageObj: [String: Any] = [
            "type": "ring_file",
            "searchId": searchId,
            "reqId": reqId,
            "requestor": requestor,
            "requestorSession": requestorSession,
            "owner": getEffectiveGatewayEndpoint(),
            "ownerSession": sessionGatewayId,
            "query": query,
            "package": [
                "type": "directory",
                "root": "RingFiles",
                "timestamp": AAProtocol.nowMs(),
                "files": files
            ]
        ]
        guard let payload = AAProtocol.jsonEncode(packageObj) else { return 0 }
        queueFragmentedPayload(
            payload,
            rawHost: fpga.host,
            rawPort: fpga.port,
            sourceTag: sourceTag,
            magic: AAConstants.magicRingTap,
            selfLoopTest: selfLoopTest
        ) { [weak self] err, info in
            guard let self = self else { return }
            if let err = err {
                self.pushLog("RingFile", 0, "Error", err.localizedDescription)
            } else if let info = info {
                let pkts = info["totalPackets"] as? Int ?? 1
                let ip = info["effectiveIp"] as? String ?? fpga.host
                let port = info["port"] as? Int ?? Int(fpga.port)
                self.pushLog("RingFile", payload.count, "Sending", "\(files.count) file(s) (\(pkts) 0xAA56 chunks) -> FPGA \(ip):\(port)")
            }
        }
        return files.count
    }

    private func emitSearchResults(searchId: String, query: String, fromLabel: String, matches: [Any]) {
        let hitsText: String
        if matches.isEmpty {
            hitsText = "no local matches"
        } else {
            hitsText = matches.map { item -> String in
                if let dict = item as? [String: Any] {
                    return AAProtocol.jsonString(dict, "display", default: String(describing: item))
                }
                return String(describing: item)
            }.joined(separator: ", ")
        }
        pushLog("Search-Hit", 0, fromLabel, "\"\(query)\": \(hitsText)")
        pushEvent([
            "type": "ringSearchResult",
            "searchId": searchId,
            "query": query,
            "from": fromLabel,
            "matches": matches
        ])
    }

    private func handleRingSearchResultPayload(_ parsed: [String: Any], senderAddr: String, byteLen: Int) {
        guard isServicePort else { return }
        let searchId = AAProtocol.jsonString(parsed, "searchId")
        guard !searchId.isEmpty, let record = ringSearchResults[searchId] else { return }
        let fromNode = AAProtocol.jsonString(parsed, "node", default: senderAddr)
        guard rememberControlKey("SEARCH_RES:\(searchId):\(fromNode)") else { return }
        let matches = (parsed["matches"] as? [Any]) ?? []
        record.results.append(["node": fromNode, "matches": matches])
        let q = AAProtocol.jsonString(parsed, "query", default: record.query)
        let hitsText = matches.isEmpty ? "no local matches" : matches.map { item -> String in
            if let dict = item as? [String: Any] { return AAProtocol.jsonString(dict, "display") }
            return String(describing: item)
        }.joined(separator: ", ")
        pushLog("Search-Hit", byteLen, fromNode, "\"\(q)\": \(hitsText)")
        pushEvent([
            "type": "ringSearchResult",
            "searchId": searchId,
            "query": q,
            "from": fromNode,
            "matches": matches
        ])
    }

    private func localSearchMatches(query: String, dirOverride: String = "") -> [Any] {
        let nodes = nodeRegistry.values.compactMap { dict -> (nodeId: String, publicIp: String, publicPort: UInt16)? in
            let nid = AAProtocol.jsonString(dict, "nodeId")
            let pip = AAProtocol.jsonString(dict, "publicIp")
            let pport = UInt16(max(0, min(65535, AAProtocol.jsonInt(dict, "publicPort"))))
            return nid.isEmpty ? nil : (nid, pip, pport)
        }
        return fileManager.searchLocalGatewayFiles(
            query: query,
            dirOverride: dirOverride,
            myOwner: getEffectiveGatewayEndpoint(),
            sessionGatewayId: sessionGatewayId,
            imprintFpga: gatewayConfig.imprintFpga,
            discoveredNodes: nodes
        )
    }

    // MARK: - BRAM Capture Reassembly ('?' Trigger Flush)

    private func handleBramFlushPacket(_ msg: Data, rinfo: UDPRemoteInfo) -> Bool {
        guard msg.count >= 264 else { return false }
        guard msg[0] == 0x42 && msg[1] == 0x52 && msg[2] == 0x41 && msg[3] == 0x4D else { return false } // "BRAM"
        let chunkIdx = Int((UInt16(msg[4]) << 8) | UInt16(msg[5]))
        let rawTotal = Int((UInt16(msg[6]) << 8) | UInt16(msg[7]))
        let totalChunks = rawTotal > 0 ? rawTotal : 2048
        guard chunkIdx < totalChunks, totalChunks <= 4096 else { return false }

        if bramCaptureState == nil || chunkIdx == 0 {
            bramCaptureState?.timeoutItem?.cancel()
            bramCaptureState = BramCaptureState(totalChunks: totalChunks)
            pushLog("BRAM-Dump", 0, "Receiving", "FPGA \(rinfo.endpoint) flushing 1024x512B (4096-bit) BRAM...")
        }
        guard let st = bramCaptureState else { return true }
        let offset = chunkIdx * 256
        if offset + 256 <= st.buffer.count {
            st.buffer.replaceSubrange(offset..<(offset + 256), with: msg.subdata(in: 8..<264))
        }
        if !st.seen[chunkIdx] {
            st.seen[chunkIdx] = true
            st.receivedChunks += 1
        }
        let pct = (st.receivedChunks * 100) / totalChunks
        if pct >= st.lastLogPct + 25 && pct < 100 {
            st.lastLogPct = pct
            pushLog("BRAM-Dump", st.receivedChunks * 256, "Progress", "BRAM Flush: \(st.receivedChunks)/\(totalChunks) chunks (\(pct)%)")
        }

        st.timeoutItem?.cancel()
        if st.receivedChunks >= totalChunks || chunkIdx == totalChunks - 1 {
            finalizeBramCapture(senderIp: rinfo.address, senderPort: rinfo.port)
        } else {
            let work = DispatchWorkItem { [weak self] in
                self?.finalizeBramCapture(senderIp: rinfo.address, senderPort: rinfo.port)
            }
            st.timeoutItem = work
            engineQueue.asyncAfter(deadline: .now() + 0.6, execute: work)
        }
        return true
    }

    private func finalizeBramCapture(senderIp: String, senderPort: UInt16) {
        guard let st = bramCaptureState else { return }
        bramCaptureState = nil
        st.timeoutItem?.cancel()

        let iso = ISO8601DateFormatter().string(from: Date())
        var lines: [String] = [
            "================================================================================",
            "FPGA 4096-Bit (512-Byte) x 1024-Deep BRAM Capture Dump",
            "Source FPGA: \(senderIp):\(senderPort) | Chunks Received: \(st.receivedChunks)/\(st.totalChunks) (\(st.buffer.count) bytes)",
            "Captured Timestamp: \(iso)",
            "================================================================================",
            ""
        ]

        st.buffer.withUnsafeBytes { rawBuf in
            guard let ptr = rawBuf.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return }
            for row in 0..<1024 {
                let base = row * 512
                var nonZero = false
                for b in 0..<512 {
                    if ptr[base + b] != 0 { nonZero = true; break }
                }
                if !nonZero && row > 16 && row < 1020 { continue }

                let dstMac = (0..<6).map { String(format: "%02x", ptr[base + $0]) }.joined(separator: ":")
                let srcMac = (6..<12).map { String(format: "%02x", ptr[base + $0]) }.joined(separator: ":")
                let ethType = String(format: "%04x", (UInt16(ptr[base + 12]) << 8) | UInt16(ptr[base + 13]))
                let srcIp = "\(ptr[base + 26]).\(ptr[base + 27]).\(ptr[base + 28]).\(ptr[base + 29])"
                let dstIp = "\(ptr[base + 30]).\(ptr[base + 31]).\(ptr[base + 32]).\(ptr[base + 33])"
                let srcPort = (UInt16(ptr[base + 34]) << 8) | UInt16(ptr[base + 35])
                let dstPort = (UInt16(ptr[base + 36]) << 8) | UInt16(ptr[base + 37])
                let ipLen = Int((UInt16(ptr[base + 16]) << 8) | UInt16(ptr[base + 17]))
                let payEnd = min(512, max(42, 14 + ipLen))
                let asciiEnd = min(payEnd, 138)
                var asciiChars = ""
                if asciiEnd > 42 {
                    for i in 42..<asciiEnd {
                        let ch = ptr[base + i]
                        asciiChars.append((ch >= 0x20 && ch <= 0x7E) ? Character(UnicodeScalar(ch)) : ".")
                    }
                }
                let hopRole = (srcIp == dstIp) ? "F -> F (SELF-RING)" : (dstPort == 5000 ? "G -> F (INGRESS)" : "F -> G (EGRESS)")
                lines.append(String(format: "[ROW %04d] %@ | %@:%d -> %@:%d | Eth=%@->%@ (0x%@) | Len=%d | Payload=\"%@\"",
                                    row, hopRole, srcIp, srcPort, dstIp, dstPort, srcMac, dstMac, ethType, ipLen, asciiChars))
            }
        }

        let savedPath = fileManager.saveBramCapture(buffer: st.buffer, decodedText: lines.joined(separator: "\n"))
        pushLog("BRAM-Dump", st.buffer.count, "Saved", "1024x512B (\(st.receivedChunks)/\(st.totalChunks) chunks) -> \(savedPath)")
        pushEvent([
            "type": "fpgaRx",
            "text": "[BRAM CAPTURE SAVED] 1024 x 512B (4096-bit) -> \(savedPath)",
            "length": st.buffer.count,
            "ip": senderIp,
            "port": Int(senderPort)
        ])
    }

    // MARK: - Lighthouse Orchestration (Stage 1 / Stage 2 Alternating Ring / Stage 3 / Stage 4 Auto-Stop)

    private func resolvePublicGatewayAddr(rinfo: UDPRemoteInfo?, parsed: [String: Any]) -> AddressEntry? {
        if let rinfo = rinfo, AAProtocol.isIpv4Literal(rinfo.address), !AAProtocol.isPrivateIpv4(rinfo.address) {
            return AddressEntry(host: rinfo.address, port: rinfo.port)
        }
        let fallbackPort = rinfo?.port ?? 3000
        let pubIp = AAProtocol.jsonString(parsed, "publicIp")
        let gwHost = AAProtocol.jsonString(parsed, "gatewayHost")
        let pubPort = UInt16(max(1, min(65535, AAProtocol.jsonInt(parsed, "publicUdpPort", default: AAProtocol.jsonInt(parsed, "gatewayUdpPort", default: Int(fallbackPort))))))
        let candidates = [
            AAProtocol.jsonString(parsed, "observedPublicAddr"),
            pubIp.isEmpty ? "" : "\(pubIp):\(pubPort)",
            gwHost.isEmpty ? "" : "\(gwHost):\(pubPort)"
        ]
        for c in candidates {
            if let p = AAProtocol.parseAddressEntry(c, defaultPort: fallbackPort),
               AAProtocol.isIpv4Literal(p.host),
               !AAProtocol.isPrivateIpv4(p.host) {
                return p
            }
        }
        return nil
    }

    private func buildLighthouseStage1AckPacket(gatewayAddr: String) -> [String: Any] {
        let gwEntry = lighthouseTopology[gatewayAddr]
        var seen = Set<String>()
        var fpgas: [[String: Any]] = []

        for f in onlineFpgas.values {
            let addr = AAProtocol.jsonString(f, "numericAddr", default: AAProtocol.jsonString(f, "fpgaAddr"))
            guard let p = AAProtocol.parseAddressEntry(addr, defaultPort: 5000),
                  !isLighthouseSelfIp(p.host, port: p.port),
                  !seen.contains(p.address) else { continue }
            seen.insert(p.address)
            let isOnline = (f["lastSeen"] != nil) || (f["lastReplyTs"] != nil)
                || AAProtocol.jsonString(f, "source") == "STAGE1_HELLO"
                || AAProtocol.jsonString(f, "source") == "STAGE2_ONLINE"
            var item: [String: Any] = [
                "fpgaAddr": AAProtocol.jsonString(f, "fpgaAddr", default: p.address),
                "numericAddr": p.address,
                "ringPeer": AAProtocol.jsonString(f, "ringPeer"),
                "ringSize": AAProtocol.jsonInt(f, "ringSize"),
                "role": AAProtocol.jsonString(f, "role", default: "RING_NODE"),
                "assignedGateway": AAProtocol.jsonString(f, "assignedGateway"),
                "online": isOnline
            ]
            if let rIdx = f["ringIndex"] { item["ringIndex"] = rIdx }
            fpgas.append(item)
        }

        for entry in lighthouseConfig.servantFpgaList {
            guard !isLighthouseSelfIp(entry.host, port: entry.port), !seen.contains(entry.address) else { continue }
            seen.insert(entry.address)
            let st = servantFpgaStatus[entry.address] ?? [:]
            fpgas.append([
                "fpgaAddr": entry.address,
                "numericAddr": entry.address,
                "ringPeer": AAProtocol.jsonString(st, "peerFpga", default: entry.address),
                "ringSize": fpgas.count + 1,
                "role": AAProtocol.jsonString(st, "role", default: "CONFIGURED"),
                "assignedGateway": AAProtocol.jsonString(st, "assignedGateway"),
                "online": st["lastReplyTs"] != nil
            ])
        }

        let ringOrder = fpgas
            .filter { $0["ringIndex"] is Int }
            .sorted { ($0["ringIndex"] as? Int ?? 0) < ($1["ringIndex"] as? Int ?? 0) }
            .map { AAProtocol.jsonString($0, "numericAddr", default: AAProtocol.jsonString($0, "fpgaAddr")) }

        var assignedRingPeer = gwEntry != nil ? AAProtocol.jsonString(gwEntry!, "connectFpga") : ""
        if assignedRingPeer.isEmpty, let gw = gwEntry {
            let imp = AAProtocol.jsonString(gw, "imprintFpga")
            if !imp.isEmpty,
               let match = fpgas.first(where: { AAProtocol.jsonString($0, "fpgaAddr") == imp || AAProtocol.jsonString($0, "numericAddr") == imp }) {
                assignedRingPeer = AAProtocol.jsonString(match, "ringPeer")
            }
        }

        return [
            "type": "AA_LIGHTHOUSE_STAGE1_ACK",
            "stage": 1,
            "lighthouse": getEffectiveGatewayEndpoint(),
            "observedAddr": gatewayAddr,
            "assignedRingPeer": assignedRingPeer,
            "upstreamFpga": gwEntry != nil ? AAProtocol.jsonString(gwEntry!, "upstreamFpga") : "",
            "onlineFpgas": fpgas,
            "ringOrder": ringOrder,
            "ts": AAProtocol.nowMs()
        ]
    }

    private func sendLighthouseStage1AckToGateway(host: String, port: UInt16, gatewayAddr: String) {
        guard isLighthouse, !host.isEmpty else { return }
        if AAProtocol.isLocalhostHost(host) || (AAProtocol.isPrivateIpv4(host) && !allowLocalFpgaLan) { return }
        let ack = buildLighthouseStage1AckPacket(gatewayAddr: gatewayAddr)
        sendControlUdp(ack, targetHost: host, targetPort: port, sourceTag: "Stage1-Ack")
    }

    private func notifyAllGatewaysStage1Ack() {
        guard isLighthouse else { return }
        for gw in lighthouseTopology.values {
            let addr = AAProtocol.jsonString(gw, "gatewayAddr")
            let port = UInt16(max(1, min(65535, AAProtocol.jsonInt(gw, "gatewayUdpPort", default: 3000))))
            if let p = AAProtocol.parseAddressEntry(addr, defaultPort: port) {
                sendLighthouseStage1AckToGateway(host: p.host, port: p.port, gatewayAddr: addr)
            }
        }
    }

    private func checkLighthouseStage4AutoStop() {
        guard isLighthouse else { return }
        let activeConnectGws = lighthouseTopology.values.filter {
            AAProtocol.jsonString($0, "action") == "CONNECT" && !AAProtocol.jsonString($0, "imprintFpga").isEmpty
        }
        guard !activeConnectGws.isEmpty else {
            lighthouseConfig.stage4AllReady = false
            return
        }
        var expectedFpgas = Set<String>()
        for entry in lighthouseConfig.servantFpgaList { expectedFpgas.insert(entry.address) }
        for (k, f) in onlineFpgas {
            expectedFpgas.insert(AAProtocol.jsonString(f, "numericAddr", default: k))
        }
        var confirmedFpgas = Set<String>()
        var allGwsConfirmed = true
        for g in activeConnectGws {
            let st = AAProtocol.jsonString(g, "status")
            if st == "STAGE4_AUTONOMOUS" || st == "RING_CONFIRMED" {
                confirmedFpgas.insert(AAProtocol.jsonString(g, "imprintFpga"))
            } else {
                allGwsConfirmed = false
            }
        }
        let allFpgasCovered = expectedFpgas.isEmpty || expectedFpgas.allSatisfy { confirmedFpgas.contains($0) }
        let allConfirmed = allGwsConfirmed && allFpgasCovered
        lighthouseConfig.stage4AllReady = allConfirmed
        if allConfirmed && lighthouseConfig.autoStopOnStage4 && lighthouseConfig.active {
            stopLighthouseScheduleInternal()
            pushLog("Stage4-Complete", 0, "Safe in Port", "All \(confirmedFpgas.count)/\(max(1, expectedFpgas.count)) FPGAs & Service Ports locked Stage 4 routes. Lighthouse schedule auto-stopped.")
        }
    }

    private func orchestrateLighthouseRing(reason: String = "AUTO", completion: (() -> Void)? = nil) {
        guard isLighthouse else {
            completion?()
            return
        }
        struct RingCandidate {
            let host: String
            let port: UInt16
            let numericIp: String
            let numericAddr: String
            let mapKey: String
            let existing: [String: Any]?
        }

        var rawEntries: [(entry: AddressEntry, mapKey: String, existing: [String: Any]?)] = []
        for (k, f) in onlineFpgas {
            let addr = AAProtocol.jsonString(f, "numericAddr", default: AAProtocol.jsonString(f, "fpgaAddr", default: k))
            if let entry = AAProtocol.parseAddressEntry(addr, defaultPort: 5000) {
                rawEntries.append((entry, k, f))
            }
        }
        for entry in lighthouseConfig.servantFpgaList {
            rawEntries.append((entry, entry.address, onlineFpgas[entry.address]))
        }

        if rawEntries.isEmpty {
            broadcastTopology()
            completion?()
            return
        }

        let group = DispatchGroup()
        var resolvedPairs: [(idx: Int, cand: RingCandidate)] = []
        let lock = NSLock()

        for (idx, item) in rawEntries.enumerated() {
            group.enter()
            udp.resolveHostIPv4(item.entry.host) { ipOpt in
                let numIp = ipOpt ?? item.entry.host
                let numAddr = "\(numIp):\(item.entry.port)"
                let cand = RingCandidate(
                    host: item.entry.host,
                    port: item.entry.port,
                    numericIp: numIp,
                    numericAddr: numAddr,
                    mapKey: item.mapKey,
                    existing: item.existing
                )
                lock.lock()
                resolvedPairs.append((idx, cand))
                lock.unlock()
                group.leave()
            }
        }

        group.notify(queue: engineQueue) { [weak self] in
            guard let self = self, self.isLighthouse else {
                completion?()
                return
            }
            let ordered = resolvedPairs.sorted { $0.idx < $1.idx }.map { $0.cand }
            var seenNumeric = Set<String>()
            var ring: [RingCandidate] = []
            for c in ordered {
                if self.isLighthouseSelfIp(c.numericIp, port: c.port) {
                    self.onlineFpgas.removeValue(forKey: c.mapKey)
                    continue
                }
                if !seenNumeric.contains(c.numericAddr) {
                    seenNumeric.insert(c.numericAddr)
                    ring.append(c)
                }
            }
            guard !ring.isEmpty else {
                self.broadcastTopology()
                completion?()
                return
            }

            let ringSize = ring.count
            self.lighthouseConfig.lastStage2Ts = AAProtocol.nowMs()

            // Reset upstreamFpga assignments before recomputing alternating ring links
            for key in Array(self.lighthouseTopology.keys) {
                self.lighthouseTopology[key]?["upstreamFpga"] = ""
            }

            func findImprintedGateway(forFpgaNum: String, mapKey: String) -> (gwKey: String, addr: AddressEntry)? {
                var bestKey = ""
                var bestAddr: AddressEntry?
                var bestTs: Int64 = -1
                for (gk, gw) in self.lighthouseTopology {
                    guard AAProtocol.jsonString(gw, "action") == "CONNECT" else { continue }
                    let imp = AAProtocol.jsonString(gw, "imprintFpga")
                    guard !imp.isEmpty, imp == forFpgaNum || imp == mapKey else { continue }
                    let gPort = UInt16(max(1, min(65535, AAProtocol.jsonInt(gw, "gatewayUdpPort", default: 3000))))
                    guard let parsed = AAProtocol.parseAddressEntry(AAProtocol.jsonString(gw, "gatewayAddr", default: gk), defaultPort: gPort),
                          !AAProtocol.isLocalhostHost(parsed.host),
                          (!AAProtocol.isPrivateIpv4(parsed.host) || self.allowLocalFpgaLan) else { continue }
                    let ts = (gw["lastStage1ReplyTs"] as? Int64) ?? Int64(AAProtocol.jsonInt(gw, "lastStage1ReplyTs"))
                    if ts > bestTs {
                        bestTs = ts
                        bestKey = gk
                        bestAddr = parsed
                    }
                }
                if let addr = bestAddr { return (bestKey, addr) }
                return nil
            }

            for i in 0..<ringSize {
                let cur = ring[i]
                let next = ring[(i + 1) % ringSize]
                let prev = ring[(i - 1 + ringSize) % ringSize]

                let nextGwMatch = (ringSize >= 2) ? findImprintedGateway(forFpgaNum: next.numericAddr, mapKey: next.mapKey) : nil
                let effectiveRingPeer = nextGwMatch?.addr.address ?? next.numericAddr
                if let match = nextGwMatch {
                    self.lighthouseTopology[match.gwKey]?["upstreamFpga"] = cur.numericAddr
                }

                var updated = self.onlineFpgas[cur.mapKey] ?? cur.existing ?? [:]
                updated["fpgaAddr"] = cur.mapKey
                updated["host"] = cur.host
                updated["port"] = Int(cur.port)
                updated["numericAddr"] = cur.numericAddr
                updated["source"] = AAProtocol.jsonString(updated, "source", default: "RING")
                updated["role"] = ringSize == 1 ? "SELF_RING_NODE" : "RING_NODE"
                updated["ringPeer"] = effectiveRingPeer
                updated["nextFpgaAddr"] = next.numericAddr
                updated["ringPrev"] = prev.numericAddr
                updated["ringIndex"] = i
                updated["ringSize"] = ringSize
                updated["stage2SentTs"] = AAProtocol.nowMs()
                self.onlineFpgas[cur.mapKey] = updated

                var st = self.servantFpgaStatus[cur.mapKey] ?? [:]
                st["role"] = ringSize == 1 ? "SELF_RING_NODE" : "RING_NODE"
                st["peerFpga"] = effectiveRingPeer
                st["lastCommandTs"] = AAProtocol.nowMs()
                self.servantFpgaStatus[cur.mapKey] = st

                let stage2Pkt: [String: Any] = [
                    "type": "AA_LIGHTHOUSE_STAGE2",
                    "stage": 2,
                    "targetFpga": cur.numericAddr,
                    "ringPeer": effectiveRingPeer,
                    "ringPrev": prev.numericAddr,
                    "ringIndex": i,
                    "ringSize": ringSize,
                    "ts": AAProtocol.nowMs()
                ]
                let len = AAProtocol.jsonEncode(stage2Pkt)?.count ?? 0
                let isVerified = (updated["lastSeen"] != nil) || AAProtocol.jsonString(updated, "source") == "STAGE1_HELLO"
                let statusLabel = !isVerified
                    ? "Probe Sent (Awaiting FPGA)"
                    : (ringSize == 1 ? "1-Node Self-Ring" : (nextGwMatch != nil ? "Alt-Ring \(i + 1)/\(ringSize)" : "Hop \(i + 1)/\(ringSize)"))
                self.sendControlUdp(stage2Pkt, targetHost: cur.numericIp, targetPort: cur.port, sourceTag: "Stage2-Ring") { [weak self] err, _, _ in
                    if err == nil {
                        let gwNote = nextGwMatch != nil ? " (GW of \(next.numericAddr))" : ""
                        self?.pushLog("Stage2-Ring", len, statusLabel, "\(cur.numericAddr) -> ringPeer \(effectiveRingPeer)\(gwNote) (\(reason))")
                    }
                }
            }

            for gk in Array(self.lighthouseTopology.keys) {
                guard let gw = self.lighthouseTopology[gk] else { continue }
                let imp = AAProtocol.jsonString(gw, "imprintFpga")
                if !imp.isEmpty,
                   let m = ring.first(where: { $0.mapKey == imp || $0.numericAddr == imp }),
                   let fRec = self.onlineFpgas[m.mapKey] {
                    self.lighthouseTopology[gk]?["connectFpga"] = AAProtocol.jsonString(fRec, "ringPeer")
                }
            }

            self.notifyAllGatewaysStage1Ack()
            self.broadcastTopology()
            completion?()
        }
    }

    private func dispatchStage3ForGateway(senderAddr: String, imprintParsed: AddressEntry, completion: (() -> Void)? = nil) {
        guard isLighthouse else { completion?(); return }
        udp.resolveHostIPv4(imprintParsed.host) { [weak self] ipOpt in
            guard let self = self else { completion?(); return }
            self.engineQueue.async {
                let numIp = ipOpt ?? imprintParsed.host
                let numAddr = "\(numIp):\(imprintParsed.port)"
                if self.isLighthouseSelfIp(numIp, port: imprintParsed.port) {
                    self.pushLog("Lighthouse-A3", 0, "Rejected IP", "Cannot imprint \(numAddr) (localhost/private/self)")
                    completion?()
                    return
                }

                var fKey = self.onlineFpgas.first(where: { $0.key == imprintParsed.address || AAProtocol.jsonString($0.value, "numericAddr") == numAddr })?.key
                if fKey == nil {
                    fKey = numAddr
                    self.onlineFpgas[numAddr] = [
                        "fpgaAddr": numAddr,
                        "host": imprintParsed.host,
                        "port": Int(imprintParsed.port),
                        "numericAddr": numAddr,
                        "source": "IMPRINT_REQ",
                        "role": "RING_NODE",
                        "assignedGateway": senderAddr,
                        "lastSeen": AAProtocol.nowMs()
                    ]
                }
                let activeKey = fKey!
                self.lighthouseTopology[senderAddr]?["imprintFpga"] = numAddr
                self.onlineFpgas[activeKey]?["assignedGateway"] = senderAddr

                self.orchestrateLighthouseRing(reason: "STAGE3_IMPRINT") { [weak self] in
                    guard let self = self else { completion?(); return }
                    // Stagger Stage 3 by 200ms after Stage 2 so the hardware FPGA finishes Stage 2 cleanly
                    self.engineQueue.asyncAfter(deadline: .now() + 0.2) {
                        let fRec = self.onlineFpgas[activeKey]
                        let peerStr = (fRec != nil && !AAProtocol.jsonString(fRec!, "ringPeer").isEmpty)
                            ? AAProtocol.jsonString(fRec!, "ringPeer")
                            : numAddr

                        if var gwEntry = self.lighthouseTopology[senderAddr] {
                            gwEntry["imprintFpga"] = numAddr
                            gwEntry["connectFpga"] = peerStr
                            let curStatus = AAProtocol.jsonString(gwEntry, "status")
                            if curStatus != "STAGE4_AUTONOMOUS" && curStatus != "RING_CONFIRMED" {
                                gwEntry["status"] = "STAGE3_DISPATCHED"
                            }
                            self.lighthouseTopology[senderAddr] = gwEntry
                        }

                        self.lighthouseConfig.lastStage3Ts = AAProtocol.nowMs()
                        self.onlineFpgas[activeKey]?["assignedGateway"] = senderAddr
                        self.onlineFpgas[activeKey]?["stage3SentTs"] = AAProtocol.nowMs()

                        var st = self.servantFpgaStatus[activeKey] ?? [:]
                        st["role"] = "IMPRINT_FPGA"
                        st["assignedGateway"] = senderAddr
                        st["peerFpga"] = peerStr
                        st["lastCommandTs"] = AAProtocol.nowMs()
                        self.servantFpgaStatus[activeKey] = st

                        let stage3Imprint: [String: Any] = [
                            "type": "AA_LIGHTHOUSE_STAGE3",
                            "stage": 3,
                            "role": "IMPRINT_FPGA",
                            "targetFpga": numAddr,
                            "replyTo": senderAddr,
                            "replyToRole": "AA_SERVICE_PORT",
                            "aaGateway": senderAddr,
                            "ts": AAProtocol.nowMs()
                        ]
                        let len = AAProtocol.jsonEncode(stage3Imprint)?.count ?? 0
                        self.sendControlUdp(stage3Imprint, targetHost: numIp, targetPort: imprintParsed.port, sourceTag: "Stage3-Imprint") { [weak self] err, _, _ in
                            if err == nil {
                                self?.lighthouseTopology[senderAddr]?["stage3SentToImprint"] = true
                                self?.pushLog("Stage3", len, "To Imprint FPGA", "\(numAddr) -> reply to AA \(senderAddr)")
                            }
                            self?.broadcastTopology()
                            completion?()
                        }
                    }
                }
            }
        }
    }

    private func runLighthouseStage1() {
        guard isLighthouse else { return }
        lighthouseConfig.lastStage1Ts = AAProtocol.nowMs()
        lighthouseConfig.cycleCount += 1
        if lighthouseConfig.active && lighthouseConfig.intervalSec > 0 {
            lighthouseConfig.nextPunchAt = AAProtocol.nowMs() + Int64(lighthouseConfig.intervalSec * 1000)
        }

        let pkt: [String: Any] = [
            "type": "AA_LIGHTHOUSE_STAGE1",
            "stage": 1,
            "cmd": "PUNCHTHROUGH_POLL",
            "lighthouse": getEffectiveGatewayEndpoint(),
            "intervalSec": lighthouseConfig.intervalSec,
            "scheduledTime": lighthouseConfig.scheduledTime,
            "cycle": lighthouseConfig.cycleCount,
            "ts": AAProtocol.nowMs()
        ]
        let len = AAProtocol.jsonEncode(pkt)?.count ?? 0
        var polled = Set<String>()

        for target in lighthouseConfig.aaPortsList {
            polled.insert(target.address)
            sendControlUdp(pkt, targetHost: target.host, targetPort: target.port, sourceTag: "Stage1-Poll") { [weak self] err, _, _ in
                if err == nil {
                    self?.pushLog("Stage1", len, "Punch Sent", "AA Lighthouse -> GW \(target.address)")
                }
            }
        }

        for f in onlineFpgas.values {
            let addrKey = AAProtocol.jsonString(f, "numericAddr", default: AAProtocol.jsonString(f, "fpgaAddr"))
            guard !addrKey.isEmpty, !polled.contains(addrKey) else { continue }
            guard let parsed = AAProtocol.parseAddressEntry(addrKey, defaultPort: 5000),
                  !isLighthouseSelfIp(parsed.host, port: parsed.port) else { continue }
            polled.insert(addrKey)
            sendControlUdp(pkt, targetHost: parsed.host, targetPort: parsed.port, sourceTag: "Stage1-Poll-FPGA")
        }

        for target in lighthouseConfig.servantFpgaList {
            guard !polled.contains(target.address), !isLighthouseSelfIp(target.host, port: target.port) else { continue }
            polled.insert(target.address)
            sendControlUdp(pkt, targetHost: target.host, targetPort: target.port, sourceTag: "Stage1-Poll-FPGA")
        }

        if !onlineFpgas.isEmpty || !lighthouseConfig.servantFpgaList.isEmpty {
            engineQueue.asyncAfter(deadline: .now() + 0.25) { [weak self] in
                self?.orchestrateLighthouseRing(reason: "STAGE1_CYCLE")
            }
        } else if lighthouseConfig.aaPortsList.isEmpty {
            pushLog("Stage1", 0, "Skipped", "No AA Service Port Gateways or FPGAs registered yet")
            broadcastTopology()
        } else {
            broadcastTopology()
        }
    }

    private func computeDelayToScheduledTimeMs(_ raw: String) -> Int {
        let s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if s.isEmpty || s.caseInsensitiveCompare("NOW") == .orderedSame || s.caseInsensitiveCompare("IMMEDIATE") == .orderedSame {
            return 0
        }
        let parts = s.split(separator: ":").compactMap { Int($0) }
        if parts.count >= 2 && parts.count <= 3 {
            let hh = parts[0], mm = parts[1], ss = parts.count == 3 ? parts[2] : 0
            if (0...23).contains(hh) && (0...59).contains(mm) && (0...59).contains(ss) {
                let now = Date()
                var comps = Calendar.current.dateComponents([.year, .month, .day], from: now)
                comps.hour = hh; comps.minute = mm; comps.second = ss
                if var target = Calendar.current.date(from: comps) {
                    if target.timeIntervalSince(now) <= -1.0 {
                        target = Calendar.current.date(byAdding: .day, value: 1, to: target) ?? target
                    }
                    return max(0, Int(target.timeIntervalSince(now) * 1000.0))
                }
            }
        }
        return 0
    }

    private func stopLighthouseScheduleInternal() {
        lighthouseStartWork?.cancel()
        lighthouseStartWork = nil
        lighthouseIntervalTimer?.cancel()
        lighthouseIntervalTimer = nil
        lighthouseConfig.active = false
        lighthouseConfig.nextPunchAt = nil
        broadcastTopology()
    }

    private func startLighthouseScheduleInternal() {
        stopLighthouseScheduleInternal()
        lighthouseConfig.active = true
        let delayMs = computeDelayToScheduledTimeMs(lighthouseConfig.scheduledTime)
        lighthouseConfig.nextPunchAt = AAProtocol.nowMs() + Int64(delayMs)

        pushLog("Lighthouse", 0, "Scheduled", "Interval=\(lighthouseConfig.intervalSec)s, Time=\(lighthouseConfig.scheduledTime), Gateways=\(lighthouseConfig.aaPortsList.count), ServantFPGAs=\(lighthouseConfig.servantFpgaList.count)")

        if delayMs > 1000 {
            runLighthouseStage1()
        }

        let startWork = DispatchWorkItem { [weak self] in
            guard let self = self, self.isLighthouse else { return }
            self.lighthouseStartWork = nil
            self.runLighthouseStage1()
            if self.lighthouseConfig.intervalSec > 0 {
                let timer = DispatchSource.makeTimerSource(queue: self.engineQueue)
                let sec = Double(self.lighthouseConfig.intervalSec)
                timer.schedule(deadline: .now() + sec, repeating: sec)
                timer.setEventHandler { [weak self] in
                    self?.runLighthouseStage1()
                }
                timer.resume()
                self.lighthouseIntervalTimer = timer
            } else {
                self.lighthouseConfig.active = false
                self.lighthouseConfig.nextPunchAt = nil
                self.broadcastTopology()
            }
        }
        lighthouseStartWork = startWork
        engineQueue.asyncAfter(deadline: .now() + .milliseconds(delayMs), execute: startWork)
        broadcastTopology()
    }

    private func evictStaleSameIpGateways(newKey: String, hostIp: String, targetImprint: String, port: UInt16) {
        var removed = Set<String>()
        for (gwKey, gwVal) in Array(lighthouseTopology) {
            let gHost = AAProtocol.jsonString(gwVal, "gatewayHost")
            if gwKey != newKey && (gHost == hostIp || gwKey.hasPrefix("\(hostIp):")) {
                let existingImp = AAProtocol.jsonString(gwVal, "imprintFpga")
                let sameGateway = targetImprint.isEmpty || existingImp.isEmpty || existingImp == targetImprint
                if sameGateway {
                    lighthouseTopology.removeValue(forKey: gwKey)
                    removed.insert(gwKey)
                }
            }
        }
        if !removed.isEmpty {
            lighthouseConfig.aaPortsList.removeAll { removed.contains($0.address) }
        }
        if !lighthouseConfig.aaPortsList.contains(where: { $0.address == newKey }) {
            if let entry = AAProtocol.parseAddressEntry(newKey, defaultPort: port) {
                lighthouseConfig.aaPortsList.append(entry)
            }
        }
    }

    // MARK: - Inbound UDP Message Dispatcher

    private func handleUdpMessage(_ msg: Data, rinfo: UDPRemoteInfo) {
        if let stun = AAProtocol.parseStunResponse(msg) {
            let prev = "\(stunPublicIp):\(stunPublicPort)"
            let next = "\(stun.ip):\(stun.port)"
            stunPublicIp = stun.ip
            stunPublicPort = stun.port
            externalPublicIp = stun.ip
            if isServicePort {
                gatewayConfig.observedPublicAddr = next
            }
            if prev != next {
                pushLog("STUN", msg.count, "Discovered", "Public UDP Endpoint: \(next)")
                broadcastTopology()
            }
            return
        }

        lastUdpRxTime = AAProtocol.nowMs()

        if handleBramFlushPacket(msg, rinfo: rinfo) {
            return
        }

        if handleControlMessage(msg, rinfo: rinfo) {
            return
        }

        // Update upstream FPGA or Imprint FPGA Stage-4 confirmation cleanly
        if isServicePort && gatewayConfig.connected {
            let canonicalImp = AAProtocol.parseAddressEntry(gatewayConfig.imprintFpga, defaultPort: 5000)
            let isSameHostImprint = canonicalImp != nil && rinfo.address == canonicalImp!.host && rinfo.port != udpPort
            if isFromUpstreamRingFpga(rinfo) {
                gatewayConfig.upstreamFpgaAckTs = AAProtocol.nowMs()
            } else if isFromImprintFpga(rinfo) || isSameHostImprint || (gatewayConfig.upstreamFpga.isEmpty && rinfo.port == 5000) {
                latchImprintFpgaLivePort(rinfo, sourceTag: "FPGA_DATA_RX")
                markGatewayStage4Autonomous(sourceTag: "FPGA_DATA_RX", fpgaAddr: rinfo.endpoint)
            }
        }

        // Check for 10-byte 0xAA55 / 0xAA56 fragmented packets
        if let pkt = AAProtocol.handleDirectoryPacket(msg) {
            handleFragmentPacket(pkt, rawMsg: msg, rinfo: rinfo)
            return
        }

        // Alternating FPGA-Gateway Ring: raw non-JSON, non-fragment packet from upstream ring FPGA
        if isFromUpstreamRingFpga(rinfo) {
            if msg.count >= 1 && msg[0] == 0x3F {
                pushLog("BRAM-Guard", msg.count, "Ignored Transit ?", "Stopped transit '?' from \(rinfo.endpoint) so local FPGA BRAM is not flushed")
                return
            }
            if !consumeOwnPlainLoopback(msg) {
                let plainHash = AAProtocol.sha256Hex(msg, prefixLength: 20)
                _ = relayRawBufferToImprintFpga(msg, sourceTag: "PlainLoop-Relay", dedupKey: "PLAIN_RELAY:\(plainHash)", dedupTtlMs: 2000)
                pushLog("RingRelay", msg.count, "Relayed", "Forwarded loopback packet from \(rinfo.endpoint) -> FPGA \(gatewayConfig.imprintFpga)")
                return
            }
        }

        // Display plain text / hex packet
        let display: String
        if let text = String(data: msg, encoding: .utf8),
           text.unicodeScalars.allSatisfy({ $0.value == 9 || $0.value == 10 || $0.value == 13 || ($0.value >= 32 && $0.value <= 126) }) {
            display = text
        } else {
            display = msg.map { String(format: "%02x", $0) }.joined()
        }
        pushLog("RX", msg.count, "Received", display)
        pushEvent([
            "type": "fpgaRx",
            "text": display,
            "length": msg.count,
            "ip": rinfo.address,
            "port": Int(rinfo.port)
        ])
    }

    private func handleFragmentPacket(_ pkt: FragmentPacket, rawMsg: Data, rinfo: UDPRemoteInfo) {
        let fromUpstream = isFromUpstreamRingFpga(rinfo)
        let echoInfo = onFragmentEchoed(pkt, rawMsg: rawMsg)
        let isOwnEcho = echoInfo.isOwnEcho
        let allowSelfLoopReassemble = echoInfo.selfLoopTest

        if pkt.magic == AAConstants.magicRingTap && isOwnEcho && !allowSelfLoopReassemble {
            return
        }

        // Policy A (0xAA55): Private loopback directory belonging to another Gateway -> relay raw bytes without inspecting!
        if pkt.magic == AAConstants.magicLoopbackDir && !isOwnEcho && fromUpstream {
            let relayKey = "CHUNK_RELAY:aa55:\(pkt.transferId):\(pkt.packetNumber):\(pkt.totalPackets)"
            _ = relayRawBufferToImprintFpga(rawMsg, sourceTag: "LoopDir-Relay", dedupKey: relayKey, dedupTtlMs: 100)
            return
        }

        // Policy C (0xAA56): Relay onward through our imprinted FPGA so sender receives its stop-and-wait ACK, AND reassemble locally!
        if pkt.magic == AAConstants.magicRingTap && !isOwnEcho && fromUpstream {
            let relayKey = "CHUNK_RELAY:aa56:\(pkt.transferId):\(pkt.packetNumber):\(pkt.totalPackets)"
            _ = relayRawBufferToImprintFpga(rawMsg, sourceTag: "RingFile-Relay", dedupKey: relayKey, dedupTtlMs: 100)
        }

        let rKey = AAProtocol.getReassemblyKey(magic: pkt.magic, transferId: pkt.transferId, totalPackets: pkt.totalPackets)
        if let completedExp = completedRingTransferKeys[rKey], completedExp > AAProtocol.nowMs() {
            return
        }

        guard let rebuilt = processDirectoryPacket(pkt) else { return }
        let now = AAProtocol.nowMs()
        completedRingTransferKeys[rKey] = now + 15000
        if completedRingTransferKeys.count > 128 {
            completedRingTransferKeys = completedRingTransferKeys.filter { $0.value > now }
        }

        guard let rx = AAProtocol.jsonDecodeDict(rebuilt) else {
            pushLog("directory", rebuilt.count, "Error", "Reassembled payload is not valid JSON")
            return
        }

        let rxType = AAProtocol.jsonString(rx, "type")
        if rxType == "AA_RING_SEARCH_RESULT" {
            handleRingSearchResultPayload(rx, senderAddr: rinfo.endpoint, byteLen: rebuilt.count)
            return
        }

        if rxType == "ring_file" {
            let searchId = AAProtocol.jsonString(rx, "searchId")
            let reqId = AAProtocol.jsonString(rx, "reqId")
            let reqSession = AAProtocol.jsonString(rx, "requestorSession")
            let requestor = AAProtocol.jsonString(rx, "requestor")
            let myEndpoint = getEffectiveGatewayEndpoint()
            let isForMe = (!searchId.isEmpty && ringSearchResults[searchId] != nil)
                || (!reqId.isEmpty && pendingFileRequests[reqId] != nil)
                || (!reqSession.isEmpty && reqSession == sessionGatewayId)
                || (reqSession.isEmpty && !requestor.isEmpty && requestor == myEndpoint)
            guard isForMe else { return }

            let directoryObj = (rx["package"] as? [String: Any]) ?? rx
            let filesArr = (directoryObj["files"] as? [[String: Any]]) ?? []
            let owner = AAProtocol.jsonString(rx, "owner", default: rinfo.endpoint)
            let saved = fileManager.saveRingFiles(filesArray: filesArr, owner: owner, searchId: searchId, reqId: reqId)
            pushLog("RingFile", rebuilt.count, "Received", "\(saved.savedFiles.count) file(s) from \(owner) -> \(saved.savedDir)")
            pushEvent([
                "type": "ringFileReceived",
                "searchId": searchId,
                "reqId": reqId,
                "owner": owner,
                "from": rinfo.endpoint,
                "savedDir": saved.savedDir,
                "files": saved.savedFiles
            ])
            return
        }

        // Policy A (0xAA55) private loopback directory
        let rxSession = AAProtocol.jsonString(rx, "sessionId")
        if !rxSession.isEmpty && rxSession != sessionGatewayId {
            return
        }
        let dirObj = (rx["package"] as? [String: Any]) ?? rx
        let res = fileManager.rebuildDirectory(directoryObject: dirObj)
        pushLog("directory", rebuilt.count, "Reassembled", "\(res.fileCount) file(s) -> \(res.outDir)")
        pushEvent([
            "type": "fpgaRx",
            "text": "[DIRECTORY] Reassembled \(res.fileCount) file(s) (\(rebuilt.count) bytes) -> \(res.outDir)",
            "length": rebuilt.count,
            "ip": rinfo.address,
            "port": Int(rinfo.port)
        ])
    }

    // MARK: - Control JSON Handler (AA_*)

    private func handleControlMessage(_ msg: Data, rinfo: UDPRemoteInfo) -> Bool {
        guard msg.count >= 2, msg[0] == 0x7B else { return false }
        guard let parsed = AAProtocol.jsonDecodeDict(msg) else { return false }
        let msgType = AAProtocol.jsonString(parsed, "type", default: AAProtocol.jsonString(parsed, "cmd"))
        guard msgType.hasPrefix("AA_") else { return false }

        let senderAddr = rinfo.endpoint

        // Stage 1 Lighthouse poll received at Service Port Gateway
        if msgType == "AA_LIGHTHOUSE_STAGE1" {
            guard isServicePort else { return true }
            gatewayConfig.lastLighthouseAddr = senderAddr
            gatewayConfig.lastStage1Ts = AAProtocol.nowMs()
            let reply = buildGatewayStage1HelloPacket(typeOverride: "AA_GATEWAY_STAGE1_HELLO", isKeepalive: false)
            let len = AAProtocol.jsonEncode(reply)?.count ?? 0
            sendControlUdp(reply, targetHost: rinfo.address, targetPort: rinfo.port, sourceTag: "Stage1-Reply") { [weak self] _, _, _ in
                guard let self = self else { return }
                self.pushLog("Stage1", len, AAProtocol.jsonString(reply, "action"), "Replied to Lighthouse \(senderAddr): imprint=\(AAProtocol.jsonString(reply, "imprintFpga", default: "(blank)"))")
                if self.gatewayConfig.connected && !self.gatewayConfig.imprintFpga.isEmpty {
                    self.executeGatewayStage3Imprint(reason: "STAGE1_POLL")
                }
            }
            return true
        }

        // Stage 1.1: FPGA registers outbound with Lighthouse
        if msgType == "AA_FPGA_STAGE1_HELLO" {
            guard isLighthouse, !isLighthouseSelfIp(rinfo.address, port: rinfo.port) else { return true }
            let now = AAProtocol.nowMs()

            // CGNAT deduplication: evict unverified :5000 placeholder or stale (>20s) port on the exact same FPGA IP
            var evictedKeys: [String] = []
            for (k, v) in onlineFpgas where k != senderAddr {
                let h = AAProtocol.jsonString(v, "host")
                guard h == rinfo.address else { continue }
                let src = AAProtocol.jsonString(v, "source")
                let lastSeen = (v["lastSeen"] as? Int64) ?? Int64(AAProtocol.jsonInt(v, "lastSeen"))
                let hasReply = (servantFpgaStatus[k]?["lastReplyTs"] != nil)
                if !hasReply || src != "STAGE1_HELLO" || (now - lastSeen > 20000) {
                    evictedKeys.append(k)
                }
            }
            for e in lighthouseConfig.servantFpgaList where e.host == rinfo.address && e.address != senderAddr {
                if !evictedKeys.contains(e.address) {
                    let st = servantFpgaStatus[e.address]
                    let lastReply = (st?["lastReplyTs"] as? Int64) ?? Int64(st != nil ? AAProtocol.jsonInt(st!, "lastReplyTs") : 0)
                    if lastReply == 0 || (now - lastReply > 20000) {
                        evictedKeys.append(e.address)
                    }
                }
            }
            if !evictedKeys.isEmpty {
                for ek in evictedKeys {
                    onlineFpgas.removeValue(forKey: ek)
                    servantFpgaStatus.removeValue(forKey: ek)
                }
                lighthouseConfig.servantFpgaList.removeAll { evictedKeys.contains($0.address) }
            }

            let existing = onlineFpgas[senderAddr]
            let isNewOrUnassigned = existing == nil || AAProtocol.jsonString(existing!, "ringPeer").isEmpty || !evictedKeys.isEmpty
            var rec = existing ?? [:]
            rec["fpgaAddr"] = senderAddr
            rec["host"] = rinfo.address
            rec["port"] = Int(rinfo.port)
            rec["numericAddr"] = senderAddr
            rec["source"] = "STAGE1_HELLO"
            rec["hasHardwareFpga"] = AAProtocol.jsonBool(parsed, "hasHardwareFpga") || !AAProtocol.jsonString(parsed, "mac").isEmpty
            rec["role"] = AAProtocol.jsonString(rec, "role", default: "RING_NODE")
            rec["lastSeen"] = now
            onlineFpgas[senderAddr] = rec

            if !lighthouseConfig.servantFpgaList.contains(where: { $0.address == senderAddr }) {
                if let entry = AAProtocol.parseAddressEntry(senderAddr, defaultPort: rinfo.port) {
                    lighthouseConfig.servantFpgaList.append(entry)
                }
            }
            var st = servantFpgaStatus[senderAddr] ?? [:]
            st["role"] = AAProtocol.jsonString(rec, "role", default: "RING_NODE")
            st["lastReplyTs"] = now
            st["lastReplyFrom"] = senderAddr
            servantFpgaStatus[senderAddr] = st

            if isNewOrUnassigned {
                let evictedNote = evictedKeys.isEmpty ? "" : " (replaced stale \(evictedKeys.joined(separator: ",")))"
                pushLog("Stage1-FPGA", msg.count, "Registered", "FPGA \(senderAddr) online\(evictedNote)")
                orchestrateLighthouseRing(reason: "FPGA_HELLO")
            } else {
                notifyAllGatewaysStage1Ack()
                broadcastTopology()
            }
            return true
        }

        // Stage 1.2: Service Port Gateway registers/heartbeats with Lighthouse
        if msgType == "AA_GATEWAY_STAGE1_REPLY" || msgType == "AA_GATEWAY_STAGE1_HELLO" {
            guard isLighthouse else { return true }
            guard let gwPublic = resolvePublicGatewayAddr(rinfo: rinfo, parsed: parsed) else {
                pushLog("Stage1-RX", msg.count, "Ignored Private", "Ignored non-public Gateway address \(senderAddr)")
                return true
            }
            let gwKeyAddr = gwPublic.address
            let imprintParsed = AAProtocol.parseAddressEntry(AAProtocol.jsonString(parsed, "imprintFpga"), defaultPort: 5000)
            let action = AAProtocol.jsonString(parsed, "action", default: imprintParsed != nil ? "CONNECT" : "DISCONNECT")
            let isKeepalive = AAProtocol.jsonBool(parsed, "isKeepalive")

            if isKeepalive && action == "DISCONNECT" {
                for (k, v) in lighthouseTopology where k != gwKeyAddr {
                    if AAProtocol.jsonString(v, "gatewayHost") == gwPublic.host && AAProtocol.jsonString(v, "action") == "CONNECT" {
                        return true
                    }
                }
            }

            let targetImp = imprintParsed?.address ?? ""
            if action == "CONNECT" || lighthouseTopology[gwKeyAddr] == nil {
                evictStaleSameIpGateways(newKey: gwKeyAddr, hostIp: gwPublic.host, targetImprint: targetImp, port: gwPublic.port)
            }

            let existingGw = lighthouseTopology[gwKeyAddr]
            let prevImprint = existingGw != nil ? AAProtocol.jsonString(existingGw!, "imprintFpga") : ""
            let existingStatus = existingGw != nil ? AAProtocol.jsonString(existingGw!, "status") : ""
            let isStage4 = AAProtocol.jsonBool(parsed, "stage4Autonomous") || existingStatus == "STAGE4_AUTONOMOUS" || existingStatus == "RING_CONFIRMED"

            var gwEntry = existingGw ?? [:]
            gwEntry["gatewayAddr"] = gwKeyAddr
            gwEntry["gatewayHost"] = gwPublic.host
            gwEntry["gatewayHttpPort"] = AAProtocol.jsonInt(parsed, "gatewayHttpPort", default: 3000)
            gwEntry["gatewayUdpPort"] = Int(gwPublic.port)
            gwEntry["localIps"] = (parsed["localIps"] as? [String]) ?? []
            gwEntry["action"] = action
            gwEntry["imprintFpga"] = targetImp
            gwEntry["connectFpga"] = (existingGw != nil && !AAProtocol.jsonString(existingGw!, "connectFpga").isEmpty) ? AAProtocol.jsonString(existingGw!, "connectFpga") : targetImp
            gwEntry["lastStage1ReplyTs"] = AAProtocol.nowMs()
            gwEntry["status"] = !targetImp.isEmpty ? (isStage4 ? "STAGE4_AUTONOMOUS" : "STAGE3_DISPATCHED") : "REGISTERED"
            lighthouseTopology[gwKeyAddr] = gwEntry

            if !isKeepalive || existingGw == nil {
                pushLog("Stage1-RX", msg.count, action, "AA Port \(gwKeyAddr) -> imprint=\(targetImp.isEmpty ? "(blank)" : targetImp)")
            }

            if action == "CONNECT", let imp = imprintParsed, (!isKeepalive || existingGw == nil || prevImprint != targetImp) {
                dispatchStage3ForGateway(senderAddr: gwKeyAddr, imprintParsed: imp) { [weak self] in
                    self?.sendLighthouseStage1AckToGateway(host: gwPublic.host, port: gwPublic.port, gatewayAddr: gwKeyAddr)
                    self?.checkLighthouseStage4AutoStop()
                }
            } else {
                sendLighthouseStage1AckToGateway(host: gwPublic.host, port: gwPublic.port, gatewayAddr: gwKeyAddr)
                checkLighthouseStage4AutoStop()
                broadcastTopology()
            }
            return true
        }

        // Stage 4: Service Port notifies Lighthouse that Stage 4 route is locked
        if msgType == "AA_GATEWAY_STAGE4_READY" {
            guard isLighthouse, let gwPublic = resolvePublicGatewayAddr(rinfo: rinfo, parsed: parsed) else { return true }
            let reqAddr = AAProtocol.jsonString(parsed, "gatewayAddr")
            let keyAddr = lighthouseTopology[gwPublic.address] != nil ? gwPublic.address : ((!reqAddr.isEmpty && lighthouseTopology[reqAddr] != nil) ? reqAddr : gwPublic.address)
            let targetImp = AAProtocol.jsonString(parsed, "imprintFpga")
            evictStaleSameIpGateways(newKey: keyAddr, hostIp: gwPublic.host, targetImprint: targetImp, port: gwPublic.port)

            var entry = lighthouseTopology[keyAddr] ?? [:]
            entry["gatewayAddr"] = keyAddr
            entry["gatewayHost"] = gwPublic.host
            entry["gatewayUdpPort"] = Int(gwPublic.port)
            entry["action"] = "CONNECT"
            entry["imprintFpga"] = !targetImp.isEmpty ? targetImp : AAProtocol.jsonString(entry, "imprintFpga")
            entry["connectFpga"] = AAProtocol.jsonString(parsed, "connectFpga", default: AAProtocol.jsonString(entry, "connectFpga", default: targetImp))
            entry["lastStage1ReplyTs"] = AAProtocol.nowMs()
            entry["status"] = "STAGE4_AUTONOMOUS"
            lighthouseTopology[keyAddr] = entry

            pushLog("Stage4-Ready", msg.count, "Safe in Port", "AA Service Port \(keyAddr) confirmed Stage 4 direct route to FPGA \(targetImp)")
            checkLighthouseStage4AutoStop()
            broadcastTopology()
            return true
        }

        // Stage 3: Service Port Gateway requests 1:1 Imprint from Lighthouse
        if msgType == "AA_GATEWAY_STAGE3_IMPRINT" {
            guard isLighthouse, let gwPublic = resolvePublicGatewayAddr(rinfo: rinfo, parsed: parsed) else { return true }
            let gwKeyAddr = gwPublic.address
            let imprintParsed = AAProtocol.parseAddressEntry(AAProtocol.jsonString(parsed, "imprintFpga"), defaultPort: 5000)
            let action = AAProtocol.jsonString(parsed, "action", default: imprintParsed != nil ? "CONNECT" : "DISCONNECT")

            if action == "CONNECT" {
                evictStaleSameIpGateways(newKey: gwKeyAddr, hostIp: gwPublic.host, targetImprint: imprintParsed?.address ?? "", port: gwPublic.port)
            }

            let existingGw = lighthouseTopology[gwKeyAddr]
            let prevImprint = existingGw != nil ? AAProtocol.jsonString(existingGw!, "imprintFpga") : ""

            if action == "DISCONNECT" || imprintParsed == nil {
                if !prevImprint.isEmpty, let oldParsed = AAProtocol.parseAddressEntry(prevImprint, defaultPort: 5000) {
                    let clearPkt: [String: Any] = [
                        "type": "AA_LIGHTHOUSE_STAGE3",
                        "stage": 3,
                        "role": "IMPRINT_FPGA",
                        "targetFpga": oldParsed.address,
                        "replyTo": "",
                        "aaGateway": gwKeyAddr,
                        "ts": AAProtocol.nowMs()
                    ]
                    sendControlUdp(clearPkt, targetHost: oldParsed.host, targetPort: oldParsed.port, sourceTag: "Stage3-Clear")
                }
                var entry = existingGw ?? [:]
                entry["gatewayAddr"] = gwKeyAddr
                entry["gatewayHost"] = gwPublic.host
                entry["gatewayUdpPort"] = Int(gwPublic.port)
                entry["action"] = "DISCONNECT"
                entry["imprintFpga"] = ""
                entry["connectFpga"] = ""
                entry["upstreamFpga"] = ""
                entry["lastStage1ReplyTs"] = AAProtocol.nowMs()
                entry["status"] = "DISCONNECTED"
                lighthouseTopology[gwKeyAddr] = entry
                pushLog("Stage3-RX", msg.count, "DISCONNECT", "AA Port \(gwKeyAddr) disconnected imprint \(prevImprint.isEmpty ? "(none)" : prevImprint)")
                orchestrateLighthouseRing(reason: "STAGE3_DISCONNECT") { [weak self] in
                    self?.sendLighthouseStage1AckToGateway(host: gwPublic.host, port: gwPublic.port, gatewayAddr: gwKeyAddr)
                    self?.broadcastTopology()
                }
                return true
            }

            let imp = imprintParsed!
            var entry = existingGw ?? [:]
            entry["gatewayAddr"] = gwKeyAddr
            entry["gatewayHost"] = gwPublic.host
            entry["gatewayUdpPort"] = Int(gwPublic.port)
            entry["action"] = "CONNECT"
            entry["imprintFpga"] = imp.address
            entry["connectFpga"] = (existingGw != nil && !AAProtocol.jsonString(existingGw!, "connectFpga").isEmpty) ? AAProtocol.jsonString(existingGw!, "connectFpga") : imp.address
            entry["lastStage1ReplyTs"] = AAProtocol.nowMs()
            entry["status"] = "STAGE3_DISPATCHED"
            lighthouseTopology[gwKeyAddr] = entry
            pushLog("Stage3-RX", msg.count, "CONNECT", "AA Port \(gwKeyAddr) -> imprint=\(imp.address)")
            dispatchStage3ForGateway(senderAddr: gwKeyAddr, imprintParsed: imp) { [weak self] in
                self?.sendLighthouseStage1AckToGateway(host: gwPublic.host, port: gwPublic.port, gatewayAddr: gwKeyAddr)
            }
            return true
        }

        // Stage 1 Ack at Service Port Gateway
        if msgType == "AA_LIGHTHOUSE_STAGE1_ACK" {
            if isServicePort {
                applyLighthouseStage1AckPayload(parsed, senderAddr: senderAddr)
            }
            return true
        }

        // Stage 2 FPGA Ring Greeting (at Lighthouse OR at downstream Service Port Gateway from upstream FPGA!)
        if msgType == "AA_STAGE2_FPGA_HELLO" || msgType == "AA_STAGE2_FPGA_TO_FPGA" {
            let fpgaKey = AAProtocol.jsonString(parsed, "fromFpga", default: AAProtocol.jsonString(parsed, "targetFpga", default: senderAddr))
            let now = AAProtocol.nowMs()
            let isPublicNonLhFpga = !AAProtocol.isLocalhostHost(rinfo.address)
                && (!AAProtocol.isPrivateIpv4(rinfo.address) || allowLocalFpgaLan)
                && rinfo.port != udpPort
                && senderAddr != gatewayConfig.lastLighthouseAddr
                && senderAddr != gatewayConfig.lighthouseAddr
            if isServicePort && gatewayConfig.connected && !isFromImprintFpga(rinfo) && (isFromUpstreamRingFpga(rinfo) || isPublicNonLhFpga) {
                let changed = gatewayConfig.upstreamFpga != senderAddr
                gatewayConfig.upstreamFpga = senderAddr
                gatewayConfig.upstreamFpgaAckTs = now
                if changed || rememberControlKey("UP_PUNCH:\(senderAddr)", ttlMs: 20000) {
                    sendUpstreamFpgaPunch(reason: "UPSTREAM_HELLO_RX")
                }
            }
            for k in Set([fpgaKey, senderAddr]) where !k.isEmpty {
                var st = servantFpgaStatus[k] ?? [:]
                st["lastReplyTs"] = now
                st["lastReplyFrom"] = senderAddr
                servantFpgaStatus[k] = st
                if var ex = onlineFpgas[k] {
                    ex["lastSeen"] = now
                    ex["lastReplyTs"] = now
                    ex["lastReplyFrom"] = senderAddr
                    if AAProtocol.jsonString(ex, "source") == "RING" { ex["source"] = "STAGE2_ONLINE" }
                    onlineFpgas[k] = ex
                }
            }
            let peerLabel = AAProtocol.jsonString(parsed, "ringPeer", default: AAProtocol.jsonString(parsed, "toFpga", default: role.rawValue))
            pushLog("Stage2-Ring", msg.count, "Peer Hello RX", "\(fpgaKey) -> \(peerLabel) (from \(senderAddr))")
            broadcastTopology()
            return true
        }

        // Stage 3/4 Hardware FPGA Echo of AA_STAGE3_GW_PUNCH
        if msgType == "AA_STAGE3_GW_PUNCH" {
            let canonicalImp = AAProtocol.parseAddressEntry(gatewayConfig.imprintFpga, defaultPort: 5000)
            let isSameHostImprint = canonicalImp != nil && rinfo.address == canonicalImp!.host && rinfo.port != udpPort
            if isServicePort && (isFromImprintFpga(rinfo) || isSameHostImprint || (gatewayConfig.upstreamFpga.isEmpty && rinfo.port == 5000)) {
                latchImprintFpgaLivePort(rinfo, sourceTag: "HW_FPGA_PUNCH_ECHO")
                markGatewayStage4Autonomous(sourceTag: "HW_FPGA_PUNCH_ECHO", fpgaAddr: senderAddr)
            }
            return true
        }

        if msgType == "AA_STAGE3_GW_PUNCH_ACK" {
            if isServicePort {
                latchImprintFpgaLivePort(rinfo, sourceTag: "DIRECT_PUNCH_ACK")
                markGatewayStage4Autonomous(sourceTag: "DIRECT_PUNCH_ACK", fpgaAddr: senderAddr)
            }
            return true
        }

        if msgType == "AA_STAGE3_FPGA_REPLY" {
            gatewayConfig.lastStage3Ts = AAProtocol.nowMs()
            let replyRole = AAProtocol.jsonString(parsed, "replyToRole")
            let fromFpga = AAProtocol.jsonString(parsed, "fromFpga", default: senderAddr)
            if replyRole == "AA_SERVICE_PORT" || replyRole.isEmpty {
                latchImprintFpgaLivePort(rinfo, sourceTag: "STAGE3_FPGA_REPLY")
                markGatewayStage4Autonomous(sourceTag: "STAGE3_FPGA_REPLY", fpgaAddr: senderAddr)
            } else {
                gatewayConfig.peerFpgaAckTs = AAProtocol.nowMs()
            }
            var st = servantFpgaStatus[fromFpga] ?? [:]
            st["lastReplyTs"] = AAProtocol.nowMs()
            st["lastReplyFrom"] = senderAddr
            servantFpgaStatus[fromFpga] = st
            if onlineFpgas[fromFpga] != nil {
                onlineFpgas[fromFpga]?["lastReplyTs"] = AAProtocol.nowMs()
                onlineFpgas[fromFpga]?["lastReplyFrom"] = senderAddr
            }
            let aaGw = AAProtocol.jsonString(parsed, "aaGateway")
            if !aaGw.isEmpty && lighthouseTopology[aaGw] != nil {
                lighthouseTopology[aaGw]?["status"] = "STAGE4_AUTONOMOUS"
            } else if lighthouseTopology[senderAddr] != nil {
                lighthouseTopology[senderAddr]?["status"] = "STAGE4_AUTONOMOUS"
            }
            nodeRegistry[fromFpga] = [
                "nodeId": fromFpga,
                "publicIp": rinfo.address,
                "publicPort": Int(rinfo.port),
                "lastSeen": AAProtocol.nowMs()
            ]
            pushLog("Stage3-Ack", msg.count, "Confirmed", "\(AAProtocol.jsonString(parsed, "role", default: "IMPRINT_FPGA")) \(fromFpga) replied")
            checkLighthouseStage4AutoStop()
            broadcastTopology()
            return true
        }

        // FPGA BRAM Backpressure Warning
        if msgType == "AA_FPGA_SLOWDOWN" {
            guard isServicePort else { return true }
            fpgaSlowdownCount += 1
            let now = AAProtocol.nowMs()
            fpgaTxPaceMs = (now < fpgaSlowdownUntil) ? min(250, max(25, fpgaTxPaceMs) * 2) : 25
            fpgaSlowdownUntil = now + 1500
            pushLog("Backpressure", msg.count, "SLOWDOWN", "FPGA \(senderAddr) BRAM queue >=50% full -> pacing Gateway TX by \(fpgaTxPaceMs)ms")
            broadcastTopology()
            return true
        }

        // Distributed Ring Search Query Token
        if msgType == "AA_RING_SEARCH" {
            guard isServicePort else { return true }
            let searchId = AAProtocol.jsonString(parsed, "searchId")
            guard !searchId.isEmpty else { return true }
            let query = AAProtocol.jsonString(parsed, "query")
            let originSession = AAProtocol.jsonString(parsed, "originSession")

            if isFromUpstreamRingFpga(rinfo) {
                gatewayConfig.upstreamFpgaAckTs = AAProtocol.nowMs()
            }

            // Case A: Originator receiving its own query token back after traversing the ring once
            if ringSearchResults[searchId] != nil || (!originSession.isEmpty && originSession == sessionGatewayId) {
                if rememberControlKey("SEARCH_RING_RET:\(searchId)", ttlMs: 60000) {
                    let rec = ringSearchResults[searchId]
                    let matches = rec?.localMatches ?? localSearchMatches(query: query)
                    rec?.results.append(["node": "Local Gateway (Ring Complete via \(senderAddr))", "matches": matches])
                    emitSearchResults(searchId: searchId, query: query, fromLabel: "Local Gateway (Ring Complete via \(senderAddr))", matches: matches)

                    let isSoloSelfRing = gatewayConfig.upstreamFpga.isEmpty && gatewayConfig.availableFpgas.count <= 1
                    let wantFiles = (rec?.includeFiles ?? false) || AAProtocol.jsonBool(parsed, "includeFiles")
                    if isSoloSelfRing && wantFiles {
                        let fileHits = matches.compactMap { $0 as? [String: Any] }.filter { !AAProtocol.jsonString($0, "id").isEmpty }
                        if !fileHits.isEmpty {
                            _ = packageLocalFilesForRing(
                                fileHits: fileHits,
                                searchId: searchId,
                                requestor: AAProtocol.jsonString(parsed, "origin", default: getEffectiveGatewayEndpoint()),
                                requestorSession: sessionGatewayId,
                                query: query,
                                autoCap: true,
                                selfLoopTest: true,
                                sourceTag: "RingSearch-SelfLoopFiles"
                            )
                        }
                    }
                }
                return true
            }

            // Case B: Peer / Transit Gateway in Alternating FPGA-Gateway Ring
            guard rememberControlKey("SEARCH_HOP:\(searchId)", ttlMs: 60000) else { return true }
            let relayedSearch = isFromUpstreamRingFpga(rinfo)
                ? relayRawBufferToImprintFpga(msg, sourceTag: "RingSearch-Relay", dedupKey: "SEARCH_RELAY:\(searchId)", dedupTtlMs: 60000)
                : false

            let matches = localSearchMatches(query: query)
            if matches.isEmpty {
                pushLog("Search", msg.count, "Ring Hop (0 hits)", "Token \(searchId) \"\(query)\"\(relayedSearch ? " (relayed onward)" : "") — no match in allowed dir")
                return true
            }

            let resp: [String: Any] = [
                "type": "AA_RING_SEARCH_RESULT",
                "searchId": searchId,
                "query": query,
                "origin": AAProtocol.jsonString(parsed, "origin"),
                "originSession": originSession,
                "node": getEffectiveGatewayEndpoint(),
                "ownerSession": sessionGatewayId,
                "matches": matches,
                "ts": AAProtocol.nowMs()
            ]
            let includeFiles = AAProtocol.jsonBool(parsed, "includeFiles")
            let dispatchResponse = { [weak self] in
                guard let self = self else { return }
                let modeSent = self.sendRingJsonPayload(resp, sourceTag: "RingSearch-Reply")
                if includeFiles {
                    let fileHits = matches.compactMap { $0 as? [String: Any] }.filter { !AAProtocol.jsonString($0, "id").isEmpty }
                    if !fileHits.isEmpty {
                        let sendFilesNow = {
                            _ = self.packageLocalFilesForRing(
                                fileHits: fileHits,
                                searchId: searchId,
                                requestor: AAProtocol.jsonString(parsed, "origin"),
                                requestorSession: originSession,
                                query: query,
                                autoCap: true,
                                selfLoopTest: false,
                                sourceTag: "RingSearch-Files"
                            )
                        }
                        if modeSent == "direct" {
                            self.engineQueue.asyncAfter(deadline: .now() + 0.025, execute: sendFilesNow)
                        } else {
                            sendFilesNow()
                        }
                    }
                }
            }
            if relayedSearch {
                engineQueue.asyncAfter(deadline: .now() + 0.025, execute: dispatchResponse)
            } else {
                dispatchResponse()
            }
            pushLog("Search", msg.count, "Ring Match", "Token \(searchId) \"\(query)\" -> \(matches.count) hit(s) dispatched to owner via FPGA")
            return true
        }

        if msgType == "AA_RING_SEARCH_RESULT" {
            guard isServicePort else { return true }
            if isFromUpstreamRingFpga(rinfo) {
                gatewayConfig.upstreamFpgaAckTs = AAProtocol.nowMs()
            }
            let searchId = AAProtocol.jsonString(parsed, "searchId")
            let originSession = AAProtocol.jsonString(parsed, "originSession")
            let ownerSession = AAProtocol.jsonString(parsed, "ownerSession")
            let isOriginator = (!searchId.isEmpty && ringSearchResults[searchId] != nil) || (!originSession.isEmpty && originSession == sessionGatewayId)
            let isOwnSent = !ownerSession.isEmpty && ownerSession == sessionGatewayId
            if isOriginator {
                handleRingSearchResultPayload(parsed, senderAddr: senderAddr, byteLen: msg.count)
                return true
            }
            if isOwnSent { return true }
            if isFromUpstreamRingFpga(rinfo) {
                let dedup = "SRES_RELAY:\(searchId):\(ownerSession.isEmpty ? AAProtocol.jsonString(parsed, "node") : ownerSession)"
                _ = relayRawBufferToImprintFpga(msg, sourceTag: "RingSearchRes-Relay", dedupKey: dedup, dedupTtlMs: 30000)
            }
            return true
        }

        if msgType == "AA_FILE_REQUEST" {
            guard isServicePort else { return true }
            if isFromUpstreamRingFpga(rinfo) {
                gatewayConfig.upstreamFpgaAckTs = AAProtocol.nowMs()
            }
            let reqId = AAProtocol.jsonString(parsed, "reqId")
            let reqSession = AAProtocol.jsonString(parsed, "requestorSession")
            if !reqSession.isEmpty && reqSession == sessionGatewayId { return true }
            if !reqId.isEmpty && !rememberControlKey("FILEREQ:\(reqId)", ttlMs: 60000) { return true }

            let relayedReq = isFromUpstreamRingFpga(rinfo)
                ? relayRawBufferToImprintFpga(msg, sourceTag: "RingFileReq-Relay", dedupKey: "FILEREQ_RELAY:\(reqId)", dedupTtlMs: 60000)
                : false
            let fileId = AAProtocol.jsonString(parsed, "fileId")
            let ownerSession = AAProtocol.jsonString(parsed, "ownerSession")
            let owner = AAProtocol.jsonString(parsed, "owner")
            let ownerMatches = !ownerSession.isEmpty
                ? (ownerSession == sessionGatewayId)
                : (owner.isEmpty || owner == getEffectiveGatewayEndpoint())

            if ownerMatches, !fileId.isEmpty, let entry = fileManager.getSearchEntry(id: fileId) {
                let sendNow = { [weak self] in
                    guard let self = self else { return }
                    _ = self.packageLocalFilesForRing(
                        fileHits: [["id": fileId, "display": entry.display]],
                        reqId: reqId,
                        requestor: AAProtocol.jsonString(parsed, "requestor"),
                        requestorSession: reqSession,
                        autoCap: false,
                        selfLoopTest: false,
                        sourceTag: "RingFile-Reply"
                    )
                }
                if relayedReq {
                    engineQueue.asyncAfter(deadline: .now() + 0.025, execute: sendNow)
                } else {
                    sendNow()
                }
            }
            return true
        }

        if msgType == "AA_RING_SHARE" {
            guard isServicePort else { return true }
            let originSession = AAProtocol.jsonString(parsed, "originSession")
            if !originSession.isEmpty && originSession == sessionGatewayId { return true }
            let shareId = AAProtocol.jsonString(parsed, "shareId")
            guard rememberControlKey("SHARE:\(shareId)") else { return true }
            if isFromUpstreamRingFpga(rinfo) {
                _ = relayRawBufferToImprintFpga(msg, sourceTag: "RingShare-Relay", dedupKey: "SHARE_RELAY:\(shareId)", dedupTtlMs: 60000)
            }
            let origin = AAProtocol.jsonString(parsed, "origin", default: senderAddr)
            let text = AAProtocol.jsonString(parsed, "text")
            pushLog("RingShare", msg.count, origin, text)
            pushEvent([
                "type": "fpgaRx",
                "text": "[RING SHARE from \(origin)] \(text)",
                "length": msg.count,
                "ip": rinfo.address,
                "port": Int(rinfo.port)
            ])
            return true
        }

        return false
    }

    // MARK: - Topology Snapshot

    private func buildTopologySnapshotInternal() -> [String: Any] {
        let gateways: [[String: Any]] = isLighthouse ? Array(lighthouseTopology.values) : []
        var servantFpgas: [[String: Any]] = []

        if isLighthouse {
            for (addr, f) in onlineFpgas {
                let st = servantFpgaStatus[addr] ?? [:]
                var item: [String: Any] = [
                    "fpgaAddr": AAProtocol.jsonString(f, "fpgaAddr", default: addr),
                    "numericAddr": AAProtocol.jsonString(f, "numericAddr", default: addr),
                    "source": AAProtocol.jsonString(f, "source", default: "STAGE1_HELLO"),
                    "role": AAProtocol.jsonString(f, "role", default: AAProtocol.jsonString(st, "role", default: "RING_NODE")),
                    "assignedGateway": AAProtocol.jsonString(f, "assignedGateway", default: AAProtocol.jsonString(st, "assignedGateway")),
                    "peerFpga": AAProtocol.jsonString(f, "ringPeer", default: AAProtocol.jsonString(st, "peerFpga")),
                    "ringPrev": AAProtocol.jsonString(f, "ringPrev"),
                    "ringSize": AAProtocol.jsonInt(f, "ringSize"),
                    "lastReplyFrom": AAProtocol.jsonString(f, "lastReplyFrom", default: AAProtocol.jsonString(st, "lastReplyFrom"))
                ]
                if let rIdx = f["ringIndex"] { item["ringIndex"] = rIdx }
                if let ts = f["lastSeen"] { item["lastStage1Ts"] = ts }
                if let ts = f["stage2SentTs"] ?? st["lastCommandTs"] { item["lastCommandTs"] = ts }
                if let ts = f["lastReplyTs"] ?? st["lastReplyTs"] { item["lastReplyTs"] = ts }
                servantFpgas.append(item)
            }
            for entry in lighthouseConfig.servantFpgaList {
                if servantFpgas.contains(where: { AAProtocol.jsonString($0, "fpgaAddr") == entry.address || AAProtocol.jsonString($0, "numericAddr") == entry.address }) {
                    continue
                }
                let st = servantFpgaStatus[entry.address] ?? [:]
                var item: [String: Any] = [
                    "fpgaAddr": entry.address,
                    "numericAddr": entry.address,
                    "source": "MASTER_LIST",
                    "role": AAProtocol.jsonString(st, "role", default: "CONFIGURED"),
                    "assignedGateway": AAProtocol.jsonString(st, "assignedGateway"),
                    "peerFpga": AAProtocol.jsonString(st, "peerFpga"),
                    "ringPrev": "",
                    "ringSize": 0,
                    "lastReplyFrom": AAProtocol.jsonString(st, "lastReplyFrom")
                ]
                if let ts = st["lastCommandTs"] { item["lastCommandTs"] = ts }
                if let ts = st["lastReplyTs"] { item["lastReplyTs"] = ts }
                servantFpgas.append(item)
            }
        }

        var ringLinks: [[String: Any]] = []
        if isServicePort && gatewayConfig.connected && !gatewayConfig.imprintFpga.isEmpty {
            let effPeer = !gatewayConfig.assignedRingPeer.isEmpty
                ? gatewayConfig.assignedRingPeer
                : (!gatewayConfig.connectFpga.isEmpty ? gatewayConfig.connectFpga : gatewayConfig.imprintFpga)
            ringLinks.append([
                "gateway": getEffectiveGatewayEndpoint(),
                "imprintFpga": gatewayConfig.imprintFpga,
                "connectFpga": effPeer,
                "status": gatewayConfig.stage4Autonomous
                    ? "STAGE4_AUTONOMOUS (LIGHTHOUSE NOT NEEDED)"
                    : (gatewayConfig.imprintFpgaAckTs != nil ? "STAGE3_VERIFIED" : "STAGE3_PENDING")
            ])
        }
        if isLighthouse {
            for f in onlineFpgas.values {
                let peer = AAProtocol.jsonString(f, "ringPeer")
                if !peer.isEmpty {
                    let rSize = AAProtocol.jsonInt(f, "ringSize")
                    ringLinks.append([
                        "gateway": AAProtocol.jsonString(f, "assignedGateway", default: "(unassigned)"),
                        "imprintFpga": AAProtocol.jsonString(f, "numericAddr", default: AAProtocol.jsonString(f, "fpgaAddr")),
                        "connectFpga": peer,
                        "status": rSize == 1 ? "RING_1NODE_SELF" : "RING_\(rSize)NODE"
                    ])
                }
            }
        }

        let localIps = UDPTransport.getLocalPrimaryIPv4s()
        let effPeer = !gatewayConfig.assignedRingPeer.isEmpty
            ? gatewayConfig.assignedRingPeer
            : (!gatewayConfig.connectFpga.isEmpty ? gatewayConfig.connectFpga : gatewayConfig.imprintFpga)

        let externalIpVal: Any
        if !externalPublicIp.isEmpty {
            externalIpVal = externalPublicIp
        } else if !stunPublicIp.isEmpty {
            externalIpVal = stunPublicIp
        } else {
            externalIpVal = NSNull()
        }

        var gwDict: [String: Any] = [
            "host": !externalPublicIp.isEmpty ? externalPublicIp : (!stunPublicIp.isEmpty ? stunPublicIp : (localIps.first ?? "")),
            "displayEndpoint": getEffectiveGatewayEndpoint(),
            "httpPort": Int(httpPort),
            "udpPort": Int(udpPort),
            "localIps": localIps,
            "externalIp": externalIpVal,
            "observedPublicAddr": !gatewayConfig.observedPublicAddr.isEmpty
                ? gatewayConfig.observedPublicAddr
                : ((!stunPublicIp.isEmpty && stunPublicPort > 0) ? "\(stunPublicIp):\(stunPublicPort)" : ""),
            "natMode": activeNatMethod,
            "connected": gatewayConfig.connected,
            "userDisconnected": gatewayConfig.userDisconnected,
            "stage4Autonomous": gatewayConfig.stage4Autonomous,
            "imprintFpga": gatewayConfig.imprintFpga,
            "recommendedFpga": gatewayConfig.recommendedFpga,
            "connectFpga": effPeer,
            "assignedRingPeer": gatewayConfig.assignedRingPeer,
            "upstreamFpga": gatewayConfig.upstreamFpga,
            "availableFpgas": gatewayConfig.availableFpgas,
            "lighthouseTarget": !gatewayConfig.lighthouseAddr.isEmpty ? gatewayConfig.lighthouseAddr : "\(AAConstants.defaultLighthouseHost):\(AAConstants.defaultLighthousePort)",
            "lastLighthouseAddr": gatewayConfig.lastLighthouseAddr,
            "allowedDirectory": fileManager.allowedDirectoryDisplayPath,
            "ringRttEwmaMs": ringRttEwmaMs,
            "fpgaTxPaceMs": getEffectiveTxPaceMs(),
            "fpgaSlowdownCount": fpgaSlowdownCount,
            "platform": "iOS"
        ]
        if let ts = gatewayConfig.lastStage1Ts { gwDict["lastStage1Ts"] = ts }
        if let ts = gatewayConfig.lastStage2Ts { gwDict["lastStage2Ts"] = ts }
        if let ts = gatewayConfig.lastStage3Ts { gwDict["lastStage3Ts"] = ts }
        if let ts = gatewayConfig.imprintFpgaAckTs { gwDict["imprintFpgaAckTs"] = ts }
        if let ts = gatewayConfig.peerFpgaAckTs { gwDict["peerFpgaAckTs"] = ts }
        if let ts = gatewayConfig.upstreamFpgaAckTs { gwDict["upstreamFpgaAckTs"] = ts }

        var snapshot: [String: Any] = [
            "ts": AAProtocol.nowMs(),
            "version": AAConstants.appVersion,
            "releaseDate": AAConstants.appReleaseDate,
            "role": role.rawValue,
            "platform": "iOS",
            "gateway": gwDict,
            "gateways": gateways,
            "servantFpgas": servantFpgas,
            "ringLinks": ringLinks,
            "nodes": Array(nodeRegistry.values)
        ]

        if isLighthouse {
            var lhDict: [String: Any] = [
                "aaPortsList": lighthouseConfig.aaPortsList.map { $0.address },
                "servantFpgaList": lighthouseConfig.servantFpgaList.map { $0.address },
                "onlineFpgas": Array(onlineFpgas.values),
                "intervalSec": lighthouseConfig.intervalSec,
                "scheduledTime": lighthouseConfig.scheduledTime,
                "autoStopOnStage4": lighthouseConfig.autoStopOnStage4,
                "stage4AllReady": lighthouseConfig.stage4AllReady,
                "active": lighthouseConfig.active,
                "cycleCount": lighthouseConfig.cycleCount
            ]
            if let ts = lighthouseConfig.nextPunchAt { lhDict["nextPunchAt"] = ts }
            if let ts = lighthouseConfig.lastStage1Ts { lhDict["lastStage1Ts"] = ts }
            if let ts = lighthouseConfig.lastStage2Ts { lhDict["lastStage2Ts"] = ts }
            if let ts = lighthouseConfig.lastStage3Ts { lhDict["lastStage3Ts"] = ts }
            snapshot["lighthouse"] = lhDict
        } else {
            snapshot["lighthouse"] = NSNull()
        }
        return snapshot
    }

    private func broadcastTopology() {
        var payload = buildTopologySnapshotInternal()
        payload["type"] = "gatewayTopology"
        pushEvent(payload)
    }

    // MARK: - Public API (Called by LocalWebServer & SwiftUI)

    func getTopologySnapshot() -> [String: Any] {
        return engineQueue.sync { buildTopologySnapshotInternal() }
    }

    func getNodesSnapshot() -> [String: Any] {
        return engineQueue.sync {
            let topo = buildTopologySnapshotInternal()
            return [
                "gatewayMode": activeNatMethod,
                "count": nodeRegistry.count,
                "nodes": Array(nodeRegistry.values),
                "connectedMachines": topo["gateway"] ?? [:]
            ]
        }
    }

    func handleGatewayConfig(_ body: [String: Any]) -> [String: Any] {
        return engineQueue.sync {
            if let dirRaw = body["allowedDirectory"] as? String {
                let res = fileManager.setAllowedDirectoryFromText(dirRaw)
                pushLog("AllowedDir", 0, "Configured", res.path)
            }
            let imprintStr = AAProtocol.jsonString(body, "imprintFpga")
            let connectStr: String? = body["connectFpga"] != nil ? AAProtocol.jsonString(body, "connectFpga") : nil
            let lhStr: String? = body["lighthouseAddr"] != nil ? AAProtocol.jsonString(body, "lighthouseAddr") : nil
            let explicitDisconnect = AAProtocol.jsonBool(body, "userDisconnected")
                || (imprintStr.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty && gatewayConfig.connected)

            syncGatewayImprint(imprintRaw: imprintStr, connectRaw: connectStr, lighthouseRaw: lhStr, userDisconnected: explicitDisconnect)
            executeGatewayStage3Imprint(reason: "HTTP_GATEWAY_CONFIG")
            return buildTopologySnapshotInternal()
        }
    }

    func handleSetAllowedDirectory(_ body: [String: Any]) -> [String: Any] {
        return engineQueue.sync {
            let raw = body["directoryPath"] != nil
                ? AAProtocol.jsonString(body, "directoryPath")
                : AAProtocol.jsonString(body, "allowedDirectory")
            let res = fileManager.setAllowedDirectoryFromText(raw)
            pushLog("AllowedDir", 0, res.exists ? "Saved" : "Missing", res.path)
            broadcastTopology()
            return ["ok": true, "allowedDirectory": res.path, "exists": res.exists]
        }
    }

    func setPickedAllowedFolder(url: URL) {
        engineQueue.async { [weak self] in
            guard let self = self else { return }
            let disp = self.fileManager.setPickedFolder(url: url)
            self.pushLog("AllowedDir", 0, "Picked Folder", disp)
            self.broadcastTopology()
        }
    }

    func handleGatewayBeacon(_ body: [String: Any]) -> [String: Any] {
        return engineQueue.sync {
            gatewayConfig.userDisconnected = false
            if let lh = body["lighthouseAddr"] as? String, !lh.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                syncGatewayImprint(imprintRaw: gatewayConfig.imprintFpga, connectRaw: gatewayConfig.connectFpga, lighthouseRaw: lh)
            }
            sendGatewayStage1Beacon(reason: "MANUAL_PING")
            return buildTopologySnapshotInternal()
        }
    }

    func handleRemoteNode(_ body: [String: Any]) -> String {
        return engineQueue.sync {
            let ip = AAProtocol.jsonString(body, "ip").trimmingCharacters(in: .whitespacesAndNewlines)
            let port = UInt16(max(1, min(65535, AAProtocol.jsonInt(body, "port", default: 5000))))
            if !ip.isEmpty {
                syncGatewayImprint(imprintRaw: "\(ip):\(port)", connectRaw: gatewayConfig.connectFpga, lighthouseRaw: nil)
                pushLog("Remote", 0, "Configured", "\(remoteFpgaIp):\(remoteFpgaPort)")
            } else {
                syncGatewayImprint(imprintRaw: "", connectRaw: gatewayConfig.connectFpga, lighthouseRaw: nil, userDisconnected: true)
                pushLog("Remote", 0, "Disconnected", "Remote FPGA cleared")
            }
            executeGatewayStage3Imprint(reason: "HTTP_REMOTE_NODE")
            return "Remote FPGA: \(remoteFpgaIp.isEmpty ? "DISCONNECTED" : "\(remoteFpgaIp):\(remoteFpgaPort)")"
        }
    }

    func handleRingSearch(_ body: [String: Any]) -> [String: Any] {
        return engineQueue.sync {
            let q = AAProtocol.jsonString(body, "query").trimmingCharacters(in: .whitespacesAndNewlines)
            let includeFiles = AAProtocol.jsonBool(body, "includeFiles")
            let dirOverride = AAProtocol.jsonString(body, "directoryPath")
            let searchId = AAProtocol.randomHex(byteCount: 4)

            guard !q.isEmpty else {
                return ["ok": false, "error": "Search query is empty", "searchId": searchId, "query": q, "localMatches": [Any]()]
            }
            guard let fpga = getImprintFpgaEntry() else {
                let errMsg = "No public Imprinted FPGA configured — apply/imprint an FPGA first so search traverses the FPGA ring over the Internet."
                pushLog("Search", 0, "Blocked", errMsg)
                return ["ok": false, "error": errMsg, "searchId": searchId, "query": q, "localMatches": [Any]()]
            }

            let localMatches = localSearchMatches(query: q, dirOverride: dirOverride)
            let record = SearchRecord(searchId: searchId, query: q, includeFiles: includeFiles, localMatches: localMatches)
            ringSearchResults[searchId] = record

            let pkt: [String: Any] = [
                "type": "AA_RING_SEARCH",
                "searchId": searchId,
                "query": q,
                "origin": getEffectiveGatewayEndpoint(),
                "originSession": sessionGatewayId,
                "includeFiles": includeFiles,
                "ts": AAProtocol.nowMs()
            ]
            _ = rememberControlKey("SEARCH_ORIG:\(searchId)", ttlMs: 60000)
            let len = AAProtocol.jsonEncode(pkt)?.count ?? 0
            sendControlUdp(pkt, targetHost: fpga.host, targetPort: fpga.port, sourceTag: "RingSearch") { [weak self] err, _, _ in
                if err == nil {
                    self?.pushLog("Search", len, "Dispatched", "Token \(searchId) \"\(q)\" (files=\(includeFiles ? "YES" : "NO")) -> FPGA \(fpga.address)")
                }
            }
            return [
                "ok": true,
                "searchId": searchId,
                "query": q,
                "includeFiles": includeFiles,
                "localMatches": localMatches,
                "forwardedTo": fpga.address
            ]
        }
    }

    func handleRingFileRequest(_ body: [String: Any]) -> [String: Any] {
        return engineQueue.sync {
            guard let fpga = getImprintFpgaEntry() else {
                return ["ok": false, "error": "No public Imprinted FPGA configured — file requests must traverse the FPGA ring over the Internet."]
            }
            let fileId = AAProtocol.jsonString(body, "fileId")
            guard !fileId.isEmpty else {
                return ["ok": false, "error": "Missing fileId"]
            }
            let owner = AAProtocol.jsonString(body, "owner", default: AAProtocol.jsonString(body, "node"))
            let ownerSession = AAProtocol.jsonString(body, "ownerSession")
            let display = AAProtocol.jsonString(body, "display")
            let reqId = AAProtocol.randomHex(byteCount: 4)
            let requestor = getEffectiveGatewayEndpoint()

            pendingFileRequests[reqId] = [
                "reqId": reqId, "owner": owner, "ownerSession": ownerSession,
                "fileId": fileId, "display": display, "startedAt": AAProtocol.nowMs()
            ]
            let pkt: [String: Any] = [
                "type": "AA_FILE_REQUEST",
                "reqId": reqId,
                "owner": owner,
                "ownerSession": ownerSession,
                "fileId": fileId,
                "display": String(display.prefix(120)),
                "requestor": requestor,
                "requestorSession": sessionGatewayId,
                "ts": AAProtocol.nowMs()
            ]
            let len = AAProtocol.jsonEncode(pkt)?.count ?? 0
            sendControlUdp(pkt, targetHost: fpga.host, targetPort: fpga.port, sourceTag: "RingFile-Req") { [weak self] err, _, _ in
                if err == nil {
                    self?.pushLog("RingFile-Req", len, "Dispatched", "Requested \"\(display.isEmpty ? fileId : display)\" via FPGA \(fpga.address)")
                }
            }
            return ["ok": true, "reqId": reqId, "forwardedTo": fpga.address]
        }
    }

    func handleRingShare(_ body: [String: Any]) -> [String: Any] {
        return engineQueue.sync {
            let text = AAProtocol.jsonString(body, "text")
            let shareId = AAProtocol.randomHex(byteCount: 6)
            _ = rememberControlKey("SHARE:\(shareId)")
            guard let fpga = getImprintFpgaEntry() else {
                return ["ok": false, "shareId": shareId, "forwardedTo": NSNull()]
            }
            let pkt: [String: Any] = [
                "type": "AA_RING_SHARE",
                "shareId": shareId,
                "origin": getEffectiveGatewayEndpoint(),
                "originSession": sessionGatewayId,
                "text": String(text.prefix(300)),
                "hops": 0,
                "maxHops": 12,
                "ts": AAProtocol.nowMs()
            ]
            sendControlUdp(pkt, targetHost: fpga.host, targetPort: fpga.port, sourceTag: "RingShare")
            return ["ok": true, "shareId": shareId, "forwardedTo": fpga.address]
        }
    }

    func handlePostFpga(_ body: [String: Any], completion: @escaping (Int, String) -> Void) {
        engineQueue.async { [weak self] in
            guard let self = self else { return }
            let mode = AAProtocol.jsonString(body, "mode", default: "text")
            let rawHost = AAProtocol.jsonString(body, "fpgaHost")
            let rawPort = UInt16(max(0, min(65535, AAProtocol.jsonInt(body, "fpgaPort"))))

            if mode == "directory" {
                let targetDir = AAProtocol.jsonString(body, "directoryPath")
                do {
                    var pkg = try self.fileManager.scanDirectoryPackage(rawPath: targetDir)
                    pkg["sessionId"] = self.sessionGatewayId
                    pkg["requestor"] = self.getEffectiveGatewayEndpoint()
                    guard let payload = AAProtocol.jsonEncode(pkg) else {
                        completion(500, "ERROR: Failed to encode directory package")
                        return
                    }
                    let fileCount = (pkg["files"] as? [[String: Any]])?.count ?? 0
                    self.queueFragmentedPayload(
                        payload,
                        rawHost: rawHost,
                        rawPort: rawPort,
                        sourceTag: "HTTP POST /fpga (directory)",
                        magic: AAConstants.magicLoopbackDir
                    ) { err, info in
                        if let err = err {
                            completion(500, err.localizedDescription)
                            return
                        }
                        let tid = info?["transferId"] as? Int ?? 0
                        let pkts = info?["totalPackets"] as? Int ?? 1
                        let ip = info?["effectiveIp"] as? String ?? rawHost
                        let port = info?["port"] as? Int ?? Int(rawPort)
                        let msg = """
                        Directory Transfer Started
                        Transfer ID: \(tid)
                        Files: \(fileCount)
                        Packets: \(pkts) (max \(AAConstants.dataSize)B data + \(AAConstants.headerSize)B hdr = \(AAConstants.udpPayloadSize)B UDP)
                        Bytes: \(payload.count)
                        Target: \(ip):\(port)
                        """
                        completion(200, msg)
                    }
                } catch {
                    completion(500, "ERROR: \(error.localizedDescription)")
                }
                return
            }

            let payload: Data
            if mode == "text" {
                payload = Data(AAProtocol.jsonString(body, "text").utf8)
            } else if mode == "random" {
                var bytes = [UInt8](repeating: 0, count: 256)
                _ = SecRandomCopyBytes(kSecRandomDefault, 256, &bytes)
                payload = Data(bytes)
            } else {
                payload = Data(repeating: 0x41, count: 256)
            }

            let target = self.resolveFpgaTarget(rawHost: rawHost, rawPort: rawPort)
            if let errMsg = target.error {
                self.pushLog("Blocked", 0, "Error", errMsg)
                completion(500, errMsg)
                return
            }

            self.lastUdpTxTime = AAProtocol.nowMs()
            if mode == "text" || mode == "random" || mode == "pattern" {
                self.trackOutgoingPlainLoopback(payload)
            }
            self.udp.send(payload, toHost: target.host, port: target.port, allowPrivate: self.allowLocalFpgaLan) { [weak self] err, resolvedIp, port in
                self?.engineQueue.async {
                    if let err = err {
                        self?.pushLog("Error", 0, "Fail", err.localizedDescription)
                        completion(500, err.localizedDescription)
                        return
                    }
                    self?.pushLog(mode, payload.count, "Sent", "UDP -> \(resolvedIp):\(port)")
                    completion(200, "Payload Sent\n\nMode: \(mode)\nBytes: \(payload.count)\nTarget: \(resolvedIp):\(port)\n")
                }
            }
        }
    }

    // MARK: - Lighthouse REST API Handlers

    func handleLighthouseConfig(_ body: [String: Any]) -> [String: Any] {
        return engineQueue.sync {
            if let portsRaw = body["aaPortsList"] as? String {
                let parsed = AAProtocol.parseAddressList(portsRaw, defaultPort: 3000)
                if !parsed.isEmpty {
                    lighthouseConfig.aaPortsList = parsed
                } else {
                    var activeGws: [AddressEntry] = []
                    for gw in lighthouseTopology.values where AAProtocol.jsonString(gw, "action") != "DISCONNECT" {
                        let addr = AAProtocol.jsonString(gw, "gatewayAddr")
                        let port = UInt16(max(1, min(65535, AAProtocol.jsonInt(gw, "gatewayUdpPort", default: 3000))))
                        if let p = AAProtocol.parseAddressEntry(addr, defaultPort: port), !activeGws.contains(where: { $0.address == p.address }) {
                            activeGws.append(p)
                        }
                    }
                    lighthouseConfig.aaPortsList = activeGws
                }
            }
            if let fpgasRaw = body["servantFpgaList"] as? String {
                lighthouseConfig.servantFpgaList = AAProtocol.parseAddressList(fpgasRaw, defaultPort: 5000)
            }
            if body["autoStopOnStage4"] != nil {
                lighthouseConfig.autoStopOnStage4 = AAProtocol.jsonBool(body, "autoStopOnStage4", default: true)
            }
            if body["intervalSec"] != nil {
                lighthouseConfig.intervalSec = max(0, AAProtocol.jsonInt(body, "intervalSec", default: 15))
            }
            if let sched = body["scheduledTime"] as? String {
                let cleaned = sched.trimmingCharacters(in: .whitespacesAndNewlines)
                lighthouseConfig.scheduledTime = cleaned.isEmpty ? "NOW" : cleaned
            }
            if AAProtocol.jsonBool(body, "startSchedule") {
                startLighthouseScheduleInternal()
            } else if AAProtocol.jsonBool(body, "stopSchedule") {
                stopLighthouseScheduleInternal()
            }
            if AAProtocol.jsonBool(body, "triggerNow") {
                runLighthouseStage1()
            } else {
                notifyAllGatewaysStage1Ack()
                broadcastTopology()
            }
            return buildTopologySnapshotInternal()
        }
    }

    func handleLighthouseRegisterFpga(_ body: [String: Any], completion: @escaping (Int, [String: Any]) -> Void) {
        engineQueue.async { [weak self] in
            guard let self = self else { return }
            let raw = AAProtocol.jsonString(body, "fpgaAddr", default: AAProtocol.jsonString(body, "fpga", default: AAProtocol.jsonString(body, "ip")))
            guard let parsed = AAProtocol.parseAddressEntry(raw, defaultPort: 5000) else {
                completion(400, ["ok": false, "error": "Invalid FPGA address (expected public IP or IP:Port)"])
                return
            }
            if AAProtocol.isLocalhostHost(parsed.host) || (AAProtocol.isPrivateIpv4(parsed.host) && !self.allowLocalFpgaLan) {
                completion(400, ["ok": false, "error": "Rejected non-public FPGA IP \(parsed.address) (Internet-only policy)"])
                return
            }
            let existed = self.lighthouseConfig.servantFpgaList.contains { $0.address == parsed.address }
            if !existed {
                self.lighthouseConfig.servantFpgaList.append(parsed)
            }
            if self.onlineFpgas[parsed.address] == nil {
                self.onlineFpgas[parsed.address] = [
                    "fpgaAddr": parsed.address,
                    "host": parsed.host,
                    "port": Int(parsed.port),
                    "numericAddr": parsed.address,
                    "source": "REGISTERED",
                    "role": "RING_NODE",
                    "lastSeen": AAProtocol.nowMs()
                ]
            }
            self.pushLog("Lighthouse-AddFPGA", 0, existed ? "Updated" : "Registered", "Servant FPGA \(parsed.address) (total=\(self.lighthouseConfig.servantFpgaList.count))")
            if !self.lighthouseConfig.active {
                self.startLighthouseScheduleInternal()
            } else {
                self.runLighthouseStage1()
            }
            self.orchestrateLighthouseRing(reason: "ADD_FPGA") { [weak self] in
                guard let self = self else { return }
                completion(200, ["ok": true, "fpgaAddr": parsed.address, "existed": existed, "topology": self.buildTopologySnapshotInternal()])
            }
        }
    }

    func handleLighthouseRegisterGatewayHttp(_ body: [String: Any], remoteIp: String, completion: @escaping ([String: Any]) -> Void) {
        engineQueue.async { [weak self] in
            guard let self = self else { return }
            let bodyIp = AAProtocol.jsonString(body, "publicIp", default: AAProtocol.jsonString(body, "gatewayHost"))
            let fallbackPort = UInt16(max(1, min(65535, AAProtocol.jsonInt(body, "publicUdpPort", default: AAProtocol.jsonInt(body, "gatewayUdpPort", default: 3000)))))
            let obsParsed = AAProtocol.parseAddressEntry(AAProtocol.jsonString(body, "observedPublicAddr"), defaultPort: fallbackPort)

            var clientIp = ""
            if AAProtocol.isIpv4Literal(bodyIp) && !AAProtocol.isPrivateIpv4(bodyIp) {
                clientIp = bodyIp
            } else if let obs = obsParsed, AAProtocol.isIpv4Literal(obs.host), !AAProtocol.isPrivateIpv4(obs.host) {
                clientIp = obs.host
            } else if AAProtocol.isIpv4Literal(remoteIp) && !AAProtocol.isPrivateIpv4(remoteIp) {
                clientIp = remoteIp
            }

            guard !clientIp.isEmpty else {
                completion(self.buildLighthouseStage1AckPacket(gatewayAddr: ""))
                return
            }

            let clientPort = obsParsed?.port ?? fallbackPort
            let senderAddr = "\(clientIp):\(clientPort)"
            let imprintParsed = AAProtocol.parseAddressEntry(AAProtocol.jsonString(body, "imprintFpga"), defaultPort: 5000)
            let action = AAProtocol.jsonString(body, "action", default: imprintParsed != nil ? "CONNECT" : "DISCONNECT")

            if action == "CONNECT" || self.lighthouseTopology[senderAddr] == nil {
                self.evictStaleSameIpGateways(newKey: senderAddr, hostIp: clientIp, targetImprint: imprintParsed?.address ?? "", port: clientPort)
            }

            let existingGw = self.lighthouseTopology[senderAddr]
            let existingStatus = existingGw != nil ? AAProtocol.jsonString(existingGw!, "status") : ""
            let isStage4 = AAProtocol.jsonBool(body, "stage4Autonomous") || existingStatus == "STAGE4_AUTONOMOUS" || existingStatus == "RING_CONFIRMED"

            var entry = existingGw ?? [:]
            entry["gatewayAddr"] = senderAddr
            entry["gatewayHost"] = clientIp
            entry["gatewayHttpPort"] = AAProtocol.jsonInt(body, "gatewayHttpPort", default: 3000)
            entry["gatewayUdpPort"] = Int(clientPort)
            entry["localIps"] = (body["localIps"] as? [String]) ?? []
            entry["action"] = action
            entry["imprintFpga"] = imprintParsed?.address ?? ""
            entry["connectFpga"] = (existingGw != nil && !AAProtocol.jsonString(existingGw!, "connectFpga").isEmpty) ? AAProtocol.jsonString(existingGw!, "connectFpga") : (imprintParsed?.address ?? "")
            entry["lastStage1ReplyTs"] = AAProtocol.nowMs()
            entry["status"] = imprintParsed != nil ? (isStage4 ? "STAGE4_AUTONOMOUS" : "STAGE3_DISPATCHED") : (action == "DISCONNECT" ? "DISCONNECTED" : "REGISTERED")
            self.lighthouseTopology[senderAddr] = entry

            self.pushLog("Caddy-HTTPS-RX", 0, action, "AA Service Port \(senderAddr) registered via HTTP -> imprint=\(imprintParsed?.address ?? "(blank)")")

            let finish = { [weak self] in
                guard let self = self else { return }
                self.sendLighthouseStage1AckToGateway(host: clientIp, port: clientPort, gatewayAddr: senderAddr)
                self.checkLighthouseStage4AutoStop()
                self.broadcastTopology()
                completion(self.buildLighthouseStage1AckPacket(gatewayAddr: senderAddr))
            }

            if action == "CONNECT", let imp = imprintParsed {
                self.dispatchStage3ForGateway(senderAddr: senderAddr, imprintParsed: imp, completion: finish)
            } else {
                finish()
            }
        }
    }

    func handleLighthousePunch() -> [String: Any] {
        return engineQueue.sync {
            runLighthouseStage1()
            return buildTopologySnapshotInternal()
        }
    }

    func handleLighthouseStop() -> [String: Any] {
        return engineQueue.sync {
            stopLighthouseScheduleInternal()
            return buildTopologySnapshotInternal()
        }
    }

    func handleLighthouseRing(completion: @escaping ([String: Any]) -> Void) {
        engineQueue.async { [weak self] in
            guard let self = self else { return }
            self.orchestrateLighthouseRing(reason: "HTTP_MANUAL") { [weak self] in
                guard let self = self else { return }
                completion(self.buildTopologySnapshotInternal())
            }
        }
    }
}
