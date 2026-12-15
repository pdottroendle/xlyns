import Foundation
import CoreFoundation
import CryptoKit
import Security

// ============================================================================
// AA Service Port & UltraWeb FPGA Ring — Protocol Constants & Shared Models
// Compatible with server.js v2.6.1 & Hardware FPGA AA_wrapper_stableAA_E.bit
// ============================================================================

enum AAConstants {
    static let appVersion = "v2.6.1-iOS"
    static let appReleaseDate = "2026-12-12 23:55 PST"
    static let defaultHttpPort: UInt16 = 3000
    static let defaultUdpPort: UInt16 = 3000
    static let defaultFpgaPort: UInt16 = 5000
    static let defaultLighthouseHost = "xlyns.ddns.net"
    static let defaultLighthousePort: UInt16 = 3000
    static let lighthouseCaddyPort: UInt16 = 9000

    // FPGA (TX_5Gates.v) 511B Ethernet frame cap -> 460B max UDP payload
    static let headerSize = 10
    static let udpPayloadSize = 460
    static let dataSize = udpPayloadSize - headerSize // 450 bytes data + 10 bytes header

    static let magicLoopbackDir: UInt16 = 0xAA55 // Policy A: private loopback directory
    static let magicRingTap: UInt16 = 0xAA56     // Policy C: ring-tap search result, file, or directory
    static let maxPacketCount = 0xFFFFFF         // 24-bit packet index/total

    static let retryTimeoutMs = 600              // Supports US <-> Europe intercontinental RTT
    static let maxRetryTimeoutMs = 3000
    static let maxPacketRetries = 8
    static let maxConsecutiveFailures = 5
    static let transferTimeoutMs: Int64 = 30000

    static let maxAutoSearchFiles = 50
    static let maxAutoSearchBytes = 2 * 1024 * 1024 // 2 MB cap
    static let maxContentSearchFileBytes = 131072   // 128 KB text search cap
}

enum AARole: String, CaseIterable {
    case servicePort = "AA_SERVICE_PORT"
    case lighthouse = "AA_LIGHTHOUSE"

    var displayTitle: String {
        switch self {
        case .servicePort: return "Service Port"
        case .lighthouse: return "Lighthouse"
        }
    }
}

struct AddressEntry: Equatable, Hashable {
    let host: String
    let port: UInt16

    var address: String {
        "\(host):\(port)"
    }
}

struct FragmentPacket {
    let magic: UInt16
    let transferId: Int
    let packetNumber: Int
    let totalPackets: Int
    let dataLength: Int
    let chunk: Data
}

struct AALogEntry: Identifiable {
    let id = UUID()
    let ts: Int64
    let operation: String
    let bytes: String
    let status: String
    let message: String

    func toDict() -> [String: Any] {
        return [
            "ts": ts,
            "operation": operation,
            "bytes": bytes,
            "status": status,
            "message": message
        ]
    }
}

enum AAProtocol {

    static func nowMs() -> Int64 {
        return Int64(Date().timeIntervalSince1970 * 1000.0)
    }

    static func randomHex(byteCount: Int) -> String {
        var bytes = [UInt8](repeating: 0, count: byteCount)
        _ = SecRandomCopyBytes(kSecRandomDefault, byteCount, &bytes)
        return bytes.map { String(format: "%02x", $0) }.joined()
    }

    static func sha256Hex(_ data: Data, prefixLength: Int = 20) -> String {
        let digest = SHA256.hash(data: data)
        let full = digest.map { String(format: "%02x", $0) }.joined()
        return String(full.prefix(prefixLength))
    }

    static func sha256Hex(_ string: String, prefixLength: Int = 10) -> String {
        return sha256Hex(Data(string.utf8), prefixLength: prefixLength)
    }

    // MARK: - IP & Address Helpers (Strict Internet-Only Policy)

    static func stripIpv4MappedPrefix(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.lowercased().hasPrefix("::ffff:") {
            return String(trimmed.dropFirst(7))
        }
        return trimmed
    }

    static func isIpv4Literal(_ host: String) -> Bool {
        let parts = host.trimmingCharacters(in: .whitespacesAndNewlines).split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        for p in parts {
            guard !p.isEmpty, p.count <= 3, let val = Int(p), val >= 0, val <= 255 else {
                return false
            }
        }
        return true
    }

    static func isLocalhostHost(_ host: String) -> Bool {
        let h = stripIpv4MappedPrefix(host).lowercased()
        if h.isEmpty { return false }
        return h == "localhost" || h == "::1" || h == "0.0.0.0" || h == "127.0.0.1" || h.hasPrefix("127.")
    }

    static func isPrivateIpv4(_ ip: String) -> Bool {
        let clean = stripIpv4MappedPrefix(ip)
        guard isIpv4Literal(clean) else { return false }
        let p = clean.split(separator: ".").compactMap { Int($0) }
        guard p.count == 4 else { return false }
        return p[0] == 0
            || p[0] == 10
            || p[0] == 127
            || (p[0] == 192 && p[1] == 168)
            || (p[0] == 172 && p[1] >= 16 && p[1] <= 31)
            || (p[0] == 169 && p[1] == 254)
    }

    static func parseAddressEntry(_ raw: String?, defaultPort: UInt16 = 5000) -> AddressEntry? {
        guard var s = raw?.trimmingCharacters(in: .whitespacesAndNewlines), !s.isEmpty else {
            return nil
        }
        for prefix in ["https://", "http://", "wss://", "ws://"] {
            if s.lowercased().hasPrefix(prefix) {
                s = String(s.dropFirst(prefix.count))
                break
            }
        }
        if let slashIdx = s.firstIndex(of: "/") {
            s = String(s[..<slashIdx]).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard !s.isEmpty else { return nil }

        if let lastColon = s.lastIndex(of: ":") {
            let portPart = String(s[s.index(after: lastColon)...])
            if !portPart.isEmpty, portPart.allSatisfy({ $0.isNumber }), let portVal = Int(portPart), portVal >= 1, portVal <= 65535 {
                let hostPart = String(s[..<lastColon]).trimmingCharacters(in: .whitespacesAndNewlines)
                guard !hostPart.isEmpty else { return nil }
                return AddressEntry(host: hostPart, port: UInt16(portVal))
            }
        }
        return AddressEntry(host: s, port: defaultPort)
    }

    static func parseAddressList(_ input: String, defaultPort: UInt16 = 5000) -> [AddressEntry] {
        let separators = CharacterSet(charactersIn: "\r\n,;")
        let items = input.components(separatedBy: separators)
        var seen = Set<String>()
        var result: [AddressEntry] = []
        for item in items {
            if let parsed = parseAddressEntry(item, defaultPort: defaultPort) {
                let key = parsed.address.lowercased()
                if !seen.contains(key) {
                    seen.insert(key)
                    result.append(parsed)
                }
            }
        }
        return result
    }

    // MARK: - 10-Byte In-Payload Fragment Header (0xAA55 / 0xAA56)
    // [0..2] 24-bit BE packetNumber (0..16,777,215)
    // [3..5] 24-bit BE totalPackets (1..16,777,215)
    // [6..7] 16-bit BE: upper 5 bits = transferId (0..31), lower 11 bits = dataLength (0..2047)
    // [8..9] 16-bit BE magic: 0xAA55 (Policy A loopback dir) or 0xAA56 (Policy C ring-tap search/file)

    static func buildDirectoryPacket(
        transferId: Int,
        packetNumber: Int,
        totalPackets: Int,
        chunk: Data,
        magic: UInt16 = AAConstants.magicLoopbackDir
    ) -> Data {
        var header = Data(count: AAConstants.headerSize)
        header[0] = UInt8((packetNumber >> 16) & 0xFF)
        header[1] = UInt8((packetNumber >> 8) & 0xFF)
        header[2] = UInt8(packetNumber & 0xFF)
        header[3] = UInt8((totalPackets >> 16) & 0xFF)
        header[4] = UInt8((totalPackets >> 8) & 0xFF)
        header[5] = UInt8(totalPackets & 0xFF)
        let metaWord: UInt16 = UInt16(((transferId & 0x1F) << 11) | (chunk.count & 0x07FF))
        header[6] = UInt8((metaWord >> 8) & 0xFF)
        header[7] = UInt8(metaWord & 0xFF)
        header[8] = UInt8((magic >> 8) & 0xFF)
        header[9] = UInt8(magic & 0xFF)

        var out = Data(capacity: AAConstants.headerSize + chunk.count)
        out.append(header)
        out.append(chunk)
        return out
    }

    static func handleDirectoryPacket(_ msg: Data) -> FragmentPacket? {
        guard msg.count >= AAConstants.headerSize else { return nil }
        let magic: UInt16 = (UInt16(msg[8]) << 8) | UInt16(msg[9])
        guard magic == AAConstants.magicLoopbackDir || magic == AAConstants.magicRingTap else {
            return nil
        }
        let packetNumber = (Int(msg[0]) << 16) | (Int(msg[1]) << 8) | Int(msg[2])
        let totalPackets = (Int(msg[3]) << 16) | (Int(msg[4]) << 8) | Int(msg[5])
        let metaWord: UInt16 = (UInt16(msg[6]) << 8) | UInt16(msg[7])
        let transferId = Int((metaWord >> 11) & 0x1F)
        let dataLength = Int(metaWord & 0x07FF)

        guard totalPackets > 0, packetNumber < totalPackets else { return nil }
        guard AAConstants.headerSize + dataLength <= msg.count else { return nil }

        let chunk = msg.subdata(in: AAConstants.headerSize..<(AAConstants.headerSize + dataLength))
        return FragmentPacket(
            magic: magic,
            transferId: transferId,
            packetNumber: packetNumber,
            totalPackets: totalPackets,
            dataLength: dataLength,
            chunk: chunk
        )
    }

    static func getReassemblyKey(magic: UInt16, transferId: Int, totalPackets: Int) -> String {
        return "\(String(magic, radix: 16))_\(transferId)_\(totalPackets)"
    }

    // MARK: - RFC 5389 STUN Binding Request / Response

    static func buildStunBindingRequest() -> Data {
        var req = Data(count: 20)
        // Binding Request (0x0001)
        req[0] = 0x00; req[1] = 0x01
        // Message Length = 0
        req[2] = 0x00; req[3] = 0x00
        // Magic Cookie = 0x2112A442
        req[4] = 0x21; req[5] = 0x12; req[6] = 0xA4; req[7] = 0x42
        // 96-bit random Transaction ID
        var txId = [UInt8](repeating: 0, count: 12)
        _ = SecRandomCopyBytes(kSecRandomDefault, 12, &txId)
        for i in 0..<12 {
            req[8 + i] = txId[i]
        }
        return req
    }

    static func parseStunResponse(_ msg: Data) -> (ip: String, port: UInt16)? {
        guard msg.count >= 20 else { return nil }
        let msgType: UInt16 = (UInt16(msg[0]) << 8) | UInt16(msg[1])
        let msgLen: Int = Int((UInt16(msg[2]) << 8) | UInt16(msg[3]))
        let cookie: UInt32 = (UInt32(msg[4]) << 24) | (UInt32(msg[5]) << 16) | (UInt32(msg[6]) << 8) | UInt32(msg[7])
        guard cookie == 0x2112A442, msgType == 0x0101 else { return nil }

        var offset = 20
        let end = min(msg.count, 20 + msgLen)
        var mappedIp = ""
        var mappedPort: UInt16 = 0

        while offset + 4 <= end {
            let attrType: UInt16 = (UInt16(msg[offset]) << 8) | UInt16(msg[offset + 1])
            let attrLen: Int = Int((UInt16(msg[offset + 2]) << 8) | UInt16(msg[offset + 3]))
            let valOffset = offset + 4
            if valOffset + attrLen > msg.count { break }

            if attrType == 0x0020 && attrLen >= 8 && msg[valOffset + 1] == 0x01 {
                // XOR-MAPPED-ADDRESS (IPv4)
                let rawPort: UInt16 = (UInt16(msg[valOffset + 2]) << 8) | UInt16(msg[valOffset + 3])
                mappedPort = rawPort ^ 0x2112
                let rawIp: UInt32 = (UInt32(msg[valOffset + 4]) << 24)
                    | (UInt32(msg[valOffset + 5]) << 16)
                    | (UInt32(msg[valOffset + 6]) << 8)
                    | UInt32(msg[valOffset + 7])
                let ipInt = rawIp ^ 0x2112A442
                mappedIp = "\((ipInt >> 24) & 0xFF).\((ipInt >> 16) & 0xFF).\((ipInt >> 8) & 0xFF).\(ipInt & 0xFF)"
                break
            } else if attrType == 0x0001 && attrLen >= 8 && msg[valOffset + 1] == 0x01 && mappedIp.isEmpty {
                // MAPPED-ADDRESS (IPv4)
                mappedPort = (UInt16(msg[valOffset + 2]) << 8) | UInt16(msg[valOffset + 3])
                mappedIp = "\(msg[valOffset + 4]).\(msg[valOffset + 5]).\(msg[valOffset + 6]).\(msg[valOffset + 7])"
            }
            offset += 4 + ((attrLen + 3) / 4) * 4
        }

        if !mappedIp.isEmpty && mappedPort > 0 {
            return (mappedIp, mappedPort)
        }
        return nil
    }

    // MARK: - JSON & MIME Helpers

    static func jsonEncode(_ obj: Any) -> Data? {
        guard JSONSerialization.isValidJSONObject(obj) else { return nil }
        return try? JSONSerialization.data(withJSONObject: obj, options: [.withoutEscapingSlashes])
    }

    static func jsonDecodeDict(_ data: Data) -> [String: Any]? {
        return (try? JSONSerialization.jsonObject(with: data, options: [])) as? [String: Any]
    }

    static func jsonString(_ dict: [String: Any], _ key: String, default def: String = "") -> String {
        guard let val = dict[key] else { return def }
        if let s = val as? String { return s }
        if let n = val as? NSNumber {
            if CFGetTypeID(n) == CFBooleanGetTypeID() {
                return n.boolValue ? "true" : "false"
            }
            return n.stringValue
        }
        return def
    }

    static func jsonBool(_ dict: [String: Any], _ key: String, default def: Bool = false) -> Bool {
        guard let val = dict[key] else { return def }
        if let n = val as? NSNumber {
            return n.boolValue
        }
        if let s = val as? String {
            let low = s.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if low == "true" || low == "1" || low == "yes" { return true }
            if low == "false" || low == "0" || low == "no" { return false }
        }
        return def
    }

    static func jsonInt(_ dict: [String: Any], _ key: String, default def: Int = 0) -> Int {
        guard let val = dict[key] else { return def }
        if let n = val as? NSNumber {
            if CFGetTypeID(n) == CFBooleanGetTypeID() { return def }
            return n.intValue
        }
        if let s = val as? String, let parsed = Int(s.trimmingCharacters(in: .whitespacesAndNewlines)) {
            return parsed
        }
        return def
    }

    static func mimeTypeForFilename(_ filename: String) -> String {
        let ext = URL(fileURLWithPath: filename).pathExtension.lowercased()
        switch ext {
        case "txt", "md", "json", "js", "v", "sv", "xml", "csv", "log", "html", "css", "swift":
            return "text/plain; charset=utf-8"
        case "bmp": return "image/bmp"
        case "png": return "image/png"
        case "jpg", "jpeg": return "image/jpeg"
        case "gif": return "image/gif"
        case "svg": return "image/svg+xml"
        case "pdf": return "application/pdf"
        default: return "application/octet-stream"
        }
    }
}
