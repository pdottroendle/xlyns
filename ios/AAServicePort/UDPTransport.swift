import Foundation
import Darwin

// ============================================================================
// Dual-Stack POSIX BSD UDP Socket for iOS (Wi-Fi IPv4 + Cellular IPv6 NAT64)
// Shares a single local UDP port (default 3000) across STUN, Lighthouse,
// Imprinted FPGA (:5000), and Upstream Ring FPGA (:5000) for NAT hole punching.
// ============================================================================

struct UDPRemoteInfo {
    let address: String
    let port: UInt16

    var endpoint: String {
        "\(address):\(port)"
    }
}

enum UDPTransportError: LocalizedError {
    case socketNotOpen
    case blockedTarget(String)
    case dnsFailed(String)
    case sendFailed(Int32)

    var errorDescription: String? {
        switch self {
        case .socketNotOpen:
            return "UDP socket is not open"
        case .blockedTarget(let msg):
            return msg
        case .dnsFailed(let msg):
            return msg
        case .sendFailed(let code):
            return "UDP sendto failed (errno \(code): \(String(cString: strerror(code))))"
        }
    }
}

final class UDPTransport {
    private let ioQueue = DispatchQueue(label: "com.xlyns.ultraweb.udp.io", qos: .userInitiated)
    private let dnsQueue = DispatchQueue(label: "com.xlyns.ultraweb.udp.dns", qos: .userInitiated, attributes: .concurrent)

    private var fd: Int32 = -1
    private var readSource: DispatchSourceRead?
    private var isDualStackIPv6 = false
    private(set) var boundPort: UInt16 = 0
    private(set) var isRunning = false

    var onMessage: ((Data, UDPRemoteInfo) -> Void)?
    var onError: ((String) -> Void)?

    func start(preferredPort: UInt16 = AAConstants.defaultUdpPort, completion: ((UInt16, String?) -> Void)? = nil) {
        ioQueue.async { [weak self] in
            guard let self = self else { return }
            self.stopInternal()

            // Prefer dual-stack IPv6 (IPV6_V6ONLY = 0) so BOTH Wi-Fi IPv4 and Cellular NAT64 IPv6 work on one port
            if self.openDualStackIPv6(port: preferredPort)
                || (preferredPort != 0 && self.openDualStackIPv6(port: 0))
                || self.openIPv4Only(port: preferredPort)
                || (preferredPort != 0 && self.openIPv4Only(port: 0)) {
                self.configureSocketBuffersAndNonBlocking()
                self.installReadSource()
                self.isRunning = true
                completion?(self.boundPort, nil)
            } else {
                let errCode = errno
                let msg = "Failed to bind UDP socket (errno \(errCode): \(String(cString: strerror(errCode))))"
                self.onError?(msg)
                completion?(0, msg)
            }
        }
    }

    func stop() {
        ioQueue.sync {
            self.stopInternal()
        }
    }

    private func stopInternal() {
        isRunning = false
        if let src = readSource {
            src.cancel()
            readSource = nil
        }
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
        boundPort = 0
    }

    private func openDualStackIPv6(port: UInt16) -> Bool {
        let sock = Darwin.socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP)
        guard sock >= 0 else { return false }

        var zero: Int32 = 0
        var one: Int32 = 1
        _ = Darwin.setsockopt(sock, IPPROTO_IPV6, IPV6_V6ONLY, &zero, socklen_t(MemoryLayout<Int32>.size))
        _ = Darwin.setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = Darwin.setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = Darwin.setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in6()
        addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        addr.sin6_family = sa_family_t(AF_INET6)
        addr.sin6_port = port.bigEndian
        addr.sin6_addr = in6addr_any

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(sock, sa, socklen_t(MemoryLayout<sockaddr_in6>.size))
            }
        }
        if bindRes != 0 {
            Darwin.close(sock)
            return false
        }

        var actual = sockaddr_in6()
        var len = socklen_t(MemoryLayout<sockaddr_in6>.size)
        _ = withUnsafeMutablePointer(to: &actual) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getsockname(sock, sa, &len)
            }
        }
        self.fd = sock
        self.isDualStackIPv6 = true
        self.boundPort = UInt16(bigEndian: actual.sin6_port)
        return true
    }

    private func openIPv4Only(port: UInt16) -> Bool {
        let sock = Darwin.socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard sock >= 0 else { return false }

        var one: Int32 = 1
        _ = Darwin.setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = Darwin.setsockopt(sock, SOL_SOCKET, SO_REUSEPORT, &one, socklen_t(MemoryLayout<Int32>.size))
        _ = Darwin.setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = port.bigEndian
        addr.sin_addr = in_addr(s_addr: INADDR_ANY)

        let bindRes = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.bind(sock, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        if bindRes != 0 {
            Darwin.close(sock)
            return false
        }

        var actual = sockaddr_in()
        var len = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafeMutablePointer(to: &actual) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.getsockname(sock, sa, &len)
            }
        }
        self.fd = sock
        self.isDualStackIPv6 = false
        self.boundPort = UInt16(bigEndian: actual.sin_port)
        return true
    }

    private func configureSocketBuffersAndNonBlocking() {
        guard fd >= 0 else { return }
        var rcvBuf: Int32 = 2 * 1024 * 1024 // 2 MB RX buffer for 2,048-packet BRAM bursts
        var sndBuf: Int32 = 1024 * 1024
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &rcvBuf, socklen_t(MemoryLayout<Int32>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &sndBuf, socklen_t(MemoryLayout<Int32>.size))

        let flags = Darwin.fcntl(fd, F_GETFL, 0)
        if flags >= 0 {
            _ = Darwin.fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        }
    }

    private func installReadSource() {
        guard fd >= 0 else { return }
        let currentFd = fd
        let source = DispatchSource.makeReadSource(fileDescriptor: currentFd, queue: ioQueue)
        source.setEventHandler { [weak self] in
            self?.drainIncomingPackets()
        }
        source.resume()
        self.readSource = source
    }

    private func drainIncomingPackets() {
        guard fd >= 0 else { return }
        var buffer = [UInt8](repeating: 0, count: 65536)
        while true {
            var storage = sockaddr_storage()
            var storageLen = socklen_t(MemoryLayout<sockaddr_storage>.size)
            let received = withUnsafeMutablePointer(to: &storage) { storagePtr in
                storagePtr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    Darwin.recvfrom(fd, &buffer, buffer.count, 0, sa, &storageLen)
                }
            }
            if received < 0 {
                let err = errno
                if err == EAGAIN || err == EWOULDBLOCK || err == EINTR {
                    break
                }
                onError?("UDP recvfrom error (errno \(err))")
                break
            }
            if received == 0 {
                continue
            }
            let data = Data(bytes: buffer, count: received)
            if let remote = extractRemoteInfo(from: &storage) {
                onMessage?(data, remote)
            }
        }
    }

    private func extractRemoteInfo(from storage: inout sockaddr_storage) -> UDPRemoteInfo? {
        let family = Int32(storage.ss_family)
        if family == AF_INET {
            return withUnsafePointer(to: &storage) { ptr in
                ptr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { sinPtr in
                    var addr = sinPtr.pointee.sin_addr
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    guard Darwin.inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil else {
                        return nil
                    }
                    let ip = String(cString: buf)
                    let port = UInt16(bigEndian: sinPtr.pointee.sin_port)
                    return UDPRemoteInfo(address: ip, port: port)
                }
            }
        } else if family == AF_INET6 {
            return withUnsafePointer(to: &storage) { ptr in
                ptr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { sin6Ptr in
                    var addr6 = sin6Ptr.pointee.sin6_addr
                    let port = UInt16(bigEndian: sin6Ptr.pointee.sin6_port)

                    // Decode IPv4-mapped (::ffff:a.b.c.d) OR well-known NAT64 (64:ff9b::a.b.c.d) back to IPv4!
                    let bytes = withUnsafeBytes(of: &addr6) { Array($0) }
                    if bytes.count == 16 {
                        let isV4Mapped = bytes[0...9].allSatisfy({ $0 == 0 }) && bytes[10] == 0xFF && bytes[11] == 0xFF
                        let isNat64 = bytes[0] == 0x00 && bytes[1] == 0x64 && bytes[2] == 0xFF && bytes[3] == 0x9B
                            && bytes[4...11].allSatisfy({ $0 == 0 })
                        if isV4Mapped || isNat64 {
                            let ip = "\(bytes[12]).\(bytes[13]).\(bytes[14]).\(bytes[15])"
                            return UDPRemoteInfo(address: ip, port: port)
                        }
                    }

                    var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
                    guard Darwin.inet_ntop(AF_INET6, &addr6, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
                        return nil
                    }
                    let ip = AAProtocol.stripIpv4MappedPrefix(String(cString: buf))
                    return UDPRemoteInfo(address: ip, port: port)
                }
            }
        }
        return nil
    }

    // MARK: - Async DNS / NAT64 Resolution & Send

    func resolveHostIPv4(_ host: String, completion: @escaping (String?) -> Void) {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        if AAProtocol.isIpv4Literal(trimmed) {
            completion(trimmed)
            return
        }
        dnsQueue.async {
            var hints = addrinfo()
            hints.ai_family = AF_INET
            hints.ai_socktype = SOCK_DGRAM
            var res: UnsafeMutablePointer<addrinfo>?
            let status = Darwin.getaddrinfo(trimmed, nil, &hints, &res)
            defer { if let r = res { Darwin.freeaddrinfo(r) } }
            guard status == 0, let first = res, let aiAddr = first.pointee.ai_addr else {
                completion(nil)
                return
            }
            let sinPtr = UnsafeRawPointer(aiAddr).assumingMemoryBound(to: sockaddr_in.self)
            var addr = sinPtr.pointee.sin_addr
            var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            if Darwin.inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                completion(String(cString: buf))
            } else {
                completion(nil)
            }
        }
    }

    func send(
        _ data: Data,
        toHost rawHost: String,
        port: UInt16,
        allowPrivate: Bool = false,
        completion: ((Error?, String, UInt16) -> Void)? = nil
    ) {
        let host = rawHost.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !host.isEmpty, port > 0 else {
            completion?(UDPTransportError.blockedTarget("Missing UDP target host or port"), "", port)
            return
        }
        if AAProtocol.isLocalhostHost(host) {
            completion?(UDPTransportError.blockedTarget("Blocked localhost UDP TX to \(host):\(port) (Internet-only policy)"), "", port)
            return
        }
        if AAProtocol.isPrivateIpv4(host) && !allowPrivate {
            completion?(UDPTransportError.blockedTarget("Blocked private LAN UDP TX to \(host):\(port) (Internet-only policy)"), "", port)
            return
        }

        dnsQueue.async { [weak self] in
            guard let self = self else { return }

            // Resolve using getaddrinfo(AF_UNSPEC, AI_V4MAPPED_CFG | AI_ADDRCONFIG) so iOS automatically synthesizes
            // NAT64 IPv6 addresses on IPv6-only cellular networks AND returns IPv4 on Wi-Fi!
            var hints = addrinfo()
            hints.ai_family = self.isDualStackIPv6 ? AF_UNSPEC : AF_INET
            hints.ai_socktype = SOCK_DGRAM
            hints.ai_protocol = IPPROTO_UDP
            hints.ai_flags = AI_V4MAPPED_CFG | AI_ADDRCONFIG

            var res: UnsafeMutablePointer<addrinfo>?
            let status = Darwin.getaddrinfo(host, String(port), &hints, &res)
            defer { if let r = res { Darwin.freeaddrinfo(r) } }

            guard status == 0, let head = res else {
                let errMsg = "DNS/NAT64 lookup failed for \(host): \(String(cString: gai_strerror(status)))"
                completion?(UDPTransportError.dnsFailed(errMsg), "", port)
                return
            }

            // Pick best candidate: prefer AF_INET (mapped to ::ffff: on dual-stack) if available, else AF_INET6 (NAT64)
            var chosenIPv4: sockaddr_in?
            var chosenIPv6: sockaddr_in6?
            var resolvedDisplayIp = host

            var cur: UnsafeMutablePointer<addrinfo>? = head
            while let entry = cur {
                if entry.pointee.ai_family == AF_INET, let sa = entry.pointee.ai_addr, chosenIPv4 == nil {
                    let sin = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in.self).pointee
                    var a = sin.sin_addr
                    var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                    if Darwin.inet_ntop(AF_INET, &a, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                        let ipStr = String(cString: buf)
                        if AAProtocol.isLocalhostHost(ipStr) || (AAProtocol.isPrivateIpv4(ipStr) && !allowPrivate) {
                            completion?(UDPTransportError.blockedTarget("Blocked non-public resolved UDP target \(host) (\(ipStr):\(port))"), ipStr, port)
                            return
                        }
                        resolvedDisplayIp = ipStr
                    }
                    chosenIPv4 = sin
                } else if entry.pointee.ai_family == AF_INET6, let sa = entry.pointee.ai_addr, chosenIPv6 == nil {
                    chosenIPv6 = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in6.self).pointee
                }
                cur = entry.pointee.ai_next
            }

            self.ioQueue.async {
                guard self.fd >= 0 else {
                    completion?(UDPTransportError.socketNotOpen, resolvedDisplayIp, port)
                    return
                }

                let sent: Int
                if self.isDualStackIPv6 {
                    if let sin = chosenIPv4 {
                        // Build IPv4-mapped IPv6 destination ::ffff:a.b.c.d for our dual-stack socket
                        var dst6 = sockaddr_in6()
                        dst6.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
                        dst6.sin6_family = sa_family_t(AF_INET6)
                        dst6.sin6_port = port.bigEndian
                        let v4Big = sin.sin_addr.s_addr
                        withUnsafeMutableBytes(of: &dst6.sin6_addr) { raw6 in
                            for i in 0..<10 { raw6[i] = 0 }
                            raw6[10] = 0xFF
                            raw6[11] = 0xFF
                            withUnsafeBytes(of: v4Big) { raw4 in
                                raw6[12] = raw4[0]
                                raw6[13] = raw4[1]
                                raw6[14] = raw4[2]
                                raw6[15] = raw4[3]
                            }
                        }
                        sent = data.withUnsafeBytes { bufPtr in
                            withUnsafePointer(to: &dst6) { ptr in
                                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                                    Darwin.sendto(self.fd, bufPtr.baseAddress, data.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in6>.size))
                                }
                            }
                        }
                    } else if var sin6 = chosenIPv6 {
                        sin6.sin6_port = port.bigEndian
                        sent = data.withUnsafeBytes { bufPtr in
                            withUnsafePointer(to: &sin6) { ptr in
                                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                                    Darwin.sendto(self.fd, bufPtr.baseAddress, data.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in6>.size))
                                }
                            }
                        }
                    } else {
                        completion?(UDPTransportError.dnsFailed("No usable address for \(host)"), resolvedDisplayIp, port)
                        return
                    }
                } else {
                    guard var sin = chosenIPv4 else {
                        completion?(UDPTransportError.dnsFailed("No IPv4 address for \(host)"), resolvedDisplayIp, port)
                        return
                    }
                    sin.sin_port = port.bigEndian
                    sent = data.withUnsafeBytes { bufPtr in
                        withUnsafePointer(to: &sin) { ptr in
                            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                                Darwin.sendto(self.fd, bufPtr.baseAddress, data.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                            }
                        }
                    }
                }

                if sent < 0 {
                    completion?(UDPTransportError.sendFailed(errno), resolvedDisplayIp, port)
                } else {
                    completion?(nil, resolvedDisplayIp, port)
                }
            }
        }
    }

    // MARK: - Local Network Interface IPv4 Discovery

    static func getLocalPrimaryIPv4s() -> [String] {
        var ips: [String] = []
        var ifaddrPtr: UnsafeMutablePointer<ifaddrs>?
        guard Darwin.getifaddrs(&ifaddrPtr) == 0, let first = ifaddrPtr else {
            return ips
        }
        defer { Darwin.freeifaddrs(first) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let current = ptr {
            let flags = Int32(current.pointee.ifa_flags)
            let isUp = (flags & IFF_UP) != 0
            let isLoopback = (flags & IFF_LOOPBACK) != 0
            if isUp && !isLoopback, let sa = current.pointee.ifa_addr, sa.pointee.sa_family == sa_family_t(AF_INET) {
                let sinPtr = UnsafeRawPointer(sa).assumingMemoryBound(to: sockaddr_in.self)
                var addr = sinPtr.pointee.sin_addr
                var buf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
                if Darwin.inet_ntop(AF_INET, &addr, &buf, socklen_t(INET_ADDRSTRLEN)) != nil {
                    let ip = String(cString: buf)
                    if !ip.hasPrefix("169.254.") && !ips.contains(ip) {
                        ips.append(ip)
                    }
                }
            }
            ptr = current.pointee.ifa_next
        }
        return ips
    }
}
