import ExpoModulesCore
import Foundation
import Darwin

public final class ShelterNetworkModule: Module {
  public func definition() -> ModuleDefinition {
    Name("ShelterNetwork")

    AsyncFunction("getIpv4Interfaces") { () -> [[String: Any]] in
      return Self.listIpv4Interfaces()
    }

    AsyncFunction("getArpNeighbors") { () -> [[String: Any]] in
      // iOS no expone la tabla ARP a apps de terceros.
      return []
    }

    AsyncFunction("pingHosts") { (ips: [String], timeoutMs: Int) -> [String] in
      return Self.pingAll(ips: ips, timeoutMs: max(200, min(timeoutMs, 3000)))
    }

    AsyncFunction("identifyHosts") { (ips: [String], timeoutMs: Int) -> [String: [String: Any]] in
      return Self.identifyAll(ips: ips, timeoutMs: max(300, min(timeoutMs, 3000)))
    }

    // Sondea ip x puerto por TCP. Devuelve, por IP que respondió, sus puertos abiertos
    // (lista vacía = el host rechazó la conexión, o sea que existe).
    AsyncFunction("probeTcpPorts") { (ips: [String], ports: [Int], timeoutMs: Int) -> [String: [Int]] in
      return Self.probeTcpAll(ips: ips, ports: ports, timeoutMs: max(50, min(timeoutMs, 10000)))
    }

    // Lee la primera línea que el servicio manda al conectar (FTP, SSH, etc.).
    // Devuelve "" si no hubo banner.
    AsyncFunction("readTcpBanner") { (ip: String, port: Int, timeoutMs: Int) -> String in
      return Self.readTcpBanner(ip: ip, port: port, timeoutMs: max(50, min(timeoutMs, 10000)))
    }
  }

  // MARK: - TCP probe + banner (sockets BSD, connect no bloqueante con poll)

  private enum TcpConnectResult {
    case open
    case refused
    case noAnswer
  }

  private static func tcpAddress(ip: String, port: Int) -> sockaddr_in? {
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_port = UInt16(clamping: port).bigEndian
    guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return nil }
    return addr
  }

  /// Abre una conexión TCP con timeout. Si el resultado es .open, el fd queda abierto
  /// y es responsabilidad del caller cerrarlo.
  private static func connectTcp(ip: String, port: Int, timeoutMs: Int) -> (TcpConnectResult, Int32) {
    let fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP)
    guard fd >= 0, var addr = tcpAddress(ip: ip, port: port) else {
      if fd >= 0 { close(fd) }
      return (.noAnswer, -1)
    }

    let flags = fcntl(fd, F_GETFL, 0)
    _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)

    let rc = withUnsafePointer(to: &addr) { ptr in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
        connect(fd, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
      }
    }
    if rc == 0 { return (.open, fd) }

    let connectErrno = errno
    if connectErrno != EINPROGRESS {
      close(fd)
      return (connectErrno == ECONNREFUSED ? .refused : .noAnswer, -1)
    }

    var pfd = pollfd(fd: fd, events: Int16(POLLOUT), revents: 0)
    let polled = poll(&pfd, 1, Int32(timeoutMs))
    if polled <= 0 {
      close(fd)
      return (.noAnswer, -1)
    }

    var soError: Int32 = 0
    var soErrorLen = socklen_t(MemoryLayout<Int32>.size)
    _ = getsockopt(fd, SOL_SOCKET, SO_ERROR, &soError, &soErrorLen)
    if soError == 0 { return (.open, fd) }

    close(fd)
    return (soError == ECONNREFUSED ? .refused : .noAnswer, -1)
  }

  private static func probeTcpAll(ips: [String], ports: [Int], timeoutMs: Int) -> [String: [Int]] {
    let group = DispatchGroup()
    let sem = DispatchSemaphore(value: 256)
    let lock = NSLock()
    var result: [String: [Int]] = [:]
    let queue = DispatchQueue(label: "shelter.tcp-probe", attributes: .concurrent)

    for ip in ips {
      for port in ports {
        sem.wait()
        group.enter()
        queue.async {
          defer {
            sem.signal()
            group.leave()
          }
          let (outcome, fd) = connectTcp(ip: ip, port: port, timeoutMs: timeoutMs)
          switch outcome {
          case .open:
            if fd >= 0 { close(fd) }
            lock.lock()
            result[ip, default: []].append(port)
            lock.unlock()
          case .refused:
            // El host existe aunque el puerto esté cerrado.
            lock.lock()
            if result[ip] == nil { result[ip] = [] }
            lock.unlock()
          case .noAnswer:
            break
          }
        }
      }
    }
    group.wait()

    for ip in result.keys {
      result[ip]?.sort()
    }
    return result
  }

  private static func readTcpBanner(ip: String, port: Int, timeoutMs: Int) -> String {
    let (outcome, fd) = connectTcp(ip: ip, port: port, timeoutMs: timeoutMs)
    guard outcome == .open, fd >= 0 else { return "" }
    defer { close(fd) }

    // Volver a bloqueante para leer con SO_RCVTIMEO.
    let flags = fcntl(fd, F_GETFL, 0)
    _ = fcntl(fd, F_SETFL, flags & ~O_NONBLOCK)

    var tv = timeval(
      tv_sec: timeoutMs / 1000,
      tv_usec: __darwin_suseconds_t((timeoutMs % 1000) * 1000)
    )
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

    var data = Data()
    var chunk = [UInt8](repeating: 0, count: 512)
    while data.count < 512 {
      let received = recv(fd, &chunk, chunk.count, 0)
      if received > 0 {
        data.append(contentsOf: chunk[0..<received])
        if chunk[0..<received].contains(0x0a) { break }
        continue
      }
      if received == 0 { break }
      if errno == EINTR { continue }
      break
    }
    return String(data: data, encoding: .isoLatin1) ?? ""
  }

  // MARK: - IPv4 interfaces

  private static func listIpv4Interfaces() -> [[String: Any]] {
    var result: [[String: Any]] = []
    var ifaddr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddr) == 0, let first = ifaddr else { return result }
    defer { freeifaddrs(ifaddr) }

    for ptr in sequence(first: first, next: { $0.pointee.ifa_next }) {
      let iface = ptr.pointee
      guard let addr = iface.ifa_addr, addr.pointee.sa_family == UInt8(AF_INET) else { continue }
      let flags = Int32(iface.ifa_flags)
      if (flags & IFF_UP) == 0 || (flags & IFF_LOOPBACK) != 0 { continue }

      var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
      guard getnameinfo(
        addr,
        socklen_t(addr.pointee.sa_len),
        &host,
        socklen_t(host.count),
        nil,
        0,
        NI_NUMERICHOST
      ) == 0 else { continue }

      let ip = String(cString: host)
      let name = String(cString: iface.ifa_name)
      var prefixLength = 24
      if let maskAddr = iface.ifa_netmask {
        let sin = maskAddr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
        let mask = UInt32(bigEndian: sin.sin_addr.s_addr)
        prefixLength = mask.nonzeroBitCount
      }

      result.append([
        "name": name,
        "ip": ip,
        "prefixLength": prefixLength,
      ])
    }
    return result
  }

  // MARK: - Unprivileged ICMP ping (SOCK_DGRAM + IPPROTO_ICMP)

  private static func internetChecksum(_ data: [UInt8]) -> UInt16 {
    var sum: UInt32 = 0
    var i = 0
    while i + 1 < data.count {
      sum += (UInt32(data[i]) << 8) | UInt32(data[i + 1])
      i += 2
    }
    if i < data.count {
      sum += UInt32(data[i]) << 8
    }
    while (sum >> 16) != 0 {
      sum = (sum & 0xffff) + (sum >> 16)
    }
    return ~UInt16(sum & 0xffff)
  }

  private static func pingOne(ip: String, timeoutMs: Int, seq: UInt16) -> Bool {
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_ICMP)
    guard fd >= 0 else { return false }
    defer { close(fd) }

    var tv = timeval(
      tv_sec: timeoutMs / 1000,
      tv_usec: __darwin_suseconds_t((timeoutMs % 1000) * 1000)
    )
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

    var dest = sockaddr_in()
    dest.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    dest.sin_family = sa_family_t(AF_INET)
    guard inet_pton(AF_INET, ip, &dest.sin_addr) == 1 else { return false }

    // ICMP Echo Request (type 8, code 0)
    let ident = UInt16(truncatingIfNeeded: (getpid() ^ Int32(seq)))
    var packet: [UInt8] = [
      8, 0, 0, 0,
      UInt8(ident >> 8), UInt8(ident & 0xff),
      UInt8(seq >> 8), UInt8(seq & 0xff),
      0x53, 0x48, 0x4c, 0x54, // "SHLT"
    ]
    let csum = internetChecksum(packet)
    packet[2] = UInt8(csum >> 8)
    packet[3] = UInt8(csum & 0xff)

    let sent = withUnsafePointer(to: &dest) { ptr in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
        sendto(fd, packet, packet.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
      }
    }
    guard sent > 0 else { return false }

    // OJO: con pings en paralelo, un socket puede recibir la respuesta de OTRO
    // host. Hay que esperar hasta el timeout verificando que el origen sea
    // exactamente la IP que estamos probando; si no, se llena de falsos positivos.
    var buf = [UInt8](repeating: 0, count: 128)
    let deadline = Date().addingTimeInterval(Double(timeoutMs) / 1000.0)

    while Date() < deadline {
      var from = sockaddr_in()
      var fromLen = socklen_t(MemoryLayout<sockaddr_in>.size)
      let remaining = max(1, Int(deadline.timeIntervalSinceNow * 1000))
      var tvLeft = timeval(
        tv_sec: remaining / 1000,
        tv_usec: __darwin_suseconds_t((remaining % 1000) * 1000)
      )
      setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tvLeft, socklen_t(MemoryLayout<timeval>.size))

      let received = withUnsafeMutablePointer(to: &from) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
          recvfrom(fd, &buf, buf.count, 0, sa, &fromLen)
        }
      }
      guard received >= 8 else { return false }

      var fromStr = [CChar](repeating: 0, count: Int(NI_MAXHOST))
      inet_ntop(AF_INET, &from.sin_addr, &fromStr, socklen_t(fromStr.count))
      guard String(cString: fromStr) == ip else { continue }

      // En iOS SOCK_DGRAM ICMP devuelve el paquete IP (con header) o el payload ICMP.
      let offset = (buf[0] >> 4) == 4 ? Int(buf[0] & 0x0f) * 4 : 0
      guard received >= offset + 8 else { continue }
      if buf[offset] == 0 { return true } // Echo Reply (type 0)
    }
    return false
  }

  private static func pingAll(ips: [String], timeoutMs: Int) -> [String] {
    let group = DispatchGroup()
    let sem = DispatchSemaphore(value: 32)
    let lock = NSLock()
    var alive: [String] = []
    let queue = DispatchQueue(label: "shelter.icmp", attributes: .concurrent)

    for (idx, ip) in ips.enumerated() {
      sem.wait()
      group.enter()
      queue.async {
        defer {
          sem.signal()
          group.leave()
        }
        if pingOne(ip: ip, timeoutMs: timeoutMs, seq: UInt16(truncatingIfNeeded: idx + 1)) {
          lock.lock()
          alive.append(ip)
          lock.unlock()
        }
      }
    }
    group.wait()
    return alive
  }

  // MARK: - Host identification (Reverse DNS, mDNS PTR unicast, NetBIOS NBSTAT)

  private static func reverseDns(ip: String) -> String? {
    var addr = sockaddr_in()
    addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    addr.sin_family = sa_family_t(AF_INET)
    guard inet_pton(AF_INET, ip, &addr.sin_addr) == 1 else { return nil }

    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
    let rc = withUnsafePointer(to: &addr) { ptr in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
        getnameinfo(sa, socklen_t(MemoryLayout<sockaddr_in>.size), &host, socklen_t(host.count), nil, 0, NI_NAMEREQD)
      }
    }
    guard rc == 0 else { return nil }
    let name = String(cString: host).trimmingCharacters(in: CharacterSet(charactersIn: "."))
    return (name.isEmpty || name == ip) ? nil : name
  }

  private static func udpExchange(ip: String, port: UInt16, payload: [UInt8], timeoutMs: Int) -> [UInt8]? {
    let fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
    guard fd >= 0 else { return nil }
    defer { close(fd) }

    var tv = timeval(
      tv_sec: timeoutMs / 1000,
      tv_usec: __darwin_suseconds_t((timeoutMs % 1000) * 1000)
    )
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

    var dest = sockaddr_in()
    dest.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
    dest.sin_family = sa_family_t(AF_INET)
    dest.sin_port = port.bigEndian
    guard inet_pton(AF_INET, ip, &dest.sin_addr) == 1 else { return nil }

    let sent = withUnsafePointer(to: &dest) { ptr in
      ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
        sendto(fd, payload, payload.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
      }
    }
    guard sent > 0 else { return nil }

    var buf = [UInt8](repeating: 0, count: 1024)
    let received = recvfrom(fd, &buf, buf.count, 0, nil, nil)
    guard received > 0 else { return nil }
    return Array(buf[0..<received])
  }

  private static func readDnsName(_ data: [UInt8], offset start: Int) -> (String, Int)? {
    var labels: [String] = []
    var idx = start
    var jumped = false
    var nextOffset = start
    var hops = 0

    while idx < data.count && hops < 20 {
      let len = Int(data[idx])
      if len == 0 {
        if !jumped { nextOffset = idx + 1 }
        break
      }
      if (len & 0xc0) == 0xc0 {
        guard idx + 1 < data.count else { return nil }
        let ptr = ((len & 0x3f) << 8) | Int(data[idx + 1])
        if !jumped { nextOffset = idx + 2; jumped = true }
        idx = ptr
        hops += 1
        continue
      }
      idx += 1
      guard idx + len <= data.count else { return nil }
      if let label = String(bytes: data[idx..<(idx + len)], encoding: .utf8) {
        labels.append(label)
      }
      idx += len
    }
    return (labels.joined(separator: "."), nextOffset)
  }

  private static func queryMdnsPtr(ip: String, timeoutMs: Int) -> String? {
    let parts = ip.split(separator: ".")
    guard parts.count == 4 else { return nil }
    let arpa = "\(parts[3]).\(parts[2]).\(parts[1]).\(parts[0]).in-addr.arpa"

    var packet: [UInt8] = [
      0x00, 0x00, // ID
      0x00, 0x00, // Flags
      0x00, 0x01, // QDCOUNT = 1
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]
    for label in arpa.split(separator: ".") {
      let bytes = Array(label.utf8)
      packet.append(UInt8(bytes.count))
      packet.append(contentsOf: bytes)
    }
    packet.append(0x00)
    packet.append(contentsOf: [0x00, 0x0c]) // QTYPE = PTR
    packet.append(contentsOf: [0x80, 0x01]) // QCLASS = IN + QU (unicast response)

    guard let resp = udpExchange(ip: ip, port: 5353, payload: packet, timeoutMs: timeoutMs),
          resp.count > 12 else { return nil }

    let qdcount = (Int(resp[4]) << 8) | Int(resp[5])
    let ancount = (Int(resp[6]) << 8) | Int(resp[7])
    guard ancount > 0 else { return nil }

    var idx = 12
    for _ in 0..<qdcount {
      guard let (_, next) = readDnsName(resp, offset: idx) else { return nil }
      idx = next + 4
    }
    for _ in 0..<ancount {
      guard let (_, next) = readDnsName(resp, offset: idx), next + 10 <= resp.count else { break }
      let rtype = (Int(resp[next]) << 8) | Int(resp[next + 1])
      let rdlen = (Int(resp[next + 8]) << 8) | Int(resp[next + 9])
      let rdataStart = next + 10
      if rtype == 12, let (name, _) = readDnsName(resp, offset: rdataStart) {
        return name.hasSuffix(".local") ? String(name.dropLast(6)) : name
      }
      idx = rdataStart + rdlen
    }
    return nil
  }

  private static func queryNetbios(ip: String, timeoutMs: Int) -> (name: String?, mac: String?) {
    // NBSTAT wildcard query (*)
    var packet: [UInt8] = [
      0x13, 0x37, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x20, 0x43, 0x4b,
    ]
    packet.append(contentsOf: [UInt8](repeating: 0x41, count: 30))
    packet.append(contentsOf: [0x00, 0x00, 0x21, 0x00, 0x01])

    guard let resp = udpExchange(ip: ip, port: 137, payload: packet, timeoutMs: timeoutMs),
          resp.count > 57 else { return (nil, nil) }

    let numNames = Int(resp[56])
    var pos = 57
    var bestName: String?
    for _ in 0..<numNames {
      guard pos + 18 <= resp.count else { break }
      let rawName = String(bytes: resp[pos..<(pos + 15)], encoding: .ascii)?
        .trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
      let suffix = resp[pos + 15]
      let flags = (Int(resp[pos + 16]) << 8) | Int(resp[pos + 17])
      let isGroup = (flags & 0x8000) != 0
      if !isGroup && (suffix == 0x00 || suffix == 0x20) && !rawName.isEmpty && bestName == nil {
        bestName = rawName
      }
      pos += 18
    }

    var mac: String?
    if pos + 6 <= resp.count {
      let bytes = resp[pos..<(pos + 6)]
      if !bytes.allSatisfy({ $0 == 0 }) {
        mac = bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
      }
    }
    return (bestName, mac)
  }

  private static func identifyAll(ips: [String], timeoutMs: Int) -> [String: [String: Any]] {
    let group = DispatchGroup()
    let sem = DispatchSemaphore(value: 16)
    let lock = NSLock()
    var result: [String: [String: Any]] = [:]
    let queue = DispatchQueue(label: "shelter.identify", attributes: .concurrent)

    for ip in ips {
      sem.wait()
      group.enter()
      queue.async {
        defer {
          sem.signal()
          group.leave()
        }
        let mdns = queryMdnsPtr(ip: ip, timeoutMs: timeoutMs)
        let nb = queryNetbios(ip: ip, timeoutMs: timeoutMs)
        let dns = mdns == nil && nb.name == nil ? reverseDns(ip: ip) : nil
        let hostname = mdns ?? nb.name ?? dns

        var entry: [String: Any] = [:]
        if let hostname { entry["hostname"] = hostname }
        if let dns { entry["dnsName"] = dns }
        if let mdns { entry["mdnsName"] = mdns }
        if let nbName = nb.name { entry["netbiosName"] = nbName }
        if let mac = nb.mac { entry["mac"] = mac }

        if !entry.isEmpty {
          lock.lock()
          result[ip] = entry
          lock.unlock()
        }
      }
    }
    group.wait()
    return result
  }
}
