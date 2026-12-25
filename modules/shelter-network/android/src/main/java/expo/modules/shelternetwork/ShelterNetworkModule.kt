package expo.modules.shelternetwork

import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.io.File
import java.net.ConnectException
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.net.URL
import java.util.concurrent.Callable
import java.util.concurrent.Executors

class ShelterNetworkModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("ShelterNetwork")

    // Devuelve todas las interfaces IPv4 activas (wlan, ap0 del hotspot, datos móviles, etc.)
    AsyncFunction("getIpv4Interfaces") {
      val result = mutableListOf<Map<String, Any?>>()
      val interfaces = NetworkInterface.getNetworkInterfaces()?.toList() ?: emptyList()

      for (iface in interfaces) {
        if (!iface.isUp || iface.isLoopback) continue

        for (addr in iface.interfaceAddresses) {
          val inet = addr.address
          if (inet is Inet4Address && !inet.isLoopbackAddress) {
            val hostAddress = inet.hostAddress ?: continue
            result.add(
              mapOf(
                "name" to iface.name,
                "ip" to hostAddress,
                "prefixLength" to addr.networkPrefixLength.toInt(),
              )
            )
          }
        }
      }

      result
    }

    // Devuelve los vecinos de la tabla ARP (clientes realmente conectados en la red local)
    AsyncFunction("getArpNeighbors") {
      val neighbors = parseProcNetArp()
      if (neighbors.isNotEmpty()) neighbors else parseIpNeigh()
    }

    // Ping ICMP en paralelo; devuelve las IPs que respondieron
    AsyncFunction("pingHosts") { ips: List<String>, timeoutMs: Int ->
      val pool = Executors.newFixedThreadPool(128)
      try {
        val futures = ips.map { ip ->
          pool.submit(Callable<String?> {
            try {
              if (InetAddress.getByName(ip).isReachable(timeoutMs)) ip else null
            } catch (_: Exception) {
              null
            }
          })
        }
        futures.mapNotNull { it.get() }
      } finally {
        pool.shutdownNow()
      }
    }

    // Sondea ip x puerto por TCP. Devuelve, por IP que respondió, sus puertos abiertos
    // (lista vacía = el host rechazó la conexión, o sea que existe).
    // react-native-tcp-socket usa solo 2 hilos en Android y no sirve para escanear.
    AsyncFunction("probeTcpPorts") { ips: List<String>, ports: List<Int>, timeoutMs: Int ->
      val pool = Executors.newFixedThreadPool(256)
      try {
        val futures = ips.flatMap { ip ->
          ports.map { port ->
            Triple(ip, port, pool.submit(Callable { probeTcp(ip, port, timeoutMs) }))
          }
        }
        val result = mutableMapOf<String, MutableList<Int>>()
        for ((ip, port, future) in futures) {
          val open = future.get() ?: continue
          val openPorts = result.getOrPut(ip) { mutableListOf() }
          if (open) openPorts.add(port)
        }
        result
      } finally {
        pool.shutdownNow()
      }
    }

    // Lee la primera línea que el servicio manda al conectar (FTP, SSH, etc.)
    AsyncFunction("readTcpBanner") { ip: String, port: Int, timeoutMs: Int ->
      try {
        Socket().use { socket ->
          socket.connect(InetSocketAddress(ip, port), timeoutMs)
          socket.soTimeout = timeoutMs
          val buf = ByteArray(512)
          var len = 0
          while (len < buf.size) {
            val n = socket.getInputStream().read(buf, len, buf.size - len)
            if (n <= 0) break
            len += n
            if (buf.take(len).contains('\n'.code.toByte())) break
          }
          String(buf, 0, len, Charsets.ISO_8859_1)
        }
      } catch (_: Exception) {
        null
      }
    }

    // Identifica cada IP usando Reverse DNS, mDNS (5353), NetBIOS (137) y SSDP/UPnP (1900)
    AsyncFunction("identifyHosts") { ips: List<String>, timeoutMs: Int ->
      if (ips.isEmpty()) return@AsyncFunction emptyMap<String, Map<String, Any?>>()

      val ssdpMap = discoverSsdp(timeoutMs.coerceIn(600, 1500))
      val pool = Executors.newFixedThreadPool(16)
      try {
        val futures = ips.associateWith { ip ->
          pool.submit(Callable<Map<String, Any?>> {
            val dnsName = queryReverseDns(ip)
            val mdnsName = queryMdnsPtr(ip, timeoutMs.coerceIn(400, 1000))
            val mdnsTxt = if (mdnsName != null) {
              queryMdnsDeviceInfo(ip, mdnsName, timeoutMs.coerceIn(400, 1000))
            } else {
              emptyMap()
            }
            val netbios = queryNetbiosName(ip, timeoutMs.coerceIn(400, 1000))
            val ssdp = ssdpMap[ip]

            mapOf(
              "hostname" to (mdnsName ?: dnsName ?: netbios?.first),
              "dnsName" to dnsName,
              "mdnsName" to mdnsName,
              "mdnsModel" to (mdnsTxt["model"] ?: mdnsTxt["ty"] ?: mdnsTxt["md"]),
              "osVersion" to (mdnsTxt["osvers"] ?: mdnsTxt["osxvers"]),
              "netbiosName" to netbios?.first,
              "mac" to netbios?.second,
              "ssdpName" to ssdp?.get("friendlyName"),
              "ssdpManufacturer" to ssdp?.get("manufacturer"),
              "ssdpModel" to ssdp?.get("modelName"),
              "ssdpServer" to ssdp?.get("server"),
            )
          })
        }
        futures.mapValues { (_, future) ->
          try {
            future.get()
          } catch (_: Exception) {
            emptyMap<String, Any?>()
          }
        }
      } finally {
        pool.shutdownNow()
      }
    }
  }

  // true = abierto, false = rechazado (host vivo), null = sin respuesta
  private fun probeTcp(ip: String, port: Int, timeoutMs: Int): Boolean? {
    return try {
      Socket().use { it.connect(InetSocketAddress(ip, port), timeoutMs) }
      true
    } catch (e: ConnectException) {
      if (e.message?.contains("ECONNREFUSED") == true) false else null
    } catch (_: Exception) {
      null
    }
  }

  private fun queryReverseDns(ip: String): String? {
    return try {
      val host = InetAddress.getByName(ip).canonicalHostName
      if (host.isNullOrBlank() || host == ip) null else host.removeSuffix(".")
    } catch (_: Exception) {
      null
    }
  }

  // Envía consulta unicast mDNS PTR para <d>.<c>.<b>.<a>.in-addr.arpa al puerto 5353
  private fun queryMdnsPtr(ip: String, timeoutMs: Int): String? {
    val parts = ip.split(".")
    if (parts.size != 4) return null
    val labels = listOf(parts[3], parts[2], parts[1], parts[0], "in-addr", "arpa")

    val query = mutableListOf<Byte>(
      0x00, 0x00, // Transaction ID
      0x00, 0x00, // Flags (standard query)
      0x00, 0x01, // Questions: 1
      0x00, 0x00, // Answer RRs
      0x00, 0x00, // Authority RRs
      0x00, 0x00, // Additional RRs
    )
    for (label in labels) {
      val bytes = label.toByteArray(Charsets.US_ASCII)
      query.add(bytes.size.toByte())
      bytes.forEach { query.add(it) }
    }
    query.add(0x00) // End of QNAME
    query.add(0x00); query.add(0x0c) // QTYPE = PTR (12)
    query.add(0x00); query.add(0x01) // QCLASS = IN (1)

    return try {
      DatagramSocket().use { socket ->
        socket.soTimeout = timeoutMs
        val packet = DatagramPacket(
          query.toByteArray(),
          query.size,
          InetAddress.getByName(ip),
          5353
        )
        socket.send(packet)

        val buf = ByteArray(1024)
        val resp = DatagramPacket(buf, buf.size)
        socket.receive(resp)
        parseDnsPtrAnswer(buf, resp.length)
      }
    } catch (_: Exception) {
      null
    }
  }

  private fun parseDnsPtrAnswer(buf: ByteArray, len: Int): String? {
    if (len < 12) return null
    val qdCount = ((buf[4].toInt() and 0xff) shl 8) or (buf[5].toInt() and 0xff)
    val anCount = ((buf[6].toInt() and 0xff) shl 8) or (buf[7].toInt() and 0xff)
    if (anCount == 0) return null

    var offset = 12
    // Saltar preguntas
    repeat(qdCount) {
      offset = skipDnsName(buf, offset, len)
      offset += 4 // QTYPE + QCLASS
    }
    // Leer primera respuesta PTR
    repeat(anCount) {
      if (offset >= len) return null
      offset = skipDnsName(buf, offset, len)
      if (offset + 10 > len) return null
      val type = ((buf[offset].toInt() and 0xff) shl 8) or (buf[offset + 1].toInt() and 0xff)
      val rdLen = ((buf[offset + 8].toInt() and 0xff) shl 8) or (buf[offset + 9].toInt() and 0xff)
      offset += 10
      if (type == 12 && offset + rdLen <= len) {
        val name = readDnsName(buf, offset, len)
        if (!name.isNullOrBlank()) return name.removeSuffix(".local").removeSuffix(".")
      }
      offset += rdLen
    }
    return null
  }

  private fun skipDnsName(buf: ByteArray, start: Int, len: Int): Int {
    var i = start
    while (i < len) {
      val b = buf[i].toInt() and 0xff
      if (b == 0) return i + 1
      if ((b and 0xc0) == 0xc0) return i + 2
      i += b + 1
    }
    return len
  }

  private fun readDnsName(buf: ByteArray, start: Int, len: Int, depth: Int = 0): String? {
    if (depth > 8) return null
    val parts = mutableListOf<String>()
    var i = start
    while (i < len) {
      val b = buf[i].toInt() and 0xff
      if (b == 0) break
      if ((b and 0xc0) == 0xc0) {
        if (i + 1 >= len) break
        val ptr = ((b and 0x3f) shl 8) or (buf[i + 1].toInt() and 0xff)
        val rest = readDnsName(buf, ptr, len, depth + 1)
        if (!rest.isNullOrBlank()) parts.add(rest)
        break
      }
      if (i + 1 + b > len) break
      parts.add(String(buf, i + 1, b, Charsets.UTF_8))
      i += b + 1
    }
    return if (parts.isEmpty()) null else parts.joinToString(".")
  }

  // Consulta unicast mDNS TXT para <host>._device-info._tcp.local (expone model=MacBookPro18,1, osxvers=...)
  private fun queryMdnsDeviceInfo(ip: String, mdnsName: String, timeoutMs: Int): Map<String, String> {
    val cleanName = mdnsName.removeSuffix(".local").removeSuffix(".")
    val labels = listOf(cleanName, "_device-info", "_tcp", "local")
    val query = mutableListOf<Byte>(
      0x00, 0x00,
      0x00, 0x00,
      0x00, 0x01,
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    )
    for (label in labels) {
      val bytes = label.toByteArray(Charsets.UTF_8)
      query.add(bytes.size.toByte())
      bytes.forEach { query.add(it) }
    }
    query.add(0x00)
    query.add(0x00); query.add(0x10) // QTYPE = TXT (16)
    query.add(0x00); query.add(0x01) // QCLASS = IN (1)

    return try {
      DatagramSocket().use { socket ->
        socket.soTimeout = timeoutMs
        socket.send(DatagramPacket(query.toByteArray(), query.size, InetAddress.getByName(ip), 5353))
        val buf = ByteArray(1024)
        val resp = DatagramPacket(buf, buf.size)
        socket.receive(resp)
        parseDnsTxtAnswer(buf, resp.length)
      }
    } catch (_: Exception) {
      emptyMap()
    }
  }

  private fun parseDnsTxtAnswer(buf: ByteArray, len: Int): Map<String, String> {
    val out = mutableMapOf<String, String>()
    if (len < 12) return out
    val qdCount = ((buf[4].toInt() and 0xff) shl 8) or (buf[5].toInt() and 0xff)
    val anCount = ((buf[6].toInt() and 0xff) shl 8) or (buf[7].toInt() and 0xff)
    if (anCount == 0) return out

    var offset = 12
    repeat(qdCount) {
      offset = skipDnsName(buf, offset, len)
      offset += 4
    }
    repeat(anCount) {
      if (offset >= len) return out
      offset = skipDnsName(buf, offset, len)
      if (offset + 10 > len) return out
      val type = ((buf[offset].toInt() and 0xff) shl 8) or (buf[offset + 1].toInt() and 0xff)
      val rdLen = ((buf[offset + 8].toInt() and 0xff) shl 8) or (buf[offset + 9].toInt() and 0xff)
      offset += 10
      if (type == 16 && offset + rdLen <= len) {
        var i = offset
        val end = offset + rdLen
        while (i < end) {
          val txtLen = buf[i].toInt() and 0xff
          i++
          if (txtLen > 0 && i + txtLen <= end) {
            val kv = String(buf, i, txtLen, Charsets.UTF_8)
            val eq = kv.indexOf('=')
            if (eq > 0) {
              out[kv.substring(0, eq).lowercase()] = kv.substring(eq + 1).trim()
            }
          }
          i += txtLen
        }
      }
      offset += rdLen
    }
    return out
  }

  // Envía NBSTAT (UDP 137) y devuelve Pair(nombreNetBIOS, mac)
  private fun queryNetbiosName(ip: String, timeoutMs: Int): Pair<String?, String?>? {
    val request = byteArrayOf(
      0xab.toByte(), 0xcd.toByte(), // Transaction ID
      0x00, 0x00, // Flags
      0x00, 0x01, // Questions: 1
      0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
      0x20, // Length 32
      // CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA ("*" encoded)
      0x43, 0x4b,
      0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
      0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
      0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41, 0x41,
      0x00,
      0x00, 0x21, // Type: NBSTAT
      0x00, 0x01, // Class: IN
    )
    return try {
      DatagramSocket().use { socket ->
        socket.soTimeout = timeoutMs
        socket.send(DatagramPacket(request, request.size, InetAddress.getByName(ip), 137))
        val buf = ByteArray(1024)
        val resp = DatagramPacket(buf, buf.size)
        socket.receive(resp)
        if (resp.length < 57) return null

        val numNames = buf[56].toInt() and 0xff
        var bestName: String? = null
        var offset = 57
        for (i in 0 until numNames) {
          if (offset + 18 > resp.length) break
          val rawName = String(buf, offset, 15, Charsets.US_ASCII).trim()
          val suffix = buf[offset + 15].toInt() and 0xff
          val flags = ((buf[offset + 16].toInt() and 0xff) shl 8) or (buf[offset + 17].toInt() and 0xff)
          val isGroup = (flags and 0x8000) != 0
          if (!isGroup && suffix == 0x00 && rawName.isNotEmpty() && bestName == null) {
            bestName = rawName
          }
          offset += 18
        }
        var mac: String? = null
        if (offset + 6 <= resp.length) {
          val m = (0 until 6).joinToString(":") {
            "%02x".format(buf[offset + it].toInt() and 0xff)
          }
          if (m != "00:00:00:00:00:00") mac = m
        }
        if (bestName == null && mac == null) null else Pair(bestName, mac)
      }
    } catch (_: Exception) {
      null
    }
  }

  // Envía SSDP M-SEARCH (UPnP) y recolecta info por IP
  private fun discoverSsdp(timeoutMs: Int): Map<String, Map<String, String>> {
    val result = mutableMapOf<String, MutableMap<String, String>>()
    val msg = (
      "M-SEARCH * HTTP/1.1\r\n" +
        "HOST: 239.255.255.250:1900\r\n" +
        "MAN: \"ssdp:discover\"\r\n" +
        "MX: 1\r\n" +
        "ST: ssdp:all\r\n\r\n"
      ).toByteArray(Charsets.US_ASCII)

    try {
      DatagramSocket().use { socket ->
        socket.soTimeout = 300
        socket.send(DatagramPacket(msg, msg.size, InetAddress.getByName("239.255.255.250"), 1900))

        val deadline = System.currentTimeMillis() + timeoutMs
        val buf = ByteArray(2048)
        while (System.currentTimeMillis() < deadline) {
          try {
            val packet = DatagramPacket(buf, buf.size)
            socket.receive(packet)
            val ip = packet.address?.hostAddress ?: continue
            val text = String(buf, 0, packet.length, Charsets.UTF_8)
            val entry = result.getOrPut(ip) { mutableMapOf() }

            Regex("(?im)^SERVER:\\s*(.+)$").find(text)?.groupValues?.get(1)?.trim()?.let {
              entry.putIfAbsent("server", it)
            }
            val location = Regex("(?im)^LOCATION:\\s*(.+)$").find(text)?.groupValues?.get(1)?.trim()
            if (location != null && !entry.containsKey("location")) {
              entry["location"] = location
            }
          } catch (_: Exception) {
            // timeout de lectura individual
          }
        }
      }
    } catch (_: Exception) {
      return result
    }

    // Leer XML de descripción UPnP para obtener friendlyName / manufacturer / modelName
    for ((_, entry) in result) {
      val loc = entry["location"] ?: continue
      try {
        val conn = URL(loc).openConnection() as HttpURLConnection
        conn.connectTimeout = 500
        conn.readTimeout = 500
        val xml = conn.inputStream.bufferedReader().use { it.readText().take(8192) }
        conn.disconnect()

        Regex("<friendlyName>([^<]+)</friendlyName>", RegexOption.IGNORE_CASE)
          .find(xml)?.groupValues?.get(1)?.trim()?.let { entry["friendlyName"] = it }
        Regex("<manufacturer>([^<]+)</manufacturer>", RegexOption.IGNORE_CASE)
          .find(xml)?.groupValues?.get(1)?.trim()?.let { entry["manufacturer"] = it }
        Regex("<modelName>([^<]+)</modelName>", RegexOption.IGNORE_CASE)
          .find(xml)?.groupValues?.get(1)?.trim()?.let { entry["modelName"] = it }
      } catch (_: Exception) {
        // ignorar fallos al leer XML
      }
    }

    return result
  }

  private fun isUsableNeighbor(ip: String, mac: String, flags: String?): Boolean {
    if (ip.isBlank() || mac.isBlank()) return false
    if (mac == "00:00:00:00:00:00") return false
    if (flags != null && flags == "0x0") return false
    return true
  }

  // Formato: IP address  HW type  Flags  HW address  Mask  Device
  private fun parseProcNetArp(): List<Map<String, Any?>> {
    val out = mutableListOf<Map<String, Any?>>()
    try {
      val file = File("/proc/net/arp")
      if (!file.exists() || !file.canRead()) return out

      file.readLines().drop(1).forEach { line ->
        val cols = line.trim().split(Regex("\\s+"))
        if (cols.size >= 6) {
          val ip = cols[0]
          val flags = cols[2]
          val mac = cols[3]
          val device = cols[5]
          if (isUsableNeighbor(ip, mac, flags)) {
            out.add(mapOf("ip" to ip, "mac" to mac, "device" to device))
          }
        }
      }
    } catch (_: Exception) {
      // Android puede bloquear el acceso a /proc/net/arp; se usa el fallback
    }
    return out
  }

  // Fallback: "10.0.0.5 dev ap0 lladdr aa:bb:cc:dd:ee:ff REACHABLE"
  private fun parseIpNeigh(): List<Map<String, Any?>> {
    val out = mutableListOf<Map<String, Any?>>()
    try {
      val process = Runtime.getRuntime().exec(arrayOf("ip", "neigh"))
      val lines = process.inputStream.bufferedReader().readLines()
      process.waitFor()

      for (line in lines) {
        val cols = line.trim().split(Regex("\\s+"))
        val ip = cols.getOrNull(0) ?: continue
        val devIdx = cols.indexOf("dev")
        val lladdrIdx = cols.indexOf("lladdr")
        if (devIdx < 0 || lladdrIdx < 0) continue
        val device = cols.getOrNull(devIdx + 1) ?: continue
        val mac = cols.getOrNull(lladdrIdx + 1) ?: continue
        val state = cols.lastOrNull()
        if (state == "FAILED" || state == "INCOMPLETE") continue
        if (isUsableNeighbor(ip, mac, null)) {
          out.add(mapOf("ip" to ip, "mac" to mac, "device" to device))
        }
      }
    } catch (_: Exception) {
      // Sin fallback disponible
    }
    return out
  }
}
