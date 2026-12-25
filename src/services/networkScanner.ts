import * as Network from 'expo-network';
import TcpSocket from 'react-native-tcp-socket';

import {
  ArpNeighbor,
  getArpNeighbors,
  getIpv4Interfaces,
  hasNativeTcp,
  HostIdentity,
  identifyHosts,
  Ipv4Interface,
  pingHosts,
  probeTcpPorts,
  readTcpBanner,
} from '../../modules/shelter-network/src/ShelterNetworkModule';
import { DeviceCategory, DiscoveredDevice } from '@/types/network';

/**
 * Puertos TCP sondeados para detectar hosts vivos.
 * Cualquier respuesta (puerto abierto o conexión rechazada con RST) indica que el host existe.
 */
const PROBE_PORTS = [21, 22, 23, 53, 80, 443, 445, 631, 8008, 8080, 9100, 62078];

/** Puertos donde podemos leer un banner HTTP para identificar el dispositivo. */
const HTTP_PORTS = [80, 8080, 631];

/** Puertos TCP que envían un banner de saludo al conectar (sin enviar nada). */
const BANNER_PORTS = [21, 22];

interface FingerprintRule {
  pattern: RegExp;
  vendor: string;
  category: DeviceCategory;
  defaultQuery: string;
}

const FINGERPRINT_RULES: FingerprintRule[] = [
  { pattern: /tp-?link|archer|wr\d{3}/i, vendor: 'TP-Link', category: 'router', defaultQuery: 'tp-link' },
  { pattern: /mikrotik|routeros/i, vendor: 'MikroTik', category: 'router', defaultQuery: 'routeros' },
  { pattern: /ubiquiti|unifi|edgeos|airmax/i, vendor: 'Ubiquiti', category: 'router', defaultQuery: 'unifi' },
  { pattern: /netgear|nighthawk|orbi/i, vendor: 'Netgear', category: 'router', defaultQuery: 'netgear' },
  { pattern: /asus|asuswrt/i, vendor: 'ASUS', category: 'router', defaultQuery: 'asuswrt' },
  { pattern: /linksys/i, vendor: 'Linksys', category: 'router', defaultQuery: 'linksys' },
  { pattern: /d-?link|dir-\d+/i, vendor: 'D-Link', category: 'router', defaultQuery: 'd-link' },
  { pattern: /cisco/i, vendor: 'Cisco', category: 'router', defaultQuery: 'cisco' },
  { pattern: /huawei|hg8\d+/i, vendor: 'Huawei', category: 'router', defaultQuery: 'huawei' },
  { pattern: /zte|f6\d+/i, vendor: 'ZTE', category: 'router', defaultQuery: 'zte' },
  { pattern: /openwrt|luci/i, vendor: 'OpenWrt', category: 'router', defaultQuery: 'openwrt' },
  { pattern: /hp|hewlett|laserjet|officejet|deskjet|chai/i, vendor: 'HP', category: 'printer', defaultQuery: 'hp laserjet' },
  { pattern: /epson/i, vendor: 'Epson', category: 'printer', defaultQuery: 'epson' },
  { pattern: /brother/i, vendor: 'Brother', category: 'printer', defaultQuery: 'brother' },
  { pattern: /canon|pixma|imagerunner/i, vendor: 'Canon', category: 'printer', defaultQuery: 'canon' },
  { pattern: /xerox/i, vendor: 'Xerox', category: 'printer', defaultQuery: 'xerox' },
  { pattern: /ricoh/i, vendor: 'Ricoh', category: 'printer', defaultQuery: 'ricoh' },
  { pattern: /synology|diskstation/i, vendor: 'Synology', category: 'nas', defaultQuery: 'diskstation_manager' },
  { pattern: /qnap/i, vendor: 'QNAP', category: 'nas', defaultQuery: 'qnap' },
  { pattern: /hikvision/i, vendor: 'Hikvision', category: 'camera', defaultQuery: 'hikvision' },
  { pattern: /dahua/i, vendor: 'Dahua', category: 'camera', defaultQuery: 'dahua' },
  { pattern: /axis/i, vendor: 'Axis', category: 'camera', defaultQuery: 'axis' },
  { pattern: /nginx/i, vendor: 'nginx', category: 'server', defaultQuery: 'nginx' },
  { pattern: /apache/i, vendor: 'Apache', category: 'server', defaultQuery: 'http_server' },
  { pattern: /lighttpd/i, vendor: 'lighttpd', category: 'server', defaultQuery: 'lighttpd' },
];

export interface LocalNetworkInfo {
  /** IPs locales del teléfono (se excluyen del escaneo). */
  localIps: string[];
  /** Subredes /24 privadas a escanear, ej. "10.194.26". */
  subnets: string[];
}

/** Subredes privadas /24 más comunes (routers, VLANs, repetidores, IoT). */
export const COMMON_PRIVATE_SUBNETS = [
  '192.168.0',
  '192.168.1',
  '192.168.2',
  '192.168.10',
  '192.168.100',
  '10.0.0',
  '10.0.1',
  '172.16.0',
];

/**
 * Normaliza una subred ingresada por el usuario ("192.168.10", "192.168.10.0/24", "192.168.10.1")
 * a formato "a.b.c" si es una red privada RFC1918 válida.
 */
export function parsePrivateSubnet(raw: string): string | null {
  const cleaned = raw.trim().replace(/\/\d+$/, '');
  const parts = cleaned.split('.');
  if (parts.length !== 3 && parts.length !== 4) return null;
  const nums = parts.slice(0, 3).map((p) => Number(p));
  if (nums.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
  const prefix = nums.join('.');
  return isPrivateIpv4(`${prefix}.1`) ? prefix : null;
}

/**
 * Sondea rápido (.1 y .254) en otras subredes privadas comunes para descubrir
 * redes alcanzables (por ejemplo un router aguas arriba o una VLAN) sin perder
 * tiempo escaneando subredes muertas.
 */
export async function discoverReachableExtraSubnets(
  alreadyKnown: string[],
  timeoutMs = 700
): Promise<string[]> {
  const candidates = COMMON_PRIVATE_SUBNETS.filter((s) => !alreadyKnown.includes(s));
  if (candidates.length === 0) return [];

  const probeIps = candidates.flatMap((s) => [`${s}.1`, `${s}.254`]);
  const pingAlive = new Set(await pingHosts(probeIps, timeoutMs));

  const tcpAlive = new Set(
    Object.keys(
      await probePorts(
        probeIps.filter((ip) => !pingAlive.has(ip)),
        [80, 443],
        timeoutMs
      )
    )
  );

  return candidates.filter(
    (s) =>
      pingAlive.has(`${s}.1`) ||
      pingAlive.has(`${s}.254`) ||
      tcpAlive.has(`${s}.1`) ||
      tcpAlive.has(`${s}.254`)
  );
}

function ipToNumber(ip: string): number {
  return ip.split('.').reduce((acc, octet) => (acc << 8) + Number(octet), 0) >>> 0;
}

function isPrivateIpv4(ip: string): boolean {
  const n = ipToNumber(ip);
  const inRange = (base: string, bits: number) => {
    const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
    return (n & mask) === (ipToNumber(base) & mask);
  };
  // 10/8, 172.16/12, 192.168/16. Excluye 100.64/10 (CGNAT de datos móviles).
  return inRange('10.0.0.0', 8) || inRange('172.16.0.0', 12) || inRange('192.168.0.0', 16);
}

function ipInSubnet(ip: string, subnet: string): boolean {
  return ip.startsWith(`${subnet}.`);
}

/**
 * Obtiene las redes privadas activas del teléfono, incluyendo la del hotspot (ap0/wlan).
 * Usa el módulo nativo; si no está disponible, cae a expo-network.
 */
export async function getLocalNetworkInfo(): Promise<LocalNetworkInfo> {
  const interfaces: Ipv4Interface[] = await getIpv4Interfaces();
  const privateIfaces = interfaces.filter((i) => isPrivateIpv4(i.ip));

  let localIps = interfaces.map((i) => i.ip);
  let subnets = Array.from(
    new Set(privateIfaces.map((i) => i.ip.split('.').slice(0, 3).join('.')))
  );

  if (subnets.length === 0) {
    try {
      const ip = await Network.getIpAddressAsync();
      if (ip && /^\d{1,3}(\.\d{1,3}){3}$/.test(ip) && ip !== '0.0.0.0') {
        localIps = [ip];
        if (isPrivateIpv4(ip)) {
          subnets = [ip.split('.').slice(0, 3).join('.')];
        }
      }
    } catch {
      // sin fallback
    }
  }

  if (subnets.length === 0) {
    subnets = ['192.168.1'];
  }

  return { localIps, subnets };
}

function extractTitle(html: string): string | null {
  const match = html.match(/<title[^>]*>([^<]{1,120})<\/title>/i);
  if (!match) return null;
  const cleaned = match[1].replace(/\s+/g, ' ').trim();
  return cleaned || null;
}

function extractRealm(authHeader: string | null): string | null {
  if (!authHeader) return null;
  const match = authHeader.match(/realm="([^"]+)"/i);
  return match ? match[1].trim() : null;
}

type FingerprintFields = Pick<
  DiscoveredDevice,
  'category' | 'name' | 'vendor' | 'model' | 'searchQuery' | 'cpeVendor' | 'cpeProduct'
>;

function fingerprintDevice(
  ip: string,
  port: number,
  serverHeader: string | null,
  realm: string | null,
  title: string | null
): FingerprintFields {
  const combined = [title, realm, serverHeader].filter(Boolean).join(' ');

  for (const rule of FINGERPRINT_RULES) {
    if (rule.pattern.test(combined)) {
      const model = title || realm || serverHeader || null;
      const searchQuery =
        title && title.length <= 48 && !/login|index|welcome|home|404|error/i.test(title)
          ? title
          : rule.defaultQuery;

      return {
        category: rule.category,
        name: model ? `${rule.vendor} · ${model}` : `${rule.vendor} (${ip})`,
        vendor: rule.vendor,
        model,
        searchQuery,
      };
    }
  }

  if (port === 631) {
    return {
      category: 'printer',
      name: title || `Impresora de red (${ip})`,
      vendor: null,
      model: title,
      searchQuery: title || 'cups',
    };
  }

  const isLikelyGateway = ip.endsWith('.1') || ip.endsWith('.254');
  if (isLikelyGateway) {
    return {
      category: 'router',
      name: title || realm || `Router / Gateway (${ip})`,
      vendor: null,
      model: title || realm || serverHeader,
      searchQuery: title || realm || serverHeader || null,
    };
  }

  const fallbackLabel = title || realm || serverHeader;
  return {
    category: 'unknown',
    name: fallbackLabel || `Dispositivo (${ip})`,
    vendor: null,
    model: fallbackLabel,
    searchQuery: fallbackLabel,
  };
}

/**
 * Identifica el dispositivo usando Reverse DNS, mDNS, NetBIOS y SSDP/UPnP.
 */
function fingerprintFromIdentity(
  ip: string,
  identity: HostIdentity | undefined
): FingerprintFields | null {
  if (!identity) return null;

  const {
    hostname,
    mdnsModel,
    ssdpName,
    ssdpManufacturer,
    ssdpModel,
    ssdpServer,
  } = identity;

  const detectedModel = mdnsModel || ssdpModel || null;
  const combined = [ssdpManufacturer, detectedModel, ssdpName, hostname, ssdpServer]
    .filter(Boolean)
    .join(' ');

  if (!combined) return null;

  for (const rule of FINGERPRINT_RULES) {
    if (rule.pattern.test(combined)) {
      const label = ssdpModel || ssdpName || hostname || rule.vendor;
      return {
        category: rule.category,
        name: label.toLowerCase().includes(rule.vendor.toLowerCase())
          ? label
          : `${rule.vendor} · ${label}`,
        vendor: rule.vendor,
        model: ssdpModel || hostname || null,
        searchQuery: ssdpModel || rule.defaultQuery,
      };
    }
  }

  // Dispositivos de consumo comunes (Mac, iPhone, Samsung, Android, Windows, Chromecast)
  if (/macbook|imac|mac-?mini|mac-?studio|mac-?pro/i.test(combined)) {
    return {
      category: 'unknown',
      name: hostname || ssdpName || `Mac (${ip})`,
      vendor: 'Apple',
      model: detectedModel || hostname || 'macOS',
      searchQuery: null,
      cpeVendor: 'apple',
      cpeProduct: 'macos',
    };
  }
  if (/iphone|ipad|apple-?tv/i.test(combined)) {
    return {
      category: 'unknown',
      name: hostname || ssdpName || `Apple (${ip})`,
      vendor: 'Apple',
      model: hostname || ssdpModel || 'iOS',
      searchQuery: 'iphone_os',
    };
  }
  if (/galaxy|samsung/i.test(combined)) {
    return {
      category: 'unknown',
      name: hostname || ssdpName || `Samsung (${ip})`,
      vendor: 'Samsung',
      model: ssdpModel || hostname || null,
      searchQuery: ssdpModel || 'samsung android',
    };
  }
  if (/pixel|android|moto|xiaomi|redmi|poco|oneplus/i.test(combined)) {
    return {
      category: 'unknown',
      name: hostname || ssdpName || `Android (${ip})`,
      vendor: ssdpManufacturer || null,
      model: ssdpModel || hostname || null,
      searchQuery: ssdpModel || 'android',
    };
  }
  if (/desktop-|laptop-|win-|windows/i.test(combined)) {
    return {
      category: 'unknown',
      name: hostname || ssdpName || `Windows PC (${ip})`,
      vendor: 'Microsoft',
      model: hostname || ssdpModel || 'Windows',
      searchQuery: 'windows_11',
    };
  }

  const displayName =
    ssdpName ||
    (ssdpManufacturer && ssdpModel ? `${ssdpManufacturer} ${ssdpModel}` : null) ||
    ssdpModel ||
    hostname ||
    ssdpServer ||
    null;

  if (!displayName) return null;

  return {
    category: 'unknown',
    name: displayName,
    vendor: ssdpManufacturer || null,
    model: ssdpModel || hostname || null,
    searchQuery: ssdpModel || hostname || null,
  };
}

/**
 * Identifica el dispositivo a partir de los puertos TCP abiertos cuando no hay banner HTTP.
 */
function fingerprintFromOpenPorts(ip: string, openPorts: number[]): FingerprintFields {
  if (openPorts.includes(9100)) {
    return { category: 'printer', name: `Impresora (JetDirect) · ${ip}`, vendor: null, model: null, searchQuery: null };
  }
  if (openPorts.includes(62078)) {
    return { category: 'unknown', name: `iPhone / iPad · ${ip}`, vendor: 'Apple', model: null, searchQuery: null };
  }
  if (openPorts.includes(8008)) {
    return { category: 'unknown', name: `Chromecast / Android TV · ${ip}`, vendor: 'Google', model: null, searchQuery: null };
  }
  if (openPorts.includes(445)) {
    return { category: 'unknown', name: `PC Windows (SMB) · ${ip}`, vendor: null, model: null, searchQuery: null };
  }
  if (openPorts.includes(22)) {
    return { category: 'server', name: `Equipo con SSH · ${ip}`, vendor: null, model: null, searchQuery: null };
  }
  return { category: 'unknown', name: `Dispositivo (${ip})`, vendor: null, model: null, searchQuery: null };
}

type ProbeResult = 'open' | 'refused' | 'timeout';

/**
 * Intenta conectar por TCP a ip:port.
 * - 'open': el puerto acepta conexiones.
 * - 'refused': el host respondió con RST (está vivo, puerto cerrado).
 * - 'timeout': no hubo respuesta (o el host no existe).
 */
function probeTcpPort(ip: string, port: number, timeoutMs: number): Promise<ProbeResult> {
  return new Promise((resolve) => {
    let settled = false;
    let socket: ReturnType<typeof TcpSocket.createConnection> | null = null;

    const finish = (result: ProbeResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(guard);
      try {
        socket?.destroy();
      } catch {
        // ignore
      }
      resolve(result);
    };

    // Guardia por si connectTimeout no se respeta
    const guard = setTimeout(() => finish('timeout'), timeoutMs + 300);

    try {
      // OJO iOS: react-native-tcp-socket hace intValue/1000 (división entera),
      // así que 700ms llega como 0 y GCDAsyncSocket corta al instante. Redondear
      // hacia arriba al segundo entero más cercano (mínimo 1s).
      const connectTimeoutMs = Math.max(1000, Math.ceil(timeoutMs / 1000) * 1000);
      socket = TcpSocket.createConnection(
        { host: ip, port, connectTimeout: connectTimeoutMs },
        () => finish('open')
      );
      socket.on('error', (err: Error) => {
        const text = `${err.message ?? ''}`.toLowerCase();
        finish(text.includes('refused') ? 'refused' : 'timeout');
      });
    } catch {
      finish('timeout');
    }
  });
}

/** Sondea ips x puertos en nativo (Android e iOS); fallback JS si no hay módulo. */
async function probePorts(
  ips: string[],
  ports: number[],
  timeoutMs: number
): Promise<Record<string, number[]>> {
  if (ips.length === 0) return {};
  if (hasNativeTcp) return probeTcpPorts(ips, ports, timeoutMs);

  const alive: Record<string, number[]> = {};
  await Promise.all(
    ips.flatMap((ip) =>
      ports.map(async (port) => {
        const result = await probeTcpPort(ip, port, timeoutMs);
        if (result === 'timeout') return;
        alive[ip] ??= [];
        if (result === 'open') alive[ip].push(port);
      })
    )
  );
  return alive;
}

interface SoftwareBannerMatch {
  product: string;
  vendor: string;
  model: string;
  category?: DeviceCategory;
  osVersion: string;
  cpeVendor: string;
  cpeProduct: string;
}

interface SoftwareBannerRule {
  pattern: RegExp;
  vendor: string;
  productLabel: string;
  category?: DeviceCategory;
  cpeVendor: string;
  cpeProduct: string;
}

/**
 * Reglas genéricas para extraer software + versión exacta desde banners
 * estándar (SSH, FTP, HTTP Server). Funciona para cualquier equipo que
 * publique su versión en el saludo del protocolo.
 */
const SOFTWARE_BANNER_RULES: SoftwareBannerRule[] = [
  {
    pattern: /(?:mikrotik|routeros)[^\d]{0,16}(\d+\.\d+(?:\.\d+)?)/i,
    vendor: 'MikroTik',
    productLabel: 'RouterOS',
    category: 'router',
    cpeVendor: 'mikrotik',
    cpeProduct: 'routeros',
  },
  {
    pattern: /openssh[_/\s-](\d+\.\d+(?:p\d+)?)/i,
    vendor: 'OpenBSD',
    productLabel: 'OpenSSH',
    cpeVendor: 'openbsd',
    cpeProduct: 'openssh',
  },
  {
    pattern: /dropbear[_/\s-](\d{4}\.\d+(?:\.\d+)?)/i,
    vendor: 'Dropbear',
    productLabel: 'Dropbear SSH',
    cpeVendor: 'dropbear_ssh_project',
    cpeProduct: 'dropbear_ssh',
  },
  {
    pattern: /vsftpd[\/\s](\d+\.\d+(?:\.\d+)?)/i,
    vendor: 'vsFTPd',
    productLabel: 'vsFTPd',
    cpeVendor: 'vsftpd_project',
    cpeProduct: 'vsftpd',
  },
  {
    pattern: /proftpd[\/\s](\d+\.\d+(?:\.\d+[a-z]?)?)/i,
    vendor: 'ProFTPD',
    productLabel: 'ProFTPD',
    cpeVendor: 'proftpd',
    cpeProduct: 'proftpd',
  },
  {
    pattern: /nginx\/(\d+\.\d+(?:\.\d+)?)/i,
    vendor: 'nginx',
    productLabel: 'nginx',
    category: 'server',
    cpeVendor: 'f5',
    cpeProduct: 'nginx',
  },
  {
    pattern: /apache\/(\d+\.\d+(?:\.\d+)?)/i,
    vendor: 'Apache',
    productLabel: 'Apache HTTP',
    category: 'server',
    cpeVendor: 'apache',
    cpeProduct: 'http_server',
  },
  {
    pattern: /lighttpd\/(\d+\.\d+(?:\.\d+)?)/i,
    vendor: 'lighttpd',
    productLabel: 'lighttpd',
    category: 'server',
    cpeVendor: 'lighttpd',
    cpeProduct: 'lighttpd',
  },
];

function extractSoftwareFromBanners(banners: (string | null | undefined)[]): SoftwareBannerMatch | null {
  const combined = banners.filter(Boolean).join(' ');
  if (!combined) return null;

  for (const rule of SOFTWARE_BANNER_RULES) {
    const match = combined.match(rule.pattern);
    if (match?.[1]) {
      return {
        product: rule.productLabel,
        vendor: rule.vendor,
        model: `${rule.productLabel} ${match[1]}`,
        category: rule.category,
        osVersion: match[1],
        cpeVendor: rule.cpeVendor,
        cpeProduct: rule.cpeProduct,
      };
    }
  }
  return null;
}

/**
 * Versión + CPE del mismo producto. La versión de un servicio (ej. OpenSSH) nunca
 * se combina con el CPE del sistema operativo (ej. macOS): daría CVEs falsos.
 */
function resolveVersion(
  fp: FingerprintFields | null,
  identity: HostIdentity | undefined,
  software: SoftwareBannerMatch | null
): Pick<DiscoveredDevice, 'osVersion' | 'versionOf' | 'cpeVendor' | 'cpeProduct'> {
  if (fp?.cpeVendor && fp.cpeProduct) {
    return {
      osVersion: identity?.osVersion ?? null,
      cpeVendor: fp.cpeVendor,
      cpeProduct: fp.cpeProduct,
    };
  }
  if (software) {
    return {
      osVersion: software.osVersion,
      versionOf: software.product,
      cpeVendor: software.cpeVendor,
      cpeProduct: software.cpeProduct,
    };
  }
  return { osVersion: identity?.osVersion ?? null };
}

/**
 * Lee el banner de saludo de un puerto TCP (ej. SSH en 22, FTP en 21).
 * Devuelve la primera línea imprimible o null si el servicio no envía saludo.
 */
async function grabTcpBanner(ip: string, port: number, timeoutMs = 1500): Promise<string | null> {
  if (hasNativeTcp) {
    const text = await readTcpBanner(ip, port, timeoutMs);
    return text?.split(/\r?\n/)[0]?.replace(/[^\x20-\x7e]/g, '').trim() || null;
  }
  return new Promise((resolve) => {
    let settled = false;
    let socket: ReturnType<typeof TcpSocket.createConnection> | null = null;
    let buffer = '';

    const finish = (value: string | null) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        socket?.destroy();
      } catch {
        // ignore
      }
      resolve(value);
    };

    const timer = setTimeout(() => {
      const line = buffer.split(/\r?\n/)[0]?.trim() || null;
      finish(line);
    }, timeoutMs);

    try {
      const connectTimeoutMs = Math.max(1000, Math.ceil(timeoutMs / 1000) * 1000);
      socket = TcpSocket.createConnection(
        { host: ip, port, connectTimeout: connectTimeoutMs },
        () => {
          // Esperamos el saludo del servidor (FTP 220 / SSH-2.0-...)
        }
      );
      socket.on('data', (chunk: string | { toString(encoding?: string): string }) => {
        const text = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
        buffer += text;
        if (buffer.includes('\n') || buffer.length >= 256) {
          const line = buffer.split(/\r?\n/)[0]?.replace(/[^\x20-\x7e]/g, '').trim() || null;
          finish(line);
        }
      });
      socket.on('error', () => finish(null));
      socket.on('close', () => {
        const line = buffer.split(/\r?\n/)[0]?.replace(/[^\x20-\x7e]/g, '').trim() || null;
        finish(line);
      });
    } catch {
      finish(null);
    }
  });
}

/**
 * Lee el banner HTTP (server, realm, título) de un host para identificar el modelo.
 */
async function probeHttpBanner(
  ip: string,
  port: number,
  timeoutMs: number,
  outerSignal?: AbortSignal
): Promise<DiscoveredDevice | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);

  const onOuterAbort = () => controller.abort();
  outerSignal?.addEventListener('abort', onOuterAbort, { once: true });

  const start = Date.now();
  try {
    const url = port === 80 ? `http://${ip}/` : `http://${ip}:${port}/`;
    const response = await fetch(url, {
      method: 'GET',
      signal: controller.signal,
    });

    const elapsed = Date.now() - start;
    const serverHeader = response.headers.get('server');
    const authHeader = response.headers.get('www-authenticate');
    const realm = extractRealm(authHeader);

    let title: string | null = null;
    try {
      const text = await response.text();
      title = extractTitle(text.slice(0, 4096));
    } catch {
      // Ignore body read failures
    }

    const fp = fingerprintDevice(ip, port, serverHeader, realm, title);

    return {
      ip,
      port,
      ...fp,
      mac: null,
      serverHeader,
      title,
      responseTimeMs: elapsed,
      vulnStatus: 'idle',
      vulnerabilities: [],
    };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
    outerSignal?.removeEventListener('abort', onOuterAbort);
  }
}

export interface ScanOptions {
  subnets: string[];
  localIps?: string[];
  concurrency?: number;
  timeoutMs?: number;
  signal?: AbortSignal;
  onProgress?: (scanned: number, total: number) => void;
  onDeviceFound?: (device: DiscoveredDevice) => void;
}

/**
 * Escanea las subredes /24 indicadas (hosts 1..254).
 * Combina sondas TCP + tabla ARP (clientes del hotspot) e identifica por HTTP cuando hay banner.
 */
export async function scanLocalNetwork({
  subnets,
  localIps = [],
  // El sondeo nativo (Android e iOS) aguanta tandas más grandes.
  concurrency = hasNativeTcp ? 64 : 16,
  timeoutMs = 700,
  signal,
  onProgress,
  onDeviceFound,
}: ScanOptions): Promise<DiscoveredDevice[]> {
  const arp: ArpNeighbor[] = await getArpNeighbors();
  const arpByIp = new Map<string, ArpNeighbor>();
  for (const n of arp) {
    if (subnets.some((s) => ipInSubnet(n.ip, s))) {
      arpByIp.set(n.ip, n);
    }
  }

  const ips: string[] = [];
  for (const subnet of subnets) {
    // Gateways comunes primero, luego el resto
    const hostNumbers: number[] = [1, 254];
    for (let i = 2; i <= 253; i++) {
      hostNumbers.push(i);
    }
    for (const n of hostNumbers) {
      const ip = `${subnet}.${n}`;
      if (!localIps.includes(ip) && !ips.includes(ip)) {
        ips.push(ip);
      }
    }
  }

  // Hosts que aparecen en ARP pero no están en el rango de sondeo también se agregan
  for (const ip of arpByIp.keys()) {
    if (!localIps.includes(ip) && !ips.includes(ip)) ips.push(ip);
  }

  // Ping ICMP en paralelo: detecta clientes que no responden a ningún puerto TCP
  const pingAlive = new Set(await pingHosts(ips, 1000));
  const initialAliveIps = Array.from(new Set([...pingAlive, ...arpByIp.keys()]));
  const identities = await identifyHosts(initialAliveIps, 1000);

  const total = ips.length;
  let scanned = 0;
  const found: DiscoveredDevice[] = [];

  for (let i = 0; i < ips.length; i += concurrency) {
    if (signal?.aborted) break;

    const batch = ips.slice(i, i + concurrency);
    // Una sola llamada por tanda: Expo ejecuta de a una las llamadas al módulo nativo.
    const batchStart = Date.now();
    let openPortsByIp: Record<string, number[]> = {};
    try {
      openPortsByIp = await probePorts(batch, PROBE_PORTS, timeoutMs);
    } catch (err) {
      console.log('[shelter] probe error', batch[0], String(err));
    }
    const elapsedMs = Date.now() - batchStart;

    const results = await Promise.all(
      batch.map(async (ip): Promise<DiscoveredDevice | null> => {
        const arpEntry = arpByIp.get(ip);

        // Si no responde a TCP, ICMP ni está en ARP, no existe
        if (!openPortsByIp[ip] && !arpEntry && !pingAlive.has(ip)) return null;
        if (signal?.aborted) return null;

        const openPorts = openPortsByIp[ip] ?? [];
        const identity = identities[ip];
        const resolvedMac = arpEntry?.mac ?? identity?.mac ?? null;

        const httpPort = HTTP_PORTS.find((p) => openPorts.includes(p));
        const bannerPortsToGrab = BANNER_PORTS.filter((p) => openPorts.includes(p));

        const [httpBanner, ...tcpBanners] = await Promise.all([
          httpPort !== undefined
            ? probeHttpBanner(ip, httpPort, timeoutMs * 3, signal)
            : Promise.resolve(null),
          ...bannerPortsToGrab.map((p) => grabTcpBanner(ip, p, 1500)),
        ]);

        const software = extractSoftwareFromBanners([
          ...tcpBanners,
          httpBanner?.serverHeader,
          httpBanner?.title,
          identity?.ssdpServer,
        ]);

        const combinedBannerHeader = [
          httpBanner?.serverHeader,
          ...tcpBanners,
          identity?.ssdpServer,
        ]
          .filter(Boolean)
          .join(' · ') || null;

        const identityFp = fingerprintFromIdentity(ip, identity);

        if (httpBanner) {
          return {
            ...httpBanner,
            category: software?.category ?? httpBanner.category,
            vendor: httpBanner.vendor ?? software?.vendor ?? null,
            model: httpBanner.model ?? software?.model ?? null,
            ...resolveVersion(identityFp, identity, software),
            mac: resolvedMac,
            serverHeader: combinedBannerHeader,
          };
        }

        const fp = identityFp ?? fingerprintFromOpenPorts(ip, openPorts);
        // Cliente de hotspot sin nombre ni puertos abiertos: se identifica por su MAC
        const name =
          !identityFp && software
            ? `${software.vendor} · ${software.model}`
            : !identityFp && openPorts.length === 0 && resolvedMac
              ? `Dispositivo · ${resolvedMac}`
              : fp.name;

        return {
          ip,
          port: openPorts[0] ?? 0,
          ...fp,
          category: software?.category ?? fp.category,
          vendor: fp.vendor ?? software?.vendor ?? null,
          model: fp.model ?? software?.model ?? null,
          name,
          ...resolveVersion(identityFp, identity, software),
          mac: resolvedMac,
          serverHeader: combinedBannerHeader,
          title: identity?.hostname ?? identity?.ssdpName ?? null,
          responseTimeMs: elapsedMs,
          vulnStatus: 'idle',
          vulnerabilities: [],
        };
      })
    );

    for (const device of results) {
      if (device) {
        found.push(device);
        onDeviceFound?.(device);
      }
    }

    scanned = Math.min(total, scanned + batch.length);
    onProgress?.(scanned, total);
  }

  return found;
}
