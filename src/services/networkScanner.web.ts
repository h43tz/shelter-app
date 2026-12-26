import type { LocalNetworkInfo, ScanOptions } from './networkScanner';
import type { DiscoveredDevice, SeverityLevel, Vulnerability } from '@/types/network';

/**
 * Versión web: el navegador no puede abrir conexiones a la red local, así que
 * se simula un escaneo con equipos ficticios para poder revisar la interfaz.
 */

const DEMO_SUBNET = '192.168.10';
const TOTAL_HOSTS = 254;
const STEP = 16;
const STEP_DELAY_MS = 200;

function cve(
  id: string,
  cvss: number,
  severity: SeverityLevel,
  kev: boolean,
  affected: string,
  summary: string
): Vulnerability {
  return {
    id,
    summary,
    cvss,
    severity,
    epss: null,
    kev,
    published: null,
    affectedVersions: [affected],
    proposeAction: null,
    source: 'NVD',
    url: `https://nvd.nist.gov/vuln/detail/${id}`,
  };
}

function demoDevice(
  host: number,
  fields: Pick<DiscoveredDevice, 'category' | 'name' | 'port'> & Partial<DiscoveredDevice>
): DiscoveredDevice {
  return {
    ip: `${DEMO_SUBNET}.${host}`,
    vendor: null,
    model: null,
    mac: null,
    searchQuery: null,
    serverHeader: null,
    title: null,
    responseTimeMs: 12,
    vulnStatus: 'idle',
    vulnerabilities: [],
    ...fields,
  };
}

const DEMO_DEVICES: DiscoveredDevice[] = [
  demoDevice(1, {
    category: 'router',
    name: 'MikroTik · RouterOS',
    vendor: 'MikroTik',
    model: 'RouterOS',
    port: 80,
    osVersion: '7.20.8',
    cpeVendor: 'mikrotik',
    cpeProduct: 'routeros',
    vulnStatus: 'done',
    vulnerabilities: [
      cve('CVE-2026-86060', 9.8, 'CRITICAL', true, 'desde 7.0, antes de 7.23.4', 'Escalada de privilegios a través del inicio de sesión SSH.'),
      cve('CVE-2026-67281', 7.5, 'HIGH', false, 'desde 7.20, antes de 7.23.4', 'Lectura de archivos sin autenticación en WebFig.'),
      cve('CVE-2026-67279', 6.5, 'MEDIUM', true, 'desde 7.0, antes de 7.23.4', 'Ejecución de comandos por SSH sin autenticación.'),
    ],
  }),
  demoDevice(20, {
    category: 'server',
    name: 'Servidor SSH · OpenSSH',
    model: 'OpenSSH',
    port: 22,
    osVersion: '7.4',
    vulnStatus: 'done',
    vulnerabilities: [
      cve('CVE-2023-48795', 5.9, 'MEDIUM', false, 'antes de 9.6', 'Terrapin: permite omitir mensajes de la negociación SSH a quien intercepta el tráfico.'),
    ],
  }),
  demoDevice(52, {
    category: 'unknown',
    name: 'MacBook Pro',
    vendor: 'Apple',
    model: 'MacBook Pro',
    port: 7000,
    cpeVendor: 'apple',
    cpeProduct: 'macos',
  }),
  demoDevice(100, {
    category: 'camera',
    name: 'Dahua · Cámara IP',
    vendor: 'Dahua',
    model: 'Cámara IP',
    port: 80,
  }),
  demoDevice(180, {
    category: 'printer',
    name: 'Impresora de red',
    port: 9100,
  }),
];

export async function getLocalNetworkInfo(): Promise<LocalNetworkInfo> {
  return { localIps: [`${DEMO_SUBNET}.2`], subnets: [DEMO_SUBNET] };
}

export async function scanLocalNetwork({
  signal,
  onProgress,
  onDeviceFound,
}: ScanOptions): Promise<DiscoveredDevice[]> {
  const found: DiscoveredDevice[] = [];

  for (let scanned = 0; scanned < TOTAL_HOSTS; scanned += STEP) {
    await new Promise((resolve) => setTimeout(resolve, STEP_DELAY_MS));
    if (signal?.aborted) break;

    const end = Math.min(TOTAL_HOSTS, scanned + STEP);
    for (const device of DEMO_DEVICES) {
      const host = Number(device.ip.split('.')[3]);
      if (host > scanned && host <= end) {
        found.push(device);
        onDeviceFound?.(device);
      }
    }
    onProgress?.(end, TOTAL_HOSTS);
  }

  return found;
}
