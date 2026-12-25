export type DeviceCategory =
  | 'router'
  | 'printer'
  | 'nas'
  | 'camera'
  | 'server'
  | 'unknown';

export type SeverityLevel = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'UNKNOWN';

export interface Vulnerability {
  id: string;
  summary: string;
  cvss: number | null;
  severity: SeverityLevel;
  epss: number | null;
  kev: boolean;
  published: string | null;
  affectedVersions: string[];
  proposeAction: string | null;
  source: 'CVEDB' | 'NVD';
  url: string;
}

export type VulnerabilityStatus = 'idle' | 'loading' | 'done' | 'error';

export interface DiscoveredDevice {
  ip: string;
  port: number;
  category: DeviceCategory;
  name: string;
  vendor: string | null;
  model: string | null;
  osVersion?: string | null;
  /** Producto al que pertenece osVersion si no es el sistema del equipo (ej. OpenSSH). */
  versionOf?: string | null;
  /** Vendor/producto CPE para consultar CVEs por versión exacta (ej. apple / macos). */
  cpeVendor?: string | null;
  cpeProduct?: string | null;
  mac: string | null;
  searchQuery: string | null;
  serverHeader: string | null;
  title: string | null;
  responseTimeMs: number;
  vulnStatus: VulnerabilityStatus;
  vulnerabilities: Vulnerability[];
  vulnError?: string;
}

export interface ScanProgress {
  scanned: number;
  total: number;
  isScanning: boolean;
}
