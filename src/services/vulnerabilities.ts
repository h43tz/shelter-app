import { SeverityLevel, Vulnerability } from '@/types/network';

interface NvdCpeMatch {
  vulnerable?: boolean;
  criteria: string;
  versionStartIncluding?: string;
  versionStartExcluding?: string;
  versionEndIncluding?: string;
  versionEndExcluding?: string;
}

interface NvdConfigNode {
  cpeMatch?: NvdCpeMatch[];
  children?: NvdConfigNode[];
}

interface NvdCveItem {
  cve: {
    id: string;
    published?: string;
    descriptions?: { lang: string; value: string }[];
    metrics?: {
      cvssMetricV31?: { cvssData?: { baseScore?: number } }[];
      cvssMetricV30?: { cvssData?: { baseScore?: number } }[];
      cvssMetricV2?: { cvssData?: { baseScore?: number } }[];
    };
    configurations?: { nodes?: NvdConfigNode[] }[];
  };
}

interface NvdResponse {
  totalResults?: number;
  startIndex?: number;
  resultsPerPage?: number;
  vulnerabilities?: NvdCveItem[];
}

export interface CveSearchResult {
  vulnerabilities: Vulnerability[];
  totalResults: number;
  cpe: string;
}

const NVD_PAGE_SIZE = 2000;
const NVD_MAX_PAGES = 4;

export function scoreToSeverity(score: number | null): SeverityLevel {
  if (score === null || Number.isNaN(score)) return 'UNKNOWN';
  if (score >= 9.0) return 'CRITICAL';
  if (score >= 7.0) return 'HIGH';
  if (score >= 4.0) return 'MEDIUM';
  return 'LOW';
}

/** Versión normalizada para CPE (ej. "15.4.1"). Devuelve null si no es válida. */
export function sanitizeVersion(raw: string): string | null {
  const cleaned = raw.trim().toLowerCase().replace(/[^a-z0-9._-]/g, '');
  return cleaned.length > 0 ? cleaned : null;
}

/** Productos que NVD cataloga como sistema operativo ("o"); el resto son aplicaciones ("a"). */
const OS_CPE_PRODUCTS = new Set(['apple:macos', 'mikrotik:routeros']);

/**
 * CPE 2.3 con versión exacta. NVD responde 404 si el tipo es `*`: tiene que ser "a" u "o".
 * Ej.: cpe:2.3:o:apple:macos:15.4.1:*:*:*:*:*:*:*
 */
export function buildCpe(vendor: string, product: string, version: string): string {
  const part = OS_CPE_PRODUCTS.has(`${vendor}:${product}`) ? 'o' : 'a';
  return `cpe:2.3:${part}:${vendor}:${product}:${version}:*:*:*:*:*:*:*`;
}

/** Compara versiones numéricamente por segmento: -1 si a<b, 0 si iguales, 1 si a>b. */
export function compareVersions(a: string, b: string): number {
  const pa = a.split(/[.\-_]/);
  const pb = b.split(/[.\-_]/);
  const len = Math.max(pa.length, pb.length);
  for (let i = 0; i < len; i++) {
    const x = pa[i] ?? '0';
    const y = pb[i] ?? '0';
    const nx = Number(x);
    const ny = Number(y);
    if (x !== '' && y !== '' && !Number.isNaN(nx) && !Number.isNaN(ny)) {
      if (nx !== ny) return nx < ny ? -1 : 1;
    } else if (x !== y) {
      return x < y ? -1 : 1;
    }
  }
  return 0;
}

function walkCpeMatches(nodes: NvdConfigNode[] | undefined): NvdCpeMatch[] {
  if (!nodes) return [];
  const out: NvdCpeMatch[] = [];
  for (const node of nodes) {
    out.push(...(node.cpeMatch ?? []));
    out.push(...walkCpeMatches(node.children));
  }
  return out;
}

function hasVersionBounds(m: NvdCpeMatch): boolean {
  return Boolean(
    m.versionStartIncluding ||
      m.versionStartExcluding ||
      m.versionEndIncluding ||
      m.versionEndExcluding
  );
}

/** Texto legible del rango afectado, ej. "desde 26.0 hasta < 26.6.2". */
function describeRange(m: NvdCpeMatch): string {
  const parts: string[] = [];
  if (m.versionStartIncluding) parts.push(`desde ${m.versionStartIncluding}`);
  if (m.versionStartExcluding) parts.push(`después de ${m.versionStartExcluding}`);
  if (m.versionEndIncluding) parts.push(`hasta ${m.versionEndIncluding}`);
  if (m.versionEndExcluding) parts.push(`antes de ${m.versionEndExcluding}`);
  if (parts.length === 0) {
    const exact = m.criteria.split(':')[5];
    return exact && exact !== '*' && exact !== '-' ? `exactamente ${exact}` : 'sin rango';
  }
  return parts.join(', ');
}

/**
 * Devuelve el rango afectado si la configuración del CVE incluye esta versión exacta.
 * Regla: solo cuenta si NVD lo marca vulnerable Y el rango contiene la versión,
 * o si la versión está declarada exacta. Entradas genéricas (`*`) sin rango se descartan,
 * que es justo lo que generaba CVEs viejos para cualquier equipo.
 */
function findAffectedRange(
  item: NvdCveItem,
  vendor: string,
  product: string,
  version: string
): string | null {
  for (const cfg of item.cve.configurations ?? []) {
    for (const m of walkCpeMatches(cfg.nodes)) {
      if (!m.vulnerable) continue;

      const parts = m.criteria.split(':');
      if (parts[3] !== vendor || parts[4] !== product) continue;

      if (hasVersionBounds(m)) {
        if (m.versionStartIncluding && compareVersions(version, m.versionStartIncluding) < 0) continue;
        if (m.versionStartExcluding && compareVersions(version, m.versionStartExcluding) <= 0) continue;
        if (m.versionEndIncluding && compareVersions(version, m.versionEndIncluding) > 0) continue;
        if (m.versionEndExcluding && compareVersions(version, m.versionEndExcluding) >= 0) continue;
        return describeRange(m);
      }

      const exact = parts[5];
      if (!exact || exact === '*' || exact === '-') continue;
      if (compareVersions(version, exact) === 0) return describeRange(m);
    }
  }
  return null;
}

/**
 * Busca CVEs que afectan a una versión exacta.
 * Se consulta con cpeName: virtualMatchString con versión omite los CVEs definidos por rango.
 * Igual filtramos localmente para descartar entradas genéricas sin versión.
 */
export async function searchCveForVersion(
  vendor: string,
  product: string,
  version: string,
  limit = 20
): Promise<CveSearchResult> {
  const normalized = sanitizeVersion(version);
  if (!normalized) {
    throw new Error('Versión inválida');
  }

  const cpe = buildCpe(vendor, product, normalized);
  const matched: Vulnerability[] = [];
  let totalResults = 0;

  for (let page = 0; page < NVD_MAX_PAGES; page++) {
    const startIndex = page * NVD_PAGE_SIZE;
    const url =
      `https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=${encodeURIComponent(cpe)}&isVulnerable` +
      `&resultsPerPage=${NVD_PAGE_SIZE}&startIndex=${startIndex}`;

    const response = await fetch(url, { headers: { Accept: 'application/json' } });

    if (response.status === 403 || response.status === 429) {
      throw new Error('NVD: límite de consultas alcanzado, esperá 30 segundos y reintentá');
    }
    if (!response.ok) {
      throw new Error(`NVD HTTP ${response.status}`);
    }

    const data = (await response.json()) as NvdResponse;
    const items = data.vulnerabilities ?? [];
    totalResults = data.totalResults ?? totalResults;

    for (const item of items) {
      const range = findAffectedRange(item, vendor, product, normalized);
      if (!range) continue;

      const { cve } = item;
      const enDesc =
        cve.descriptions?.find((d) => d.lang === 'en')?.value ??
        cve.descriptions?.[0]?.value ??
        'Sin descripción disponible.';

      const score =
        cve.metrics?.cvssMetricV31?.[0]?.cvssData?.baseScore ??
        cve.metrics?.cvssMetricV30?.[0]?.cvssData?.baseScore ??
        cve.metrics?.cvssMetricV2?.[0]?.cvssData?.baseScore ??
        null;

      matched.push({
        id: cve.id,
        summary: enDesc.trim(),
        cvss: score,
        severity: scoreToSeverity(score),
        epss: null,
        kev: false,
        published: cve.published ? cve.published.slice(0, 10) : null,
        affectedVersions: [`${range}`],
        proposeAction: null,
        source: 'NVD',
        url: `https://nvd.nist.gov/vuln/detail/${cve.id}`,
      });
    }

    if (items.length === 0 || startIndex + items.length >= totalResults) break;
  }

  matched.sort((a, b) => (b.cvss ?? -1) - (a.cvss ?? -1));

  return {
    vulnerabilities: matched.slice(0, limit),
    totalResults: matched.length,
    cpe,
  };
}
