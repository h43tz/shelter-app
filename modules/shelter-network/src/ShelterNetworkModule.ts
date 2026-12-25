import { requireOptionalNativeModule } from 'expo';

export interface Ipv4Interface {
  name: string;
  ip: string;
  prefixLength: number;
}

export interface ArpNeighbor {
  ip: string;
  mac: string;
  device: string;
}

export interface HostIdentity {
  hostname?: string | null;
  dnsName?: string | null;
  mdnsName?: string | null;
  mdnsModel?: string | null;
  osVersion?: string | null;
  netbiosName?: string | null;
  mac?: string | null;
  ssdpName?: string | null;
  ssdpManufacturer?: string | null;
  ssdpModel?: string | null;
  ssdpServer?: string | null;
}

interface ShelterNetworkNativeModule {
  getIpv4Interfaces(): Promise<Ipv4Interface[]>;
  getArpNeighbors(): Promise<ArpNeighbor[]>;
  pingHosts(ips: string[], timeoutMs: number): Promise<string[]>;
  identifyHosts(ips: string[], timeoutMs: number): Promise<Record<string, HostIdentity>>;
  // Android e iOS. En iOS readTcpBanner devuelve "" si no hubo banner.
  probeTcpPorts?(ips: string[], ports: number[], timeoutMs: number): Promise<Record<string, number[]>>;
  readTcpBanner?(ip: string, port: number, timeoutMs: number): Promise<string | null>;
}

// Optional: en iOS/web el módulo no existe y devolvemos null.
const native = requireOptionalNativeModule<ShelterNetworkNativeModule>('ShelterNetwork');

export async function getIpv4Interfaces(): Promise<Ipv4Interface[]> {
  if (!native) return [];
  try {
    return await native.getIpv4Interfaces();
  } catch {
    return [];
  }
}

export async function getArpNeighbors(): Promise<ArpNeighbor[]> {
  if (!native) return [];
  try {
    return await native.getArpNeighbors();
  } catch {
    return [];
  }
}

export async function pingHosts(ips: string[], timeoutMs: number): Promise<string[]> {
  if (!native) return [];
  try {
    return await native.pingHosts(ips, timeoutMs);
  } catch {
    return [];
  }
}

export const hasNativeTcp = Boolean(native?.probeTcpPorts && native?.readTcpBanner);

/** Por cada IP que respondió, sus puertos abiertos (vacío = rechazó la conexión, está viva). */
export async function probeTcpPorts(
  ips: string[],
  ports: number[],
  timeoutMs: number
): Promise<Record<string, number[]>> {
  return (await native?.probeTcpPorts?.(ips, ports, timeoutMs)) ?? {};
}

export async function readTcpBanner(
  ip: string,
  port: number,
  timeoutMs: number
): Promise<string | null> {
  const text = await native?.readTcpBanner?.(ip, port, timeoutMs);
  return text ? text : null;
}

export async function identifyHosts(
  ips: string[],
  timeoutMs = 1000
): Promise<Record<string, HostIdentity>> {
  if (!native || ips.length === 0) return {};
  try {
    return await native.identifyHosts(ips, timeoutMs);
  } catch {
    return {};
  }
}
