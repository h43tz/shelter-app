import type { ArpNeighbor, HostIdentity, Ipv4Interface } from './ShelterNetworkModule';

export type { ArpNeighbor, HostIdentity, Ipv4Interface };

// El navegador no permite acceder a la red local: en web se devuelven resultados vacíos.
export async function getIpv4Interfaces(): Promise<Ipv4Interface[]> {
  return [];
}

export async function getArpNeighbors(): Promise<ArpNeighbor[]> {
  return [];
}

export async function pingHosts(_ips: string[], _timeoutMs: number): Promise<string[]> {
  return [];
}

export async function identifyHosts(
  _ips: string[],
  _timeoutMs = 1000
): Promise<Record<string, HostIdentity>> {
  return {};
}
