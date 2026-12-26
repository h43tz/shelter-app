import { useCallback, useEffect, useRef, useState } from 'react';
import {
  ActivityIndicator,
  FlatList,
  Platform,
  Pressable,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';
import { SafeAreaView } from 'react-native-safe-area-context';

import { DeviceCard } from '@/components/device-card';
import {
  discoverReachableExtraSubnets,
  getLocalNetworkInfo,
  parsePrivateSubnet,
  scanLocalNetwork,
} from '@/services/networkScanner';
import { searchCveForVersion } from '@/services/vulnerabilities';
import { DiscoveredDevice, ScanProgress } from '@/types/network';

export default function ShelterScannerScreen() {
  const [scanError, setScanError] = useState<string | null>(null);
  const [localIps, setLocalIps] = useState<string[]>([]);
  const [subnets, setSubnets] = useState<string[]>(['192.168.1']);
  const [extraSubnetInput, setExtraSubnetInput] = useState('');
  const [devices, setDevices] = useState<DiscoveredDevice[]>([]);
  const [progress, setProgress] = useState<ScanProgress>({
    scanned: 0,
    total: 253,
    isScanning: false,
  });

  const abortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    getLocalNetworkInfo().then((info) => {
      setLocalIps(info.localIps);
      setSubnets(info.subnets);
    });

    return () => {
      abortRef.current?.abort();
    };
  }, []);

  const lookupVulnerabilities = useCallback(
    async (ip: string, version: string, cpeVendor: string, cpeProduct: string) => {
      setDevices((prev) =>
        prev.map((d) =>
          d.ip === ip
            ? {
                ...d,
                osVersion: version,
                vulnStatus: 'loading',
                vulnError: undefined,
              }
            : d
        )
      );

      try {
        const result = await searchCveForVersion(cpeVendor, cpeProduct, version, 20);
        setDevices((prev) =>
          prev.map((d) =>
            d.ip === ip
              ? {
                  ...d,
                  vulnStatus: 'done',
                  vulnerabilities: result.vulnerabilities,
                }
              : d
          )
        );
      } catch (err) {
        const message =
          err instanceof Error ? err.message : 'Error de conexión';
        setDevices((prev) =>
          prev.map((d) =>
            d.ip === ip
              ? {
                  ...d,
                  vulnStatus: 'error',
                  vulnError: message,
                }
              : d
          )
        );
      }
    },
    []
  );

  const handleStartScan = useCallback(async () => {
    abortRef.current?.abort();
    const controller = new AbortController();
    abortRef.current = controller;

    const info = await getLocalNetworkInfo();
    const extraManual = extraSubnetInput
      .split(',')
      .map((s) => parsePrivateSubnet(s))
      .filter((s): s is string => s !== null);

    setDevices([]);
    setScanError(null);
    setProgress({ scanned: 0, total: info.subnets.length * 254, isScanning: true });

    const autoExtra = await discoverReachableExtraSubnets([
      ...info.subnets,
      ...extraManual,
    ]);
    const targetSubnets = Array.from(
      new Set([...info.subnets, ...extraManual, ...autoExtra])
    );

    setLocalIps(info.localIps);
    setSubnets(targetSubnets);
    setProgress({ scanned: 0, total: targetSubnets.length * 254, isScanning: true });

    try {
      await scanLocalNetwork({
        subnets: targetSubnets,
        localIps: info.localIps,
        signal: controller.signal,
        onProgress: (scanned, total) => {
          setProgress({ scanned, total, isScanning: true });
        },
        onDeviceFound: (device) => {
          setDevices((prev) => {
            if (prev.some((d) => d.ip === device.ip)) return prev;
            return [...prev, device];
          });

          // Solo consultar CVEs automáticamente si ya conocemos la versión exacta
          if (device.osVersion && device.cpeVendor && device.cpeProduct) {
            void lookupVulnerabilities(
              device.ip,
              device.osVersion,
              device.cpeVendor,
              device.cpeProduct
            );
          }
        },
      });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      console.log('[shelter] scan failed', message);
      setScanError(message);
    } finally {
      setProgress((prev) => ({ ...prev, isScanning: false }));
    }
  }, [extraSubnetInput, lookupVulnerabilities]);

  const handleStopScan = useCallback(() => {
    abortRef.current?.abort();
    setProgress((prev) => ({ ...prev, isScanning: false }));
  }, []);

  const vulnerableDevicesCount = devices.filter(
    (d) => d.vulnerabilities.length > 0
  ).length;
  const totalCves = devices.reduce(
    (acc, d) => acc + d.vulnerabilities.length,
    0
  );
  const progressPct =
    progress.total > 0
      ? Math.round((progress.scanned / progress.total) * 100)
      : 0;

  return (
    <SafeAreaView style={styles.safeArea} edges={['top']}>
      <View style={styles.header}>
        <View style={styles.headerTextContainer}>
          <Text style={styles.appTitle}>Shelter</Text>
          <Text style={styles.subtitle} numberOfLines={2}>
            Red local: {subnets.map((s) => `${s}.0/24`).join(', ')}
            {localIps.length ? ` · Tu IP: ${localIps.join(', ')}` : ''}
          </Text>
        </View>

        <Pressable
          style={[
            styles.scanButton,
            progress.isScanning && styles.stopButton,
          ]}
          onPress={progress.isScanning ? handleStopScan : handleStartScan}
        >
          {progress.isScanning ? (
            <ActivityIndicator size="small" color="#FFFFFF" />
          ) : null}
          <Text style={styles.scanButtonText}>
            {progress.isScanning ? 'Detener' : 'Escanear red'}
          </Text>
        </Pressable>

        <TextInput
          style={styles.extraSubnetInput}
          placeholder="Subred extra opcional (ej. 192.168.0, 10.0.0)"
          placeholderTextColor="#9CA3AF"
          value={extraSubnetInput}
          onChangeText={setExtraSubnetInput}
          editable={!progress.isScanning}
          autoCapitalize="none"
          autoCorrect={false}
          keyboardType="numbers-and-punctuation"
        />
      </View>

      {progress.isScanning ? (
        <View style={styles.progressContainer}>
          <View style={styles.progressTrack}>
            <View
              style={[styles.progressFill, { width: `${progressPct}%` }]}
            />
          </View>
          <Text style={styles.progressText}>
            Escaneando {subnets.map((s) => `${s}.1–254`).join(' y ')} ({progress.scanned}/{progress.total}) ·{' '}
            {progressPct}%
          </Text>
        </View>
      ) : null}

      {Platform.OS === 'web' ? (
        <Text style={styles.demoNotice}>
          Modo demo: datos de ejemplo. El escaneo real solo funciona en la app del teléfono.
        </Text>
      ) : null}

      {scanError ? (
        <Text style={styles.scanErrorText}>Error al escanear: {scanError}</Text>
      ) : null}

      <View style={styles.statsRow}>
        <View style={styles.statBox}>
          <Text style={styles.statValue}>{devices.length}</Text>
          <Text style={styles.statLabel}>Dispositivos</Text>
        </View>
        <View style={styles.statBox}>
          <Text
            style={[
              styles.statValue,
              vulnerableDevicesCount > 0 && styles.statDanger,
            ]}
          >
            {vulnerableDevicesCount}
          </Text>
          <Text style={styles.statLabel}>Con CVEs</Text>
        </View>
        <View style={styles.statBox}>
          <Text
            style={[styles.statValue, totalCves > 0 && styles.statDanger]}
          >
            {totalCves}
          </Text>
          <Text style={styles.statLabel}>CVEs totales</Text>
        </View>
      </View>

      <FlatList
        data={devices}
        keyExtractor={(item) => item.ip}
        contentContainerStyle={styles.listContent}
        renderItem={({ item }) => (
          <DeviceCard
            device={item}
            onSearchVersion={(d, version) =>
              lookupVulnerabilities(
                d.ip,
                version,
                d.cpeVendor ?? '',
                d.cpeProduct ?? ''
              )
            }
          />
        )}
        ListEmptyComponent={
          <View style={styles.emptyState}>
            <Text style={styles.emptyTitle}>
              {progress.isScanning
                ? 'Buscando dispositivos en tu Wi-Fi...'
                : 'Listo para auditar tu red local'}
            </Text>
            <Text style={styles.emptySubtitle}>
              {progress.isScanning
                ? 'Los dispositivos que respondan (routers, impresoras, NAS, cámaras) aparecerán acá automáticamente.'
                : 'Tocá "Escanear red" para detectar dispositivos en tu subred y consultar sus CVEs en NVD según la versión exacta del equipo.'}
            </Text>
          </View>
        }
      />
    </SafeAreaView>
  );
}

const styles = StyleSheet.create({
  demoNotice: {
    marginHorizontal: 16,
    marginBottom: 10,
    padding: 10,
    borderRadius: 8,
    backgroundColor: '#FEF9C3',
    color: '#854D0E',
    fontSize: 12,
    fontWeight: '600',
  },
  safeArea: {
    flex: 1,
    backgroundColor: '#F3F4F6',
  },
  header: {
    flexDirection: 'column',
    alignItems: 'stretch',
    paddingHorizontal: 16,
    paddingTop: 12,
    paddingBottom: 10,
    gap: 12,
  },
  headerTextContainer: {
    flex: 1,
    minWidth: 0,
  },
  appTitle: {
    fontSize: 26,
    fontWeight: '800',
    color: '#111827',
  },
  subtitle: {
    fontSize: 12,
    color: '#6B7280',
    marginTop: 2,
  },
  scanButton: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
    backgroundColor: '#111827',
    paddingHorizontal: 16,
    paddingVertical: 10,
    borderRadius: 10,
  },
  stopButton: {
    backgroundColor: '#DC2626',
  },
  scanButtonText: {
    color: '#FFFFFF',
    fontSize: 14,
    fontWeight: '700',
  },
  extraSubnetInput: {
    backgroundColor: '#FFFFFF',
    borderWidth: 1,
    borderColor: '#D1D5DB',
    borderRadius: 10,
    paddingHorizontal: 12,
    paddingVertical: 8,
    fontSize: 13,
    color: '#111827',
  },
  progressContainer: {
    paddingHorizontal: 16,
    paddingBottom: 10,
    gap: 6,
  },
  progressTrack: {
    height: 6,
    backgroundColor: '#E5E7EB',
    borderRadius: 999,
    overflow: 'hidden',
  },
  progressFill: {
    height: '100%',
    backgroundColor: '#2563EB',
  },
  scanErrorText: {
    fontSize: 12,
    color: '#DC2626',
    paddingHorizontal: 16,
    paddingBottom: 10,
  },
  progressText: {
    fontSize: 12,
    color: '#4B5563',
  },
  statsRow: {
    flexDirection: 'row',
    paddingHorizontal: 16,
    paddingBottom: 12,
    gap: 10,
  },
  statBox: {
    flex: 1,
    backgroundColor: '#FFFFFF',
    borderRadius: 12,
    paddingVertical: 10,
    paddingHorizontal: 12,
    borderWidth: 1,
    borderColor: '#E5E7EB',
    alignItems: 'center',
  },
  statValue: {
    fontSize: 20,
    fontWeight: '800',
    color: '#111827',
  },
  statDanger: {
    color: '#DC2626',
  },
  statLabel: {
    fontSize: 11,
    color: '#6B7280',
    marginTop: 2,
  },
  listContent: {
    paddingHorizontal: 16,
    paddingBottom: 100,
    flexGrow: 1,
  },
  emptyState: {
    flex: 1,
    justifyContent: 'center',
    alignItems: 'center',
    paddingHorizontal: 28,
    paddingVertical: 64,
    gap: 8,
  },
  emptyTitle: {
    fontSize: 16,
    fontWeight: '700',
    color: '#111827',
    textAlign: 'center',
  },
  emptySubtitle: {
    fontSize: 13,
    color: '#6B7280',
    textAlign: 'center',
    lineHeight: 19,
  },
});
