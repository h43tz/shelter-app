import { useState } from 'react';
import {
  ActivityIndicator,
  Linking,
  Pressable,
  StyleSheet,
  Text,
  TextInput,
  View,
} from 'react-native';

import {
  DeviceCategory,
  DiscoveredDevice,
  SeverityLevel,
} from '@/types/network';

interface DeviceCardProps {
  device: DiscoveredDevice;
  onSearchVersion: (device: DiscoveredDevice, version: string) => void;
}

const CATEGORY_LABEL: Record<DeviceCategory, string> = {
  router: 'Router',
  printer: 'Impresora',
  nas: 'NAS',
  camera: 'Cámara',
  server: 'Servidor',
  unknown: 'Dispositivo',
};

const SEVERITY_COLORS: Record<SeverityLevel, { bg: string; text: string }> = {
  CRITICAL: { bg: '#FEE2E2', text: '#B91C1C' },
  HIGH: { bg: '#FFEDD5', text: '#C2410C' },
  MEDIUM: { bg: '#FEF9C3', text: '#A16207' },
  LOW: { bg: '#DCFCE7', text: '#15803D' },
  UNKNOWN: { bg: '#E5E7EB', text: '#374151' },
};

export function DeviceCard({ device, onSearchVersion }: DeviceCardProps) {
  const [expanded, setExpanded] = useState(false);
  const [version, setVersion] = useState(device.osVersion ?? '');

  const canCheckVersion = Boolean(device.cpeVendor && device.cpeProduct);
  const vulnCount = device.vulnerabilities.length;
  const hasCritical = device.vulnerabilities.some(
    (v) => v.severity === 'CRITICAL' || v.kev
  );

  const handleVersionLookup = () => {
    const value = version.trim();
    if (!value || !canCheckVersion) return;
    setExpanded(true);
    onSearchVersion(device, value);
  };

  return (
    <View style={styles.card}>
      <Pressable
        style={styles.header}
        onPress={() => setExpanded((prev) => !prev)}
      >
        <View style={styles.headerLeft}>
          <View style={styles.titleRow}>
            <View style={styles.categoryBadge}>
              <Text style={styles.categoryText}>
                {CATEGORY_LABEL[device.category]}
              </Text>
            </View>
            <Text style={styles.ipText}>{device.ip}</Text>
          </View>
          <Text style={styles.deviceName} numberOfLines={2}>
            {device.name}
          </Text>
          {device.model || device.osVersion ? (
            <Text style={styles.metaText} numberOfLines={1}>
              {device.model ? `Modelo: ${device.model}` : ''}
              {device.model && device.osVersion ? ' · ' : ''}
              {device.osVersion ? `${device.versionOf ?? 'Versión'}: ${device.osVersion}` : ''}
            </Text>
          ) : null}
        </View>

        <View style={styles.statusContainer}>
          {device.vulnStatus === 'loading' ? (
            <ActivityIndicator size="small" color="#2563EB" />
          ) : device.vulnStatus === 'done' && vulnCount > 0 ? (
            <View
              style={[
                styles.vulnPill,
                hasCritical ? styles.vulnPillCritical : styles.vulnPillWarn,
              ]}
            >
              <Text
                style={[
                  styles.vulnPillText,
                  hasCritical
                    ? styles.vulnPillTextCritical
                    : styles.vulnPillTextWarn,
                ]}
              >
                {vulnCount} CVE{vulnCount === 1 ? '' : 's'}
              </Text>
            </View>
          ) : device.vulnStatus === 'done' ? (
            <View style={styles.vulnPillOk}>
              <Text style={styles.vulnPillTextOk}>Sin CVEs</Text>
            </View>
          ) : device.vulnStatus === 'error' ? (
            <View style={styles.vulnPillNeutral}>
              <Text style={styles.vulnPillTextNeutral}>Error</Text>
            </View>
          ) : (
            <View style={styles.vulnPillNeutral}>
              <Text style={styles.vulnPillTextNeutral}>
                {canCheckVersion ? 'Ingresar versión' : 'Sin soporte'}
              </Text>
            </View>
          )}
          <Text style={styles.chevron}>{expanded ? '▲' : '▼'}</Text>
        </View>
      </Pressable>

      {expanded ? (
        <View style={styles.body}>
          <View style={styles.modelSearchRow}>
            <TextInput
              style={styles.modelInput}
              placeholder={
                canCheckVersion
                  ? 'Versión exacta (ej. 15.4.1)'
                  : 'No hay soporte de versión para este equipo'
              }
              placeholderTextColor="#9CA3AF"
              value={version}
              onChangeText={setVersion}
              onSubmitEditing={handleVersionLookup}
              editable={canCheckVersion}
              returnKeyType="search"
              autoCapitalize="none"
            />
            <Pressable
              style={[styles.searchBtn, !canCheckVersion && styles.searchBtnDisabled]}
              onPress={handleVersionLookup}
              disabled={!canCheckVersion || device.vulnStatus === 'loading'}
            >
              <Text style={styles.searchBtnText}>Buscar</Text>
            </Pressable>
          </View>

          <Text style={styles.versionNote}>
            Solo se muestran CVEs que afectan a la versión que ingresás. Si tu
            equipo está actualizado, NVD no devuelve los que ya están parchados.
          </Text>

          {device.vulnError ? (
            <Text style={styles.errorText}>
              No se pudo consultar: {device.vulnError}
            </Text>
          ) : null}

          {device.vulnStatus === 'loading' ? (
            <Text style={styles.loadingText}>
              Consultando CVEs para esta versión...
            </Text>
          ) : device.vulnStatus === 'done' && vulnCount === 0 ? (
            <Text style={styles.emptyText}>
              NVD no reporta CVEs que afecten a la versión {device.osVersion}.
            </Text>
          ) : (
            <View style={styles.vulnList}>
              {device.vulnerabilities.map((vuln) => {
                const colors = SEVERITY_COLORS[vuln.severity];
                return (
                  <Pressable
                    key={vuln.id}
                    style={styles.vulnItem}
                    onPress={() => Linking.openURL(vuln.url)}
                  >
                    <View style={styles.vulnHeaderRow}>
                      <Text style={styles.cveId}>{vuln.id}</Text>
                      <View style={styles.badgesRow}>
                        {vuln.kev ? (
                          <View style={styles.kevBadge}>
                            <Text style={styles.kevText}>KEV</Text>
                          </View>
                        ) : null}
                        <View
                          style={[
                            styles.severityBadge,
                            { backgroundColor: colors.bg },
                          ]}
                        >
                          <Text
                            style={[styles.severityText, { color: colors.text }]}
                          >
                            {vuln.cvss !== null
                              ? `${vuln.cvss.toFixed(1)} ${vuln.severity}`
                              : vuln.severity}
                          </Text>
                        </View>
                      </View>
                    </View>
                    <Text style={styles.vulnSummary} numberOfLines={3}>
                      {vuln.summary}
                    </Text>
                    {vuln.affectedVersions[0] ? (
                      <Text style={styles.vulnAffected}>
                        Afecta: {vuln.affectedVersions[0]}
                      </Text>
                    ) : null}
                    <Text style={styles.vulnSource}>
                      {vuln.published ? `Publicado: ${vuln.published} · ` : ''}
                      {vuln.source}
                      {' · Ver en NVD →'}
                    </Text>
                  </Pressable>
                );
              })}
            </View>
          )}
        </View>
      ) : null}
    </View>
  );
}

const styles = StyleSheet.create({
  card: {
    backgroundColor: '#FFFFFF',
    borderRadius: 14,
    borderWidth: 1,
    borderColor: '#E5E7EB',
    marginBottom: 12,
    overflow: 'hidden',
  },
  header: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'flex-start',
    padding: 14,
    gap: 10,
  },
  headerLeft: {
    flex: 1,
    gap: 4,
  },
  titleRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    flexWrap: 'wrap',
  },
  categoryBadge: {
    backgroundColor: '#EFF6FF',
    paddingHorizontal: 8,
    paddingVertical: 2,
    borderRadius: 6,
  },
  categoryText: {
    fontSize: 11,
    fontWeight: '700',
    color: '#1D4ED8',
  },
  ipText: {
    fontSize: 13,
    fontWeight: '600',
    color: '#374151',
    fontVariant: ['tabular-nums'],
  },
  deviceName: {
    fontSize: 15,
    fontWeight: '700',
    color: '#111827',
  },
  metaText: {
    fontSize: 12,
    color: '#6B7280',
  },
  statusContainer: {
    alignItems: 'flex-end',
    gap: 6,
  },
  vulnPill: {
    paddingHorizontal: 10,
    paddingVertical: 4,
    borderRadius: 999,
  },
  vulnPillCritical: {
    backgroundColor: '#FEE2E2',
  },
  vulnPillWarn: {
    backgroundColor: '#FFEDD5',
  },
  vulnPillOk: {
    backgroundColor: '#DCFCE7',
    paddingHorizontal: 10,
    paddingVertical: 4,
    borderRadius: 999,
  },
  vulnPillNeutral: {
    backgroundColor: '#F3F4F6',
    paddingHorizontal: 10,
    paddingVertical: 4,
    borderRadius: 999,
  },
  vulnPillText: {
    fontSize: 12,
    fontWeight: '700',
  },
  vulnPillTextCritical: {
    color: '#B91C1C',
  },
  vulnPillTextWarn: {
    color: '#C2410C',
  },
  vulnPillTextOk: {
    fontSize: 12,
    fontWeight: '700',
    color: '#15803D',
  },
  vulnPillTextNeutral: {
    fontSize: 12,
    fontWeight: '600',
    color: '#6B7280',
  },
  chevron: {
    fontSize: 10,
    color: '#9CA3AF',
  },
  body: {
    borderTopWidth: 1,
    borderTopColor: '#F3F4F6',
    padding: 14,
    gap: 10,
    backgroundColor: '#FAFAFA',
  },
  modelSearchRow: {
    flexDirection: 'row',
    gap: 8,
  },
  modelInput: {
    flex: 1,
    backgroundColor: '#FFFFFF',
    borderWidth: 1,
    borderColor: '#D1D5DB',
    borderRadius: 8,
    paddingHorizontal: 10,
    paddingVertical: 8,
    fontSize: 13,
    color: '#111827',
  },
  searchBtn: {
    backgroundColor: '#111827',
    paddingHorizontal: 14,
    justifyContent: 'center',
    borderRadius: 8,
  },
  searchBtnDisabled: {
    backgroundColor: '#9CA3AF',
  },
  searchBtnText: {
    color: '#FFFFFF',
    fontSize: 13,
    fontWeight: '600',
  },
  versionNote: {
    fontSize: 11,
    color: '#4B5563',
    backgroundColor: '#EEF2FF',
    paddingHorizontal: 10,
    paddingVertical: 7,
    borderRadius: 8,
    lineHeight: 16,
  },
  loadingText: {
    fontSize: 13,
    color: '#2563EB',
  },
  emptyText: {
    fontSize: 13,
    color: '#15803D',
  },
  errorText: {
    fontSize: 13,
    color: '#DC2626',
  },
  vulnList: {
    gap: 8,
  },
  vulnItem: {
    backgroundColor: '#FFFFFF',
    borderWidth: 1,
    borderColor: '#E5E7EB',
    borderRadius: 10,
    padding: 10,
    gap: 4,
  },
  vulnHeaderRow: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    gap: 8,
  },
  cveId: {
    fontSize: 13,
    fontWeight: '700',
    color: '#111827',
  },
  badgesRow: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 6,
  },
  kevBadge: {
    backgroundColor: '#7F1D1D',
    paddingHorizontal: 6,
    paddingVertical: 2,
    borderRadius: 4,
  },
  kevText: {
    fontSize: 10,
    fontWeight: '800',
    color: '#FFFFFF',
  },
  severityBadge: {
    paddingHorizontal: 7,
    paddingVertical: 2,
    borderRadius: 4,
  },
  severityText: {
    fontSize: 11,
    fontWeight: '700',
  },
  vulnSummary: {
    fontSize: 12,
    color: '#374151',
    lineHeight: 17,
  },
  vulnAffected: {
    fontSize: 11,
    color: '#7C2D12',
    fontWeight: '600',
  },
  vulnSource: {
    fontSize: 11,
    color: '#6B7280',
    marginTop: 2,
  },
});
