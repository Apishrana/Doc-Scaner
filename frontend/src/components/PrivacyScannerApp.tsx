import React, { useCallback, useEffect, useState } from 'react';
import {
  ActivityIndicator,
  Alert,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';
import { StatusBar } from 'expo-status-bar';
import { SafeAreaProvider, SafeAreaView } from 'react-native-safe-area-context';
import { MaterialCommunityIcons } from '@expo/vector-icons';
import { Colors } from '../theme/colors';
import {
  AuditLogRecord,
  AuthUser,
  DashboardStats,
  DocumentItem,
  PIIAction,
  PIIDetection,
  RedactionConfig,
  RedactionOutput,
  ScanJob,
  ScanPolicy,
} from '../types/api';
import {
  bulkUpdateDetections,
  clearStoredToken,
  generateSanitizedDocument,
  getDashboardStats,
  getDocumentDetails,
  getMe,
  getRecentScans,
  initApiConfig,
  listPolicies,
  setUnauthorizedHandler,
  startDocumentScan,
  getScanJob,
  updateDetectionAction,
} from '../api/client';
import { AuthScreen } from '../screens/AuthScreen';
import { DashboardScreen } from '../screens/DashboardScreen';
import { DocumentsVaultScreen } from '../screens/DocumentsVaultScreen';
import { ActivityAuditScreen } from '../screens/ActivityAuditScreen';
import { ProfileSettingsScreen } from '../screens/ProfileSettingsScreen';
import { DocumentDetailsScreen } from '../screens/DocumentDetailsScreen';
import { PIIReviewScreen } from '../screens/PIIReviewScreen';
import { RedactionSettingsScreen } from '../screens/RedactionSettingsScreen';
import { SanitizedPreviewScreen } from '../screens/SanitizedPreviewScreen';
import { ScanModal } from '../screens/ScanModal';

type Route =
  | 'dashboard'
  | 'documents'
  | 'activity'
  | 'profile'
  | 'document-details'
  | 'pii-review'
  | 'redaction-settings'
  | 'sanitized-preview';

const EMPTY_STATS: DashboardStats = {
  total_documents: 0,
  completed_scans: 0,
  pii_detected: 0,
  protected_sanitized: 0,
  avg_accuracy: 0,
};

export default function App() {
  const [booting, setBooting] = useState(true);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [sessionNotice, setSessionNotice] = useState<string | null>(null);
  const [route, setRoute] = useState<Route>('dashboard');

  const [stats, setStats] = useState<DashboardStats>(EMPTY_STATS);
  const [recentDocs, setRecentDocs] = useState<DocumentItem[]>([]);
  const [policies, setPolicies] = useState<ScanPolicy[]>([]);
  const [activePolicyId, setActivePolicyId] = useState<string | null>(null);
  const [loadingWorkspace, setLoadingWorkspace] = useState(false);

  const [activeDoc, setActiveDoc] = useState<DocumentItem | null>(null);
  const [documentLoading, setDocumentLoading] = useState(false);
  const [documentError, setDocumentError] = useState<string | null>(null);
  const [activeJob, setActiveJob] = useState<ScanJob | null>(null);
  const [detections, setDetections] = useState<PIIDetection[]>([]);
  const [latestRedaction, setLatestRedaction] = useState<RedactionOutput | null>(null);
  const [auditTrail, setAuditTrail] = useState<AuditLogRecord[]>([]);

  const [scanOpen, setScanOpen] = useState(false);

  const handleLogout = useCallback(async (notice?: string) => {
    await clearStoredToken();
    setUser(null);
    setActiveDoc(null);
    setActiveJob(null);
    setDetections([]);
    setLatestRedaction(null);
    setRoute('dashboard');
    setSessionNotice(notice ?? null);
  }, []);

  useEffect(() => {
    setUnauthorizedHandler(() => {
      void handleLogout('Session expired. Please sign in.');
    });
    return () => setUnauthorizedHandler(null);
  }, [handleLogout]);

  useEffect(() => {
    void (async () => {
      try {
        const { token } = await initApiConfig();
        if (token) {
          const me = await getMe();
          setUser(me);
        }
      } catch {
        await clearStoredToken();
      } finally {
        setBooting(false);
      }
    })();
  }, []);

  const refreshWorkspace = useCallback(async () => {
    setLoadingWorkspace(true);
    try {
      const [sRes, rRes, pRes] = await Promise.allSettled([
        getDashboardStats(),
        getRecentScans(10),
        listPolicies(),
      ]);
      if (sRes.status === 'fulfilled') setStats(sRes.value);
      if (rRes.status === 'fulfilled') setRecentDocs(rRes.value);
      if (pRes.status === 'fulfilled') {
        setPolicies(pRes.value);
        setActivePolicyId((prev) =>
          prev && pRes.value.some((p) => p.id === prev)
            ? prev
            : pRes.value[0]?.id ?? null
        );
      }
    } finally {
      setLoadingWorkspace(false);
    }
  }, []);

  useEffect(() => {
    if (user) {
      void refreshWorkspace();
    }
  }, [user, refreshWorkspace]);

  const openDocument = async (documentOrId: DocumentItem | string) => {
    const selectedDocument = typeof documentOrId === 'string'
      ? recentDocs.find((document) => document.id === documentOrId) ?? null
      : documentOrId;
    const docId = typeof documentOrId === 'string' ? documentOrId : documentOrId.id;
    if (selectedDocument) setActiveDoc(selectedDocument);
    setActiveJob(null);
    setDetections([]);
    setLatestRedaction(null);
    setAuditTrail([]);
    setDocumentError(null);
    setDocumentLoading(true);
    setRoute('document-details');
    try {
      const res = await getDocumentDetails(docId);
      setActiveDoc(res.document);
      setActiveJob(res.latest_scan_job);
      setDetections(res.detections || []);
      setLatestRedaction(res.latest_redaction);
      setAuditTrail(res.audit_trail || []);
    } catch (err: unknown) {
      setDocumentError(err instanceof Error ? err.message : 'Unable to load document.');
    } finally {
      setDocumentLoading(false);
    }
  };

  const handleRescan = async () => {
    if (!activeDoc) return;
    try {
      const activePol =
        policies.find((p) => p.id === activePolicyId) ??
        policies.find((p) => p.is_active || p.isActive) ??
        policies[0];
      let job = await startDocumentScan(activeDoc.id, activePol?.id);
      while (job.status === 'queued' || job.status === 'processing') {
        await new Promise((r) => setTimeout(r, 800));
        const res = await getScanJob(job.id);
        job = res.scan_job ?? (res as unknown as ScanJob);
      }
      if (job.status === 'failed') {
        throw new Error(job.error_message || 'Re-scan failed.');
      }
      await openDocument(activeDoc.id);
      await refreshWorkspace();
    } catch (err: unknown) {
      Alert.alert('Re-scan Failed', err instanceof Error ? err.message : 'Error');
    }
  };

  const handleUpdateAction = async (detectionId: string, action: PIIAction) => {
    const previous = detections;
    setDetections((prev) =>
      prev.map((d) => (d.id === detectionId ? { ...d, action } : d))
    );
    if (activeJob) {
      try {
        await updateDetectionAction(activeJob.id, detectionId, action);
      } catch (err: unknown) {
        setDetections(previous);
        Alert.alert('Update Failed', err instanceof Error ? err.message : 'Could not update detection.');
      }
    }
  };

  const handleBulkAction = async (action: PIIAction) => {
    const previous = detections;
    const detectionIds = detections.map((d) => d.id).filter(Boolean);
    setDetections((prev) => prev.map((d) => ({ ...d, action })));
    if (activeJob && detectionIds.length > 0) {
      try {
        await bulkUpdateDetections(activeJob.id, action, detectionIds);
      } catch (err: unknown) {
        setDetections(previous);
        Alert.alert('Update Failed', err instanceof Error ? err.message : 'Could not update detections.');
      }
    }
  };

  const handleGenerateSanitized = async (config: RedactionConfig) => {
    if (!activeJob || !activeDoc) return;
    const red = await generateSanitizedDocument(activeJob.id, config);
    setLatestRedaction(red);
    setRoute('sanitized-preview');
    await refreshWorkspace();
  };

  if (booting) {
    return (
      <SafeAreaProvider>
        <View style={styles.bootCenter}>
          <ActivityIndicator size="large" color={Colors.primary} />
        </View>
      </SafeAreaProvider>
    );
  }

  if (!user) {
    return (
      <SafeAreaProvider>
        <StatusBar style="dark" />
        <SafeAreaView style={{ flex: 1, backgroundColor: Colors.surface }}>
          <AuthScreen
            sessionNotice={sessionNotice}
            onAuthenticated={(authed) => {
              setSessionNotice(null);
              setUser(authed);
            }}
          />
        </SafeAreaView>
      </SafeAreaProvider>
    );
  }

  const activePolicy =
    policies.find((p) => p.id === activePolicyId) ??
    policies.find((p) => p.is_active || p.isActive) ??
    policies[0] ??
    null;

  const isStack = [
    'document-details',
    'pii-review',
    'redaction-settings',
    'sanitized-preview',
  ].includes(route);

  const handleBack = () => {
    if (route === 'sanitized-preview') setRoute('document-details');
    else if (route === 'redaction-settings') setRoute('pii-review');
    else if (route === 'pii-review') setRoute('document-details');
    else setRoute('dashboard');
  };

  return (
    <SafeAreaProvider>
      <StatusBar style="dark" />
      <SafeAreaView style={styles.root} edges={['top', 'bottom']}>
        <View style={styles.header}>
          {isStack ? (
            <TouchableOpacity onPress={handleBack} style={styles.backIconBtn}>
              <MaterialCommunityIcons
                name="arrow-left"
                size={22}
                color={Colors.onSurface}
              />
            </TouchableOpacity>
          ) : (
            <MaterialCommunityIcons
              name="shield-lock"
              size={22}
              color={Colors.primary}
            />
          )}
          <Text style={styles.headerTitle}>Privacy Scanner</Text>
          <TouchableOpacity onPress={() => setScanOpen(true)}>
            <MaterialCommunityIcons
              name="plus-circle"
              size={26}
              color={Colors.primary}
            />
          </TouchableOpacity>
        </View>

        <View style={{ flex: 1 }}>
          {route === 'dashboard' && (
            <DashboardScreen
              user={user}
              stats={stats}
              recentDocs={recentDocs}
              activePolicy={activePolicy}
              loading={loadingWorkspace}
              onRefresh={() => void refreshWorkspace()}
              onOpenScan={() => setScanOpen(true)}
              onSelectDocument={(id) => void openDocument(id)}
              onViewAllDocuments={() => setRoute('documents')}
              onOpenPolicies={() => setRoute('profile')}
            />
          )}

          {route === 'documents' && (
            <DocumentsVaultScreen
              onSelectDocument={(document) => void openDocument(document)}
              onOpenScan={() => setScanOpen(true)}
            />
          )}

          {route === 'activity' && <ActivityAuditScreen />}

          {route === 'profile' && (
            <ProfileSettingsScreen
              user={user}
              policies={policies}
              activePolicy={activePolicy}
              onSelectPolicy={(policyId) => setActivePolicyId(policyId)}
              onRefreshPolicies={refreshWorkspace}
              onLogout={() => handleLogout()}
            />
          )}

          {route === 'document-details' && documentLoading && (
            <View style={{ flex: 1, alignItems: 'center', justifyContent: 'center', gap: 12 }}>
              <ActivityIndicator size="large" color={Colors.primary} />
              <Text style={{ color: Colors.onSurface }}>Loading document…</Text>
            </View>
          )}

          {route === 'document-details' && !documentLoading && documentError && (
            <View style={{ flex: 1, alignItems: 'center', justifyContent: 'center', padding: 24, gap: 12 }}>
              <Text style={{ color: Colors.error, fontWeight: '600', textAlign: 'center' }}>
                {documentError}
              </Text>
              {activeDoc && (
                <TouchableOpacity
                  onPress={() => void openDocument(activeDoc)}
                  style={{ backgroundColor: Colors.primary, borderRadius: 12, paddingHorizontal: 20, paddingVertical: 12 }}
                >
                  <Text style={{ color: Colors.onPrimary, fontWeight: '600' }}>Retry</Text>
                </TouchableOpacity>
              )}
            </View>
          )}

          {route === 'document-details' && !documentLoading && !documentError && activeDoc && (
            <DocumentDetailsScreen
              document={activeDoc}
              latestJob={activeJob}
              detections={detections}
              latestRedaction={latestRedaction}
              auditTrail={auditTrail}
              onReviewPii={() => setRoute('pii-review')}
              onOpenSanitizedPreview={() => setRoute('sanitized-preview')}
              onRescanDocument={() => void handleRescan()}
              onDeleted={() => {
                setActiveDoc(null);
                setRoute('documents');
                void refreshWorkspace();
              }}
            />
          )}

          {route === 'pii-review' && (
            <PIIReviewScreen
              detections={detections}
              onUpdateAction={(id, act) => void handleUpdateAction(id, act)}
              onBulkUpdate={(act) => void handleBulkAction(act)}
              onProceedToRedaction={() => setRoute('redaction-settings')}
            />
          )}

          {route === 'redaction-settings' && activeDoc && (
            <RedactionSettingsScreen
              defaultFileName={activeDoc.file_name || activeDoc.fileName || 'Document'}
              redactedCount={detections.filter((d) => d.action === 'redact').length}
              onGenerate={handleGenerateSanitized}
              onCancel={() => setRoute('pii-review')}
            />
          )}

          {route === 'sanitized-preview' && latestRedaction && (
            <SanitizedPreviewScreen
              redaction={latestRedaction}
              onReturnToVault={() => setRoute('documents')}
            />
          )}
        </View>

        {!isStack && (
          <View style={styles.tabBar}>
            {(
              [
                { id: 'dashboard', label: 'Home', icon: 'home-variant' },
                { id: 'documents', label: 'Vault', icon: 'folder-lock' },
                { id: 'activity', label: 'Activity', icon: 'history' },
                { id: 'profile', label: 'Profile', icon: 'account-cog' },
              ] as const
            ).map((tab) => {
              const active = route === tab.id;
              return (
                <TouchableOpacity
                  key={tab.id}
                  style={styles.tabItem}
                  onPress={() => setRoute(tab.id)}
                >
                  <MaterialCommunityIcons
                    name={tab.icon}
                    size={22}
                    color={active ? Colors.primary : Colors.secondary}
                  />
                  <Text
                    style={[
                      styles.tabLabel,
                      { color: active ? Colors.primary : Colors.secondary },
                    ]}
                  >
                    {tab.label}
                  </Text>
                </TouchableOpacity>
              );
            })}
          </View>
        )}

        <ScanModal
          visible={scanOpen}
          activePolicy={activePolicy}
          onClose={() => setScanOpen(false)}
          onScanComplete={(docId) => {
            setScanOpen(false);
            void refreshWorkspace();
            if (docId) void openDocument(docId);
          }}
        />
      </SafeAreaView>
    </SafeAreaProvider>
  );
}

const styles = StyleSheet.create({
  bootCenter: {
    flex: 1,
    backgroundColor: Colors.surface,
    alignItems: 'center',
    justifyContent: 'center',
  },
  root: { flex: 1, backgroundColor: Colors.surface },
  header: {
    height: 54,
    paddingHorizontal: 16,
    backgroundColor: Colors.surfaceContainerLowest,
    borderBottomWidth: 1,
    borderBottomColor: Colors.outlineVariant,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  backIconBtn: { padding: 4 },
  headerTitle: { fontSize: 17, fontWeight: '700', color: Colors.onSurface },
  tabBar: {
    height: 60,
    backgroundColor: Colors.surfaceContainerLowest,
    borderTopWidth: 1,
    borderTopColor: Colors.outlineVariant,
    flexDirection: 'row',
    alignItems: 'center',
  },
  tabItem: { flex: 1, alignItems: 'center', justifyContent: 'center', gap: 2 },
  tabLabel: { fontSize: 11, fontWeight: '600' },
});
