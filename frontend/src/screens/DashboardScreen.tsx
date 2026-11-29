import React from 'react';
import {
  ActivityIndicator,
  RefreshControl,
  ScrollView,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';
import { MaterialCommunityIcons } from '@expo/vector-icons';
import { Colors } from '../theme/colors';
import {
  AuthUser,
  DashboardStats,
  DocumentItem,
  ScanPolicy,
} from '../types/api';

interface DashboardScreenProps {
  user: AuthUser;
  stats: DashboardStats;
  recentDocs: DocumentItem[];
  activePolicy: ScanPolicy | null;
  loading: boolean;
  onRefresh: () => void;
  onOpenScan: () => void;
  onSelectDocument: (docId: string) => void;
  onViewAllDocuments: () => void;
  onOpenPolicies: () => void;
}

export const DashboardScreen: React.FC<DashboardScreenProps> = ({
  user,
  stats,
  recentDocs,
  activePolicy,
  loading,
  onRefresh,
  onOpenScan,
  onSelectDocument,
  onViewAllDocuments,
  onOpenPolicies,
}) => {
  return (
    <ScrollView
      style={styles.container}
      contentContainerStyle={styles.content}
      refreshControl={<RefreshControl refreshing={loading} onRefresh={onRefresh} />}
    >
      {/* Hero Banner */}
      <View style={styles.heroCard}>
        <Text style={styles.heroGreeting}>Welcome back, {user.name}</Text>
        <Text style={styles.heroTitle}>Zero-Knowledge PII Guard</Text>
        <Text style={styles.heroSubtitle}>
          Scan documents, review flagged entities, and download verified sanitized files.
        </Text>
        <TouchableOpacity style={styles.heroButton} onPress={onOpenScan}>
          <MaterialCommunityIcons
            name="file-upload-outline"
            size={18}
            color={Colors.primary}
          />
          <Text style={styles.heroButtonText}>Scan New Document</Text>
        </TouchableOpacity>
      </View>

      {/* Stats Grid */}
      <View style={styles.statsGrid}>
        <View style={styles.statCard}>
          <Text style={styles.statValue}>{stats.total_documents}</Text>
          <Text style={styles.statLabel}>Documents</Text>
        </View>
        <View style={styles.statCard}>
          <Text style={[styles.statValue, { color: Colors.error }]}>
            {stats.pii_detected}
          </Text>
          <Text style={styles.statLabel}>PII Detected</Text>
        </View>
        <View style={styles.statCard}>
          <Text style={[styles.statValue, { color: Colors.tertiary }]}>
            {stats.protected_sanitized}
          </Text>
          <Text style={styles.statLabel}>Sanitized</Text>
        </View>
        <View style={styles.statCard}>
          <Text style={[styles.statValue, { color: Colors.primary }]}>
            {stats.completed_scans}
          </Text>
          <Text style={styles.statLabel}>Scans Completed</Text>
        </View>
      </View>

      {/* Active Policy Banner */}
      <TouchableOpacity style={styles.policyCard} onPress={onOpenPolicies}>
        <View style={styles.policyLeft}>
          <View style={styles.policyIcon}>
            <MaterialCommunityIcons name="tune" size={18} color={Colors.primary} />
          </View>
          <View style={{ flex: 1 }}>
            <Text style={styles.policyTitle}>
              {activePolicy ? activePolicy.name : 'Default Scan Policy'}
            </Text>
            <Text style={styles.policyDesc} numberOfLines={1}>
              {activePolicy?.description || 'Tap to configure PII scan policies'}
            </Text>
          </View>
        </View>
        <MaterialCommunityIcons
          name="chevron-right"
          size={20}
          color={Colors.secondary}
        />
      </TouchableOpacity>

      {/* Recent Scans */}
      <View style={styles.sectionHeader}>
        <Text style={styles.sectionTitle}>Recent Scans</Text>
        <TouchableOpacity onPress={onViewAllDocuments}>
          <Text style={styles.sectionLink}>View Vault</Text>
        </TouchableOpacity>
      </View>

      {loading && recentDocs.length === 0 ? (
        <ActivityIndicator style={{ marginTop: 24 }} color={Colors.primary} />
      ) : recentDocs.length === 0 ? (
        <View style={styles.emptyBox}>
          <MaterialCommunityIcons
            name="file-document-outline"
            size={32}
            color={Colors.outline}
          />
          <Text style={styles.emptyText}>No scanned documents yet</Text>
        </View>
      ) : (
        <View style={{ gap: 10 }}>
          {recentDocs.map((doc) => {
            const name = doc.file_name || doc.fileName || 'Document';
            const size = doc.file_size_label || doc.fileSizeLabel || '';
            const isSanitized = doc.status === 'sanitized';
            return (
              <TouchableOpacity
                key={doc.id}
                style={styles.docCard}
                onPress={() => onSelectDocument(doc.id)}
              >
                <View
                  style={[
                    styles.docIcon,
                    {
                      backgroundColor: isSanitized
                        ? Colors.secondaryFixed
                        : Colors.errorContainer,
                    },
                  ]}
                >
                  <MaterialCommunityIcons
                    name={isSanitized ? 'shield-check' : 'file-alert'}
                    size={20}
                    color={isSanitized ? Colors.primary : Colors.error}
                  />
                </View>
                <View style={{ flex: 1 }}>
                  <Text style={styles.docName} numberOfLines={1}>
                    {name}
                  </Text>
                  <Text style={styles.docMeta}>
                    {size ? `${size} · ` : ''}
                    {doc.status.toUpperCase()}
                  </Text>
                </View>
                <MaterialCommunityIcons
                  name="chevron-right"
                  size={20}
                  color={Colors.outline}
                />
              </TouchableOpacity>
            );
          })}
        </View>
      )}
    </ScrollView>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: Colors.surface },
  content: { padding: 16, gap: 16, paddingBottom: 32 },
  heroCard: {
    backgroundColor: Colors.primaryContainer,
    borderRadius: 20,
    padding: 20,
    gap: 8,
  },
  heroGreeting: { fontSize: 12, fontWeight: '600', color: Colors.primaryFixed },
  heroTitle: { fontSize: 20, fontWeight: '700', color: Colors.onPrimary },
  heroSubtitle: { fontSize: 12, color: Colors.primaryFixed, lineHeight: 18 },
  heroButton: {
    marginTop: 6,
    backgroundColor: Colors.surfaceContainerLowest,
    height: 44,
    borderRadius: 12,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
  },
  heroButtonText: { fontSize: 14, fontWeight: '700', color: Colors.primary },
  statsGrid: { flexDirection: 'row', flexWrap: 'wrap', gap: 10 },
  statCard: {
    width: '48.5%',
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 16,
    padding: 14,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
  },
  statValue: { fontSize: 22, fontWeight: '700', color: Colors.onSurface },
  statLabel: { fontSize: 12, color: Colors.secondary, marginTop: 2 },
  policyCard: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 16,
    padding: 14,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  policyLeft: { flexDirection: 'row', alignItems: 'center', gap: 12, flex: 1 },
  policyIcon: {
    width: 38,
    height: 38,
    borderRadius: 10,
    backgroundColor: Colors.primaryFixed,
    alignItems: 'center',
    justifyContent: 'center',
  },
  policyTitle: { fontSize: 14, fontWeight: '700', color: Colors.onSurface },
  policyDesc: { fontSize: 12, color: Colors.secondary },
  sectionHeader: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  sectionTitle: { fontSize: 16, fontWeight: '700', color: Colors.onSurface },
  sectionLink: { fontSize: 13, fontWeight: '600', color: Colors.primary },
  emptyBox: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 16,
    padding: 28,
    alignItems: 'center',
    gap: 8,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
  },
  emptyText: { fontSize: 13, color: Colors.secondary },
  docCard: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 16,
    padding: 14,
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
  },
  docIcon: {
    width: 42,
    height: 42,
    borderRadius: 12,
    alignItems: 'center',
    justifyContent: 'center',
  },
  docName: { fontSize: 14, fontWeight: '600', color: Colors.onSurface },
  docMeta: { fontSize: 11, color: Colors.secondary, marginTop: 2 },
});
