import React, { useEffect, useState } from 'react';
import {
  Alert,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';
import { Colors } from '../theme/colors';
import { AuthUser, PIIType, ScanPolicy } from '../types/api';
import {
  checkHealth,
  createPolicy,
  deletePolicy,
  listPiiTypes,
} from '../api/client';

interface ProfileSettingsScreenProps {
  user: AuthUser;
  policies: ScanPolicy[];
  activePolicy: ScanPolicy | null;
  onSelectPolicy: (policyId: string) => void;
  onRefreshPolicies: () => Promise<void>;
  onLogout: () => Promise<void>;
}

export const ProfileSettingsScreen: React.FC<ProfileSettingsScreenProps> = ({
  user,
  policies,
  activePolicy,
  onSelectPolicy,
  onRefreshPolicies,
  onLogout,
}) => {
  const [piiTypes, setPiiTypes] = useState<PIIType[]>([]);
  const [health, setHealth] = useState<{ apiStatus: string; dbStatus: string } | null>(
    null
  );
  const [newName, setNewName] = useState('');
  const [newThreshold, setNewThreshold] = useState('90');
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [savingPolicy, setSavingPolicy] = useState(false);

  useEffect(() => {
    void listPiiTypes().then(setPiiTypes).catch(() => {});
    void checkHealth().then(setHealth).catch(() => {});
  }, []);

  const handleActivate = (policyId: string) => {
    onSelectPolicy(policyId);
  };

  const handleCreate = async () => {
    if (!newName.trim()) return;
    setPolicyError(null);
    setSavingPolicy(true);
    try {
      const parsedThreshold = Number(newThreshold);
      if (!Number.isFinite(parsedThreshold) || parsedThreshold < 0 || parsedThreshold > 100) {
        throw new Error('Confidence must be between 0 and 100.');
      }
      const pct = parsedThreshold;
      const piiTypeIds = piiTypes
        .map((t) => Number(t.id))
        .filter((n) => Number.isFinite(n));
      const created = await createPolicy({
        name: newName.trim(),
        min_confidence: Number((pct / 100).toFixed(2)),
        pii_type_ids: piiTypeIds,
      });
      setNewName('');
      await onRefreshPolicies();
      if (created.id) onSelectPolicy(created.id);
    } catch (err: unknown) {
      setPolicyError(err instanceof Error ? err.message : 'Failed to create policy');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleDeletePolicy = async (policyId: string) => {
    setPolicyError(null);
    try {
      await deletePolicy(policyId);
      await onRefreshPolicies();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to delete policy';
      setPolicyError(msg);
      Alert.alert('Delete Policy Failed', msg);
    }
  };

  return (
    <ScrollView style={styles.container} contentContainerStyle={styles.content}>
      <View style={styles.card}>
        <Text style={styles.userName}>{user.name}</Text>
        <Text style={styles.userEmail}>{user.email}</Text>
        <TouchableOpacity style={styles.logoutBtn} onPress={() => void onLogout()}>
          <Text style={styles.logoutText}>Sign Out</Text>
        </TouchableOpacity>
      </View>

      <Text style={styles.heading}>Scan Policies</Text>
      {policies.map((p) => {
        const isActive = activePolicy?.id === p.id || p.is_active || p.isActive;
        const isDefault = p.is_system_default || p.isSystemDefault;
        const rawMin = p.min_confidence ?? p.confidence_threshold ?? p.confidenceThreshold ?? 0.7;
        const pct = rawMin <= 1 ? Math.round(rawMin * 100) : Math.round(rawMin);
        const handleDeletePolicy = async (policyId: string) => {
    setPolicyError(null);
    try {
      await deletePolicy(policyId);
      await onRefreshPolicies();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : 'Failed to delete policy';
      setPolicyError(msg);
      Alert.alert('Delete Policy Failed', msg);
    }
  };

  return (
          <TouchableOpacity
            key={p.id}
            style={[styles.card, isActive && styles.cardActive]}
            onPress={() => handleActivate(p.id)}
          >
            <View style={styles.rowBetween}>
              <Text style={styles.policyName}>{p.name}</Text>
              <Text style={styles.policyBadge}>{p.badge || `${pct}%`}</Text>
            </View>
            <Text style={styles.meta}>
              {p.description || `Minimum confidence ${pct}%`}
            </Text>
            {!isDefault && (
              <TouchableOpacity
                onPress={() => void handleDeletePolicy(p.id)}
              >
                <Text style={styles.deleteLink}>Delete Policy</Text>
              </TouchableOpacity>
            )}
          </TouchableOpacity>
        );
      })}

      <View style={styles.card}>
        <Text style={styles.policyName}>New Custom Policy</Text>
        <TextInput
          style={styles.input}
          placeholder="Policy name"
          value={newName}
          onChangeText={setNewName}
        />
        <TextInput
          style={styles.input}
          placeholder="Min confidence % (e.g. 90)"
          keyboardType="numeric"
          value={newThreshold}
          onChangeText={setNewThreshold}
        />
        {policyError && <Text accessibilityRole="alert" style={styles.policyError}>{policyError}</Text>}
        <TouchableOpacity
          style={[styles.primaryBtn, (savingPolicy || !newName.trim()) && { opacity: 0.55 }]}
          disabled={savingPolicy || !newName.trim()}
          onPress={() => void handleCreate()}
        >
          <Text style={styles.primaryBtnText}>{savingPolicy ? 'Saving…' : 'Create Policy'}</Text>
        </TouchableOpacity>
      </View>

      <Text style={styles.heading}>Supported PII Types ({piiTypes.length})</Text>
      <View style={styles.card}>
        {piiTypes.map((pt) => (
          <View key={pt.id} style={styles.piiRow}>
            <Text style={styles.piiName}>{pt.name}</Text>
            <Text style={styles.meta}>{pt.description}</Text>
          </View>
        ))}
      </View>

      <View style={styles.card}>
        <Text style={styles.policyName}>Backend Health</Text>
        <Text style={styles.meta}>
          API: {health?.apiStatus || 'checking...'} · DB: {health?.dbStatus || 'checking...'}
        </Text>
      </View>
    </ScrollView>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: Colors.surface },
  content: { padding: 16, gap: 12, paddingBottom: 36 },
  card: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 16,
    padding: 14,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    gap: 6,
  },
  cardActive: { borderColor: Colors.primary, borderWidth: 2 },
  userName: { fontSize: 17, fontWeight: '700', color: Colors.onSurface },
  userEmail: { fontSize: 13, color: Colors.primary },
  logoutBtn: {
    marginTop: 6,
    height: 40,
    borderRadius: 10,
    backgroundColor: Colors.errorContainer,
    alignItems: 'center',
    justifyContent: 'center',
  },
  logoutText: { fontSize: 13, fontWeight: '700', color: Colors.error },
  heading: { fontSize: 14, fontWeight: '700', color: Colors.onSurface, marginTop: 4 },
  rowBetween: { flexDirection: 'row', justifyContent: 'space-between' },
  policyName: { fontSize: 14, fontWeight: '700', color: Colors.onSurface },
  policyBadge: { fontSize: 12, fontWeight: '700', color: Colors.primary },
  meta: { fontSize: 12, color: Colors.secondary },
  deleteLink: { fontSize: 12, fontWeight: '600', color: Colors.error, marginTop: 4 },
  policyError: { fontSize: 12, color: Colors.error },
  input: {
    height: 42,
    borderRadius: 10,
    backgroundColor: Colors.surfaceContainerLow,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    paddingHorizontal: 12,
    fontSize: 13,
  },
  primaryBtn: {
    height: 42,
    borderRadius: 10,
    backgroundColor: Colors.primaryContainer,
    alignItems: 'center',
    justifyContent: 'center',
  },
  primaryBtnText: { fontSize: 13, fontWeight: '700', color: Colors.onPrimary },
  piiRow: { paddingVertical: 4 },
  piiName: { fontSize: 13, fontWeight: '600', color: Colors.onSurface },
});
