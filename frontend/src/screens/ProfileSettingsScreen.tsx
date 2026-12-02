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
import { MaterialCommunityIcons } from '@expo/vector-icons';
import { Colors } from '../theme/colors';
import { AuthUser, PIIType, ScanPolicy } from '../types/api';
import {
  checkHealth,
  createPolicy,
  deletePolicy,
  listPiiTypes,
  updatePolicy,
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
  const [piiTypeError, setPiiTypeError] = useState<string | null>(null);
  const [health, setHealth] = useState<{ apiStatus: string; dbStatus: string } | null>(null);
  const [newName, setNewName] = useState('');
  const [newThreshold, setNewThreshold] = useState('90');
  const [newPiiTypeIds, setNewPiiTypeIds] = useState<number[]>([]);
  const [editingPolicyId, setEditingPolicyId] = useState<string | null>(null);
  const [editingPiiTypeIds, setEditingPiiTypeIds] = useState<number[]>([]);
  const [policyError, setPolicyError] = useState<string | null>(null);
  const [savingPolicy, setSavingPolicy] = useState(false);

  useEffect(() => {
    void listPiiTypes()
      .then((types) => {
        setPiiTypes(types);
        setNewPiiTypeIds(types.map((type) => Number(type.id)).filter(Number.isFinite));
      })
      .catch((error: unknown) => {
        setPiiTypeError(error instanceof Error ? error.message : 'Could not load PII types.');
      });
    void checkHealth().then(setHealth).catch(() => {});
  }, []);

  const toggleSelectedType = (
    selectedIds: number[],
    setSelectedIds: React.Dispatch<React.SetStateAction<number[]>>,
    typeId: number,
  ) => {
    setSelectedIds(
      selectedIds.includes(typeId)
        ? selectedIds.filter((id) => id !== typeId)
        : [...selectedIds, typeId],
    );
  };

  const selectAllTypes = (setSelectedIds: React.Dispatch<React.SetStateAction<number[]>>) => {
    setSelectedIds(piiTypes.map((type) => Number(type.id)).filter(Number.isFinite));
  };

  const renderPiiTypePicker = (
    selectedIds: number[],
    setSelectedIds: React.Dispatch<React.SetStateAction<number[]>>,
  ) => (
    <View style={styles.typePicker}>
      <View style={styles.rowBetween}>
        <Text style={styles.selectorTitle}>PII types to include</Text>
        <View style={styles.selectionActions}>
          <TouchableOpacity onPress={() => selectAllTypes(setSelectedIds)}>
            <Text style={styles.actionLink}>All</Text>
          </TouchableOpacity>
          <TouchableOpacity onPress={() => setSelectedIds([])}>
            <Text style={styles.actionLink}>Clear</Text>
          </TouchableOpacity>
        </View>
      </View>
      {piiTypes.map((type) => {
        const typeId = Number(type.id);
        const selected = selectedIds.includes(typeId);
        return (
          <TouchableOpacity
            key={type.id}
            style={styles.typeOption}
            onPress={() => toggleSelectedType(selectedIds, setSelectedIds, typeId)}
            accessibilityRole="checkbox"
            accessibilityState={{ checked: selected }}
          >
            <MaterialCommunityIcons
              name={selected ? 'checkbox-marked' : 'checkbox-blank-outline'}
              size={20}
              color={selected ? Colors.primary : Colors.outline}
            />
            <View style={styles.typeOptionText}>
              <Text style={styles.piiName}>{type.name}</Text>
              <Text style={styles.meta}>{type.description}</Text>
            </View>
          </TouchableOpacity>
        );
      })}
    </View>
  );

  const handleCreate = async () => {
    if (!newName.trim()) return;
    setPolicyError(null);
    setSavingPolicy(true);
    try {
      if (!newPiiTypeIds.length) throw new Error('Select at least one PII type.');
      const parsedThreshold = Number(newThreshold);
      if (!Number.isFinite(parsedThreshold) || parsedThreshold < 0 || parsedThreshold > 100) {
        throw new Error('Confidence must be between 0 and 100.');
      }
      const created = await createPolicy({
        name: newName.trim(),
        min_confidence: Number((parsedThreshold / 100).toFixed(2)),
        pii_type_ids: newPiiTypeIds,
      });
      setNewName('');
      await onRefreshPolicies();
      if (created.id) onSelectPolicy(created.id);
    } catch (error: unknown) {
      setPolicyError(error instanceof Error ? error.message : 'Failed to create policy.');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleStartEditing = (policy: ScanPolicy) => {
    setPolicyError(null);
    setEditingPolicyId(policy.id);
    setEditingPiiTypeIds((policy.pii_type_ids ?? []).map(Number).filter(Number.isFinite));
  };

  const handleSavePiiTypes = async (policyId: string) => {
    if (!editingPiiTypeIds.length) {
      setPolicyError('Select at least one PII type.');
      return;
    }
    setPolicyError(null);
    setSavingPolicy(true);
    try {
      await updatePolicy(policyId, { pii_type_ids: editingPiiTypeIds });
      setEditingPolicyId(null);
      await onRefreshPolicies();
    } catch (error: unknown) {
      setPolicyError(error instanceof Error ? error.message : 'Failed to update policy.');
    } finally {
      setSavingPolicy(false);
    }
  };

  const handleDeletePolicy = async (policyId: string) => {
    setPolicyError(null);
    try {
      await deletePolicy(policyId);
      await onRefreshPolicies();
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : 'Failed to delete policy.';
      setPolicyError(message);
      Alert.alert('Delete Policy Failed', message);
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
      {policyError && <Text accessibilityRole="alert" style={styles.policyError}>{policyError}</Text>}
      {policies.map((policy) => {
        const isActive = activePolicy?.id === policy.id || policy.is_active || policy.isActive;
        const isDefault = policy.is_system_default || policy.isSystemDefault;
        const confidence = policy.min_confidence ?? policy.confidence_threshold ?? policy.confidenceThreshold ?? 0.7;
        const confidencePercent = confidence <= 1 ? Math.round(confidence * 100) : Math.round(confidence);
        const includedNames = (policy.pii_type_ids ?? [])
          .map((id) => piiTypes.find((type) => Number(type.id) === Number(id))?.name)
          .filter((name): name is string => Boolean(name));
        const isEditing = editingPolicyId === policy.id;

        return (
          <View key={policy.id} style={[styles.card, isActive && styles.cardActive]}>
            <TouchableOpacity onPress={() => onSelectPolicy(policy.id)}>
              <View style={styles.rowBetween}>
                <Text style={styles.policyName}>{policy.name}</Text>
                <Text style={styles.policyBadge}>{policy.badge || `${confidencePercent}%`}</Text>
              </View>
              <Text style={styles.meta}>
                {policy.description || `Minimum confidence ${confidencePercent}%`}
              </Text>
              <Text style={styles.includedTypes}>
                Includes: {includedNames.length ? includedNames.join(', ') : 'No PII types selected'}
              </Text>
            </TouchableOpacity>

            {!isDefault && !isEditing && (
              <View style={styles.policyActions}>
                <TouchableOpacity onPress={() => handleStartEditing(policy)}>
                  <Text style={styles.actionLink}>Edit included PII</Text>
                </TouchableOpacity>
                <TouchableOpacity onPress={() => void handleDeletePolicy(policy.id)}>
                  <Text style={styles.deleteLink}>Delete Policy</Text>
                </TouchableOpacity>
              </View>
            )}

            {!isDefault && isEditing && (
              <>
                {renderPiiTypePicker(editingPiiTypeIds, setEditingPiiTypeIds)}
                <View style={styles.policyActions}>
                  <TouchableOpacity onPress={() => setEditingPolicyId(null)} disabled={savingPolicy}>
                    <Text style={styles.actionLink}>Cancel</Text>
                  </TouchableOpacity>
                  <TouchableOpacity
                    disabled={savingPolicy || !editingPiiTypeIds.length}
                    onPress={() => void handleSavePiiTypes(policy.id)}
                  >
                    <Text style={[styles.actionLink, (savingPolicy || !editingPiiTypeIds.length) && styles.disabledText]}>
                      {savingPolicy ? 'Saving…' : 'Save PII types'}
                    </Text>
                  </TouchableOpacity>
                </View>
              </>
            )}
          </View>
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
        {piiTypeError && <Text accessibilityRole="alert" style={styles.policyError}>{piiTypeError}</Text>}
        {renderPiiTypePicker(newPiiTypeIds, setNewPiiTypeIds)}
        <TouchableOpacity
          style={[styles.primaryBtn, (savingPolicy || !newName.trim() || !newPiiTypeIds.length) && styles.disabledButton]}
          disabled={savingPolicy || !newName.trim() || !newPiiTypeIds.length}
          onPress={() => void handleCreate()}
        >
          <Text style={styles.primaryBtnText}>{savingPolicy ? 'Saving…' : 'Create Policy'}</Text>
        </TouchableOpacity>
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
    gap: 8,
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
  rowBetween: { flexDirection: 'row', justifyContent: 'space-between', gap: 8 },
  policyName: { fontSize: 14, fontWeight: '700', color: Colors.onSurface },
  policyBadge: { fontSize: 12, fontWeight: '700', color: Colors.primary },
  meta: { fontSize: 12, color: Colors.secondary },
  includedTypes: { color: Colors.onSurfaceVariant, fontSize: 12, marginTop: 4 },
  policyActions: { flexDirection: 'row', justifyContent: 'space-between', marginTop: 6 },
  selectionActions: { flexDirection: 'row', gap: 16 },
  actionLink: { fontSize: 12, fontWeight: '700', color: Colors.primary },
  deleteLink: { fontSize: 12, fontWeight: '600', color: Colors.error },
  policyError: { fontSize: 12, color: Colors.error },
  disabledText: { opacity: 0.45 },
  disabledButton: { opacity: 0.5 },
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
  typePicker: { gap: 8, paddingTop: 6 },
  selectorTitle: { fontSize: 13, fontWeight: '700', color: Colors.onSurface },
  piiName: { fontSize: 13, fontWeight: '600', color: Colors.onSurface },
  typeOption: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 10,
    minHeight: 44,
    paddingVertical: 4,
  },
  typeOptionText: { flex: 1, gap: 2 },
});
