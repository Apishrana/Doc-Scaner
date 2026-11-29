import React, { useState } from 'react';
import {
  ActivityIndicator,
  Alert,
  ScrollView,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';

import { Colors } from '../theme/colors';
import { RedactionConfig, RedactionMode } from '../types/api';

interface RedactionSettingsScreenProps {
  defaultFileName: string;
  redactedCount: number;
  onGenerate: (config: RedactionConfig) => Promise<void>;
  onCancel: () => void;
}

const RedactionOptions: { mode: RedactionMode; title: string; description: string }[] = [
  { mode: 'blackout', title: 'Blackout', description: 'Permanently cover selected regions with black.' },
  { mode: 'mask', title: 'Mask', description: 'Replace selected text with its masked representation.' },
  { mode: 'remove', title: 'Remove', description: 'Remove selected text and cover the region.' },
];

export const RedactionSettingsScreen: React.FC<RedactionSettingsScreenProps> = ({
  defaultFileName,
  redactedCount,
  onGenerate,
  onCancel,
}) => {
  const [mode, setMode] = useState<RedactionMode>('blackout');
  const [busy, setBusy] = useState(false);

  const handleSubmit = async () => {
    setBusy(true);
    try {
      await onGenerate({ mode });
    } catch (error) {
      Alert.alert('Redaction failed', error instanceof Error ? error.message : 'Could not sanitize this document.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <ScrollView style={styles.container} contentContainerStyle={styles.content}>
      <Text style={styles.heading}>Redaction method</Text>
      {RedactionOptions.map((option) => (
        <TouchableOpacity
          key={option.mode}
          accessibilityRole="radio"
          accessibilityState={{ selected: mode === option.mode }}
          style={[styles.card, mode === option.mode && styles.cardSelected]}
          onPress={() => setMode(option.mode)}
        >
          <Text style={styles.cardTitle}>{option.title}</Text>
          <Text style={styles.cardDesc}>{option.description}</Text>
        </TouchableOpacity>
      ))}

      <View style={styles.summary}>
        <Text style={styles.summaryTitle}>Sanitized copy</Text>
        <Text style={styles.summaryText}>{defaultFileName}</Text>
        <Text style={styles.summaryText}>{redactedCount} detections marked for redaction</Text>
        <Text style={styles.summaryNote}>Your original document stays unchanged.</Text>
      </View>

      <TouchableOpacity
        style={[styles.primaryBtn, busy && styles.disabled]}
        disabled={busy || redactedCount === 0}
        onPress={() => void handleSubmit()}
      >
        {busy ? (
          <ActivityIndicator color={Colors.onPrimary} />
        ) : (
          <Text style={styles.primaryBtnText}>Create sanitized copy</Text>
        )}
      </TouchableOpacity>

      <TouchableOpacity style={styles.cancelBtn} disabled={busy} onPress={onCancel}>
        <Text style={styles.cancelText}>Back to PII review</Text>
      </TouchableOpacity>
    </ScrollView>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: Colors.surface },
  content: { padding: 16, gap: 12, paddingBottom: 36 },
  heading: { fontSize: 15, fontWeight: '700', color: Colors.onSurface, marginTop: 4 },
  card: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 14,
    padding: 14,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    gap: 4,
  },
  cardSelected: { borderColor: Colors.primary, borderWidth: 2 },
  cardTitle: { fontSize: 14, fontWeight: '700', color: Colors.onSurface },
  cardDesc: { fontSize: 12, color: Colors.secondary, lineHeight: 18 },
  summary: {
    backgroundColor: Colors.surfaceContainerLow,
    borderRadius: 14,
    padding: 14,
    gap: 5,
  },
  summaryTitle: { fontSize: 13, fontWeight: '700', color: Colors.onSurface },
  summaryText: { fontSize: 12, color: Colors.onSurfaceVariant },
  summaryNote: { fontSize: 12, color: Colors.tertiary, marginTop: 4 },
  primaryBtn: {
    height: 48,
    borderRadius: 12,
    backgroundColor: Colors.primaryContainer,
    alignItems: 'center',
    justifyContent: 'center',
    marginTop: 6,
  },
  disabled: { opacity: 0.6 },
  primaryBtnText: { fontSize: 14, fontWeight: '700', color: Colors.onPrimary },
  cancelBtn: { height: 42, alignItems: 'center', justifyContent: 'center' },
  cancelText: { fontSize: 13, fontWeight: '600', color: Colors.secondary },
});
