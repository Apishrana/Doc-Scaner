import React, { useState } from 'react';
import {
  ActivityIndicator,
  ScrollView,
  StyleSheet,
  Switch,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';
import { Colors } from '../theme/colors';
import { RedactionConfig, RedactionTechnique } from '../types/api';

interface RedactionSettingsScreenProps {
  defaultFileName: string;
  redactedCount: number;
  onGenerate: (config: RedactionConfig) => Promise<void>;
  onCancel: () => void;
}

export const RedactionSettingsScreen: React.FC<RedactionSettingsScreenProps> = ({
  defaultFileName,
  redactedCount,
  onGenerate,
  onCancel,
}) => {
  const [technique, setTechnique] = useState<RedactionTechnique>('blackout');
  const [redactConfirmed, setRedactConfirmed] = useState(true);
  const [stripMetadata, setStripMetadata] = useState(true);
  const [flattenLayers, setFlattenLayers] = useState(true);
  const [retainOcrSearch, setRetainOcrSearch] = useState(false);
  const [complianceWatermark, setComplianceWatermark] = useState(true);
  const [outputFileName, setOutputFileName] = useState(
    `${defaultFileName.replace(/\.[^/.]+$/, '')}_SANITIZED.pdf`
  );
  const [busy, setBusy] = useState(false);

  const handleSubmit = async () => {
    setBusy(true);
    try {
      await onGenerate({
        technique,
        redact_confirmed: redactConfirmed,
        strip_metadata: stripMetadata,
        flatten_layers: flattenLayers,
        retain_ocr_search: retainOcrSearch,
        output_file_name: outputFileName.trim() || 'sanitized_output.pdf',
        compliance_watermark: complianceWatermark,
      });
    } finally {
      setBusy(false);
    }
  };

  return (
    <ScrollView style={styles.container} contentContainerStyle={styles.content}>
      <Text style={styles.heading}>Masking Technique</Text>
      {(
        [
          {
            id: 'blackout',
            title: 'Permanent Blackout',
            desc: 'Solid opaque vector & pixel removal',
          },
          {
            id: 'masking',
            title: 'Character Masking',
            desc: 'Replaces sensitive strings with ••••••••',
          },
          {
            id: 'synthetic',
            title: 'Synthetic Replacement',
            desc: 'Deterministic dummy entity substitution',
          },
        ] as const
      ).map((opt) => (
        <TouchableOpacity
          key={opt.id}
          style={[
            styles.card,
            technique === opt.id && styles.cardSelected,
          ]}
          onPress={() => setTechnique(opt.id)}
        >
          <Text style={styles.cardTitle}>{opt.title}</Text>
          <Text style={styles.cardDesc}>{opt.desc}</Text>
        </TouchableOpacity>
      ))}

      <Text style={styles.heading}>Audit Scope & Output</Text>
      <View style={styles.switchList}>
        {[
          {
            label: `Redact Confirmed (${redactedCount})`,
            val: redactConfirmed,
            set: setRedactConfirmed,
          },
          { label: 'Strip Metadata / EXIF', val: stripMetadata, set: setStripMetadata },
          { label: 'Flatten PDF Layers', val: flattenLayers, set: setFlattenLayers },
          { label: 'Retain Clean OCR Search', val: retainOcrSearch, set: setRetainOcrSearch },
          { label: 'Compliance Watermark', val: complianceWatermark, set: setComplianceWatermark },
        ].map((row) => (
          <View key={row.label} style={styles.switchRow}>
            <Text style={styles.switchLabel}>{row.label}</Text>
            <Switch
              value={row.val}
              onValueChange={row.set}
              trackColor={{ false: Colors.surfaceContainerHighest, true: Colors.primary }}
            />
          </View>
        ))}
      </View>

      <View style={styles.fieldGroup}>
        <Text style={styles.label}>Sanitized Output Filename</Text>
        <TextInput
          style={styles.input}
          value={outputFileName}
          onChangeText={setOutputFileName}
        />
      </View>

      <TouchableOpacity
        style={styles.primaryBtn}
        disabled={busy}
        onPress={() => void handleSubmit()}
      >
        {busy ? (
          <ActivityIndicator color={Colors.onPrimary} />
        ) : (
          <Text style={styles.primaryBtnText}>
            Generate Sanitized Document ({redactedCount})
          </Text>
        )}
      </TouchableOpacity>

      <TouchableOpacity style={styles.cancelBtn} onPress={onCancel}>
        <Text style={styles.cancelText}>Back to PII Review</Text>
      </TouchableOpacity>
    </ScrollView>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: Colors.surface },
  content: { padding: 16, gap: 12, paddingBottom: 36 },
  heading: { fontSize: 13, fontWeight: '700', color: Colors.onSurface, marginTop: 4 },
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
  cardDesc: { fontSize: 12, color: Colors.secondary },
  switchList: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 14,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    paddingHorizontal: 14,
  },
  switchRow: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    paddingVertical: 10,
    borderBottomWidth: 1,
    borderBottomColor: Colors.surfaceContainer,
  },
  switchLabel: { fontSize: 13, fontWeight: '600', color: Colors.onSurface },
  fieldGroup: { gap: 6 },
  label: { fontSize: 12, fontWeight: '600', color: Colors.onSurfaceVariant },
  input: {
    height: 44,
    borderRadius: 12,
    backgroundColor: Colors.surfaceContainerLowest,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    paddingHorizontal: 12,
    fontSize: 13,
    color: Colors.onSurface,
  },
  primaryBtn: {
    height: 48,
    borderRadius: 12,
    backgroundColor: Colors.primaryContainer,
    alignItems: 'center',
    justifyContent: 'center',
    marginTop: 6,
  },
  primaryBtnText: { fontSize: 14, fontWeight: '700', color: Colors.onPrimary },
  cancelBtn: { height: 42, alignItems: 'center', justifyContent: 'center' },
  cancelText: { fontSize: 13, fontWeight: '600', color: Colors.secondary },
});
