import React, { useEffect, useState } from 'react';
import {
  ActivityIndicator,
  Alert,
  ScrollView,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';
import * as Clipboard from 'expo-clipboard';
import { MaterialCommunityIcons } from '@expo/vector-icons';
import { Colors } from '../theme/colors';
import { DocumentSection, RedactionOutput } from '../types/api';
import {
  downloadAndShareProtectedFile,
  getSanitizedPreview,
} from '../api/client';

interface SanitizedPreviewScreenProps {
  redaction: RedactionOutput;
  onReturnToVault: () => void;
}

export const SanitizedPreviewScreen: React.FC<SanitizedPreviewScreenProps> = ({
  redaction,
  onReturnToVault,
}) => {
  const [sections, setSections] = useState<DocumentSection[]>([]);
  const [loading, setLoading] = useState(true);
  const [downloading, setDownloading] = useState(false);

  const fileName =
    redaction.output_file_name ||
    redaction.outputFileName ||
    'sanitized_document.pdf';
  const receiptId = redaction.receipt_id || redaction.receiptId || redaction.id;
  const redactedCount = redaction.redacted_count ?? redaction.redactedCount ?? 0;

  useEffect(() => {
    void (async () => {
      setLoading(true);
      try {
        const res = await getSanitizedPreview(redaction.id);
        setSections(res.sections || []);
      } catch {
        setSections([]);
      } finally {
        setLoading(false);
      }
    })();
  }, [redaction.id]);

  const handleDownload = async () => {
    setDownloading(true);
    try {
      await downloadAndShareProtectedFile(
        `/redactions/${redaction.id}/download`,
        fileName
      );
    } catch (err: unknown) {
      Alert.alert('Download Error', err instanceof Error ? err.message : 'Failed');
    } finally {
      setDownloading(false);
    }
  };

  const handleCopySha = async () => {
    if (!redaction.sha256) return;
    await Clipboard.setStringAsync(redaction.sha256);
    Alert.alert('Copied', 'SHA-256 hash copied to clipboard.');
  };

  return (
    <ScrollView style={styles.container} contentContainerStyle={styles.content}>
      <View style={styles.heroCard}>
        <MaterialCommunityIcons
          name="check-decagram"
          size={28}
          color={Colors.tertiary}
        />
        <Text style={styles.heroTitle}>Sanitized Document Ready</Text>
        <Text style={styles.heroSub}>
          {redactedCount} sensitive tokens redacted via{' '}
          {(redaction.mode || redaction.technique || 'blackout').toUpperCase()}
        </Text>
      </View>

      <View style={styles.card}>
        <Text style={styles.sectionTitle}>Sanitized Preview</Text>
        {loading ? (
          <ActivityIndicator color={Colors.primary} />
        ) : sections.length === 0 ? (
          <Text style={styles.meta}>
            Download the sanitized PDF below to inspect the sealed output.
          </Text>
        ) : (
          sections.map((sec, idx) => (
            <View key={idx} style={styles.previewBlock}>
              <Text style={styles.previewHeading}>{sec.heading}</Text>
              {sec.lines.map((line, lIdx) => (
                <Text key={lIdx} style={styles.previewLine}>
                  {line}
                </Text>
              ))}
            </View>
          ))
        )}
      </View>

      <View style={styles.card}>
        <View style={styles.receiptRow}>
          <Text style={styles.sectionTitle}>Receipt {receiptId}</Text>
          {redaction.sha256 ? (
            <TouchableOpacity onPress={() => void handleCopySha()}>
              <Text style={styles.copyLink}>Copy SHA-256</Text>
            </TouchableOpacity>
          ) : null}
        </View>
        <Text style={styles.meta}>Output: {fileName}</Text>
        {redaction.sha256 ? (
          <Text style={styles.sha} numberOfLines={2}>{redaction.sha256}</Text>
        ) : (
          <Text style={styles.meta}>Encrypted in private storage • Ready to download</Text>
        )}
      </View>

      <TouchableOpacity
        style={styles.primaryBtn}
        disabled={downloading}
        onPress={() => void handleDownload()}
      >
        {downloading ? (
          <ActivityIndicator color={Colors.onPrimary} />
        ) : (
          <MaterialCommunityIcons
            name="download"
            size={18}
            color={Colors.onPrimary}
          />
        )}
        <Text style={styles.primaryBtnText}>
          {downloading ? 'Preparing File...' : 'Download Sanitized Document'}
        </Text>
      </TouchableOpacity>

      <TouchableOpacity style={styles.backBtn} onPress={onReturnToVault}>
        <Text style={styles.backText}>Return to Documents Vault</Text>
      </TouchableOpacity>
    </ScrollView>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: Colors.surface },
  content: { padding: 16, gap: 14, paddingBottom: 32 },
  heroCard: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 18,
    padding: 18,
    alignItems: 'center',
    gap: 6,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
  },
  heroTitle: { fontSize: 17, fontWeight: '700', color: Colors.onSurface },
  heroSub: { fontSize: 12, color: Colors.secondary },
  card: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 16,
    padding: 16,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    gap: 8,
  },
  sectionTitle: { fontSize: 14, fontWeight: '700', color: Colors.onSurface },
  previewBlock: {
    backgroundColor: Colors.surfaceContainerLow,
    borderRadius: 10,
    padding: 10,
    gap: 4,
  },
  previewHeading: { fontSize: 11, fontWeight: '700', color: Colors.secondary },
  previewLine: { fontSize: 12, color: Colors.onSurface, lineHeight: 18 },
  receiptRow: { flexDirection: 'row', justifyContent: 'space-between' },
  copyLink: { fontSize: 12, fontWeight: '700', color: Colors.primary },
  meta: { fontSize: 12, color: Colors.secondary },
  sha: { fontSize: 11, color: Colors.onSurfaceVariant },
  primaryBtn: {
    height: 48,
    borderRadius: 12,
    backgroundColor: Colors.primaryContainer,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
  },
  primaryBtnText: { fontSize: 14, fontWeight: '700', color: Colors.onPrimary },
  backBtn: { height: 42, alignItems: 'center', justifyContent: 'center' },
  backText: { fontSize: 13, fontWeight: '600', color: Colors.primary },
});
