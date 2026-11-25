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
import { MaterialCommunityIcons } from '@expo/vector-icons';
import { Colors } from '../theme/colors';
import {
  AuditLogRecord,
  DocumentItem,
  PIIDetection,
  RedactionOutput,
  ScanJob,
} from '../types/api';
import {
  deleteDocument,
  downloadAndShareProtectedFile,
} from '../api/client';

interface DocumentDetailsScreenProps {
  document: DocumentItem;
  latestJob: ScanJob | null;
  detections: PIIDetection[];
  latestRedaction: RedactionOutput | null;
  auditTrail: AuditLogRecord[];
  onReviewPii: () => void;
  onOpenSanitizedPreview: () => void;
  onRescanDocument: () => void;
  onDeleted: () => void;
}

export const DocumentDetailsScreen: React.FC<DocumentDetailsScreenProps> = ({
  document: doc,
  detections,
  latestRedaction,
  auditTrail,
  onReviewPii,
  onOpenSanitizedPreview,
  onRescanDocument,
  onDeleted,
}) => {
  const [downloading, setDownloading] = useState(false);
  const [deleting, setDeleting] = useState(false);

  const fileName = doc.file_name || doc.fileName || 'Document';
  const sizeLabel = doc.file_size_label || doc.fileSizeLabel || '';
  const pageCount = doc.page_count || doc.pageCount || 1;
  const isSanitized = doc.status === 'sanitized' || Boolean(latestRedaction);

  const govCount = detections.filter((d) => d.category === 'gov_id').length;
  const finCount = detections.filter((d) => d.category === 'financial').length;
  const namesCount = detections.filter((d) => d.category === 'names').length;
  const contactCount = detections.filter((d) => d.category === 'contact').length;

  const handlePrimaryDownload = async () => {
    setDownloading(true);
    try {
      if (latestRedaction) {
        const outName =
          latestRedaction.output_file_name ||
          latestRedaction.outputFileName ||
          `SANITIZED_${fileName}`;
        await downloadAndShareProtectedFile(
          `/redactions/${latestRedaction.id}/download`,
          outName
        );
      } else {
        await downloadAndShareProtectedFile(
          `/documents/${doc.id}/original/download`,
          fileName
        );
      }
    } catch (err: unknown) {
      Alert.alert('Download Error', err instanceof Error ? err.message : 'Failed');
    } finally {
      setDownloading(false);
    }
  };

  const confirmDelete = () => {
    Alert.alert(
      'Purge Document?',
      `Permanently remove ${fileName} from the vault?`,
      [
        { text: 'Cancel', style: 'cancel' },
        {
          text: 'Purge',
          style: 'destructive',
          onPress: () => {
            void (async () => {
              setDeleting(true);
              try {
                await deleteDocument(doc.id);
                onDeleted();
              } catch (err: unknown) {
                Alert.alert('Delete Failed', err instanceof Error ? err.message : 'Error');
              } finally {
                setDeleting(false);
              }
            })();
          },
        },
      ]
    );
  };

  return (
    <ScrollView style={styles.container} contentContainerStyle={styles.content}>
      <View
        style={[
          styles.banner,
          {
            backgroundColor: isSanitized
              ? Colors.primaryFixed
              : Colors.errorContainer,
          },
        ]}
      >
        <MaterialCommunityIcons
          name={isSanitized ? 'shield-check' : 'shield-alert'}
          size={18}
          color={isSanitized ? Colors.onPrimaryFixed : Colors.onErrorContainer}
        />
        <Text
          style={[
            styles.bannerText,
            {
              color: isSanitized ? Colors.onPrimaryFixed : Colors.onErrorContainer,
            },
          ]}
        >
          {isSanitized
            ? 'PROTECTED & SANITIZED'
            : `${detections.length} PII EXPOSURES FLAGGED`}
        </Text>
      </View>

      <View style={styles.card}>
        <Text style={styles.fileName}>{fileName}</Text>
        <Text style={styles.meta}>
          {sizeLabel ? `${sizeLabel} · ` : ''}
          {pageCount} {pageCount === 1 ? 'Page' : 'Pages'} ·{' '}
          {doc.department || 'Compliance'}
        </Text>
      </View>

      <View style={styles.card}>
        <Text style={styles.sectionTitle}>PII Breakdown ({detections.length})</Text>
        <View style={styles.breakdownGrid}>
          <View style={styles.chipBox}>
            <Text style={styles.chipLabel}>Gov IDs</Text>
            <Text style={styles.chipVal}>{govCount}</Text>
          </View>
          <View style={styles.chipBox}>
            <Text style={styles.chipLabel}>Financial</Text>
            <Text style={styles.chipVal}>{finCount}</Text>
          </View>
          <View style={styles.chipBox}>
            <Text style={styles.chipLabel}>Names</Text>
            <Text style={styles.chipVal}>{namesCount}</Text>
          </View>
          <View style={styles.chipBox}>
            <Text style={styles.chipLabel}>Contact</Text>
            <Text style={styles.chipVal}>{contactCount}</Text>
          </View>
        </View>
      </View>

      <View style={{ gap: 10 }}>
        {latestRedaction && (
          <TouchableOpacity
            style={styles.primaryBtn}
            onPress={onOpenSanitizedPreview}
          >
            <MaterialCommunityIcons
              name="file-certificate"
              size={18}
              color={Colors.onPrimary}
            />
            <Text style={styles.primaryBtnText}>View Sanitized Preview & Receipt</Text>
          </TouchableOpacity>
        )}

        <TouchableOpacity
          style={latestRedaction ? styles.secondaryBtn : styles.primaryBtn}
          onPress={onReviewPii}
        >
          <MaterialCommunityIcons
            name="shield-edit"
            size={18}
            color={latestRedaction ? Colors.primary : Colors.onPrimary}
          />
          <Text
            style={latestRedaction ? styles.secondaryBtnText : styles.primaryBtnText}
          >
            Review & Redact PII ({detections.length})
          </Text>
        </TouchableOpacity>

        <TouchableOpacity style={styles.secondaryBtn} onPress={onRescanDocument}>
          <MaterialCommunityIcons name="refresh" size={18} color={Colors.onSurface} />
          <Text style={[styles.secondaryBtnText, { color: Colors.onSurface }]}>
            Re-scan Document
          </Text>
        </TouchableOpacity>

        <TouchableOpacity
          style={styles.secondaryBtn}
          disabled={downloading}
          onPress={() => void handlePrimaryDownload()}
        >
          {downloading ? (
            <ActivityIndicator size="small" color={Colors.primary} />
          ) : (
            <MaterialCommunityIcons name="download" size={18} color={Colors.primary} />
          )}
          <Text style={styles.secondaryBtnText}>
            {latestRedaction ? 'Download Sanitized Document' : 'Download Original Document'}
          </Text>
        </TouchableOpacity>

        <TouchableOpacity
          style={styles.dangerBtn}
          disabled={deleting}
          onPress={confirmDelete}
        >
          <MaterialCommunityIcons
            name="delete-forever"
            size={18}
            color={Colors.error}
          />
          <Text style={styles.dangerBtnText}>
            {deleting ? 'Purging...' : 'Delete Permanently'}
          </Text>
        </TouchableOpacity>
      </View>

      {auditTrail.length > 0 && (
        <View style={styles.card}>
          <Text style={styles.sectionTitle}>Audit Trail</Text>
          <View style={{ gap: 10 }}>
            {auditTrail.map((ev) => (
              <View key={ev.id} style={styles.auditRow}>
                <Text style={styles.auditTitle}>{ev.title}</Text>
                <Text style={styles.auditDesc}>{ev.description}</Text>
              </View>
            ))}
          </View>
        </View>
      )}
    </ScrollView>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: Colors.surface },
  content: { padding: 16, gap: 14, paddingBottom: 32 },
  banner: {
    borderRadius: 12,
    padding: 12,
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
  },
  bannerText: { fontSize: 12, fontWeight: '700' },
  card: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 16,
    padding: 16,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    gap: 8,
  },
  fileName: { fontSize: 16, fontWeight: '700', color: Colors.onSurface },
  meta: { fontSize: 12, color: Colors.secondary },
  sectionTitle: { fontSize: 14, fontWeight: '700', color: Colors.onSurface },
  breakdownGrid: { flexDirection: 'row', flexWrap: 'wrap', gap: 8 },
  chipBox: {
    width: '48.5%',
    backgroundColor: Colors.surfaceContainerLow,
    borderRadius: 12,
    padding: 10,
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
  },
  chipLabel: { fontSize: 12, color: Colors.secondary, fontWeight: '600' },
  chipVal: { fontSize: 13, color: Colors.onSurface, fontWeight: '700' },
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
  secondaryBtn: {
    height: 46,
    borderRadius: 12,
    backgroundColor: Colors.surfaceContainerLowest,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
  },
  secondaryBtnText: { fontSize: 13, fontWeight: '700', color: Colors.primary },
  dangerBtn: {
    height: 46,
    borderRadius: 12,
    backgroundColor: Colors.errorContainer,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
  },
  dangerBtnText: { fontSize: 13, fontWeight: '700', color: Colors.error },
  auditRow: {
    paddingLeft: 10,
    borderLeftWidth: 2,
    borderLeftColor: Colors.primaryFixedDim,
  },
  auditTitle: { fontSize: 12, fontWeight: '700', color: Colors.onSurface },
  auditDesc: { fontSize: 11, color: Colors.secondary },
});
