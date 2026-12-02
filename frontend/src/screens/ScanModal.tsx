import React, { useEffect, useRef, useState } from 'react';
import {
  ActivityIndicator,
  Modal,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';
import * as DocumentPicker from 'expo-document-picker';
import { MaterialCommunityIcons } from '@expo/vector-icons';
import { Colors } from '../theme/colors';
import { ScanJob, ScanPolicy } from '../types/api';
import {
  cancelScanJob,
  getScanJob,
  retryScanJob,
  startDocumentScan,
  uploadDocumentInParts,
} from '../api/client';

interface ScanModalProps {
  visible: boolean;
  activePolicy: ScanPolicy | null;
  onClose: () => void;
  onScanComplete: (documentId: string) => void;
}

export const ScanModal: React.FC<ScanModalProps> = ({
  visible,
  activePolicy,
  onClose,
  onScanComplete,
}) => {
  const [selectedFile, setSelectedFile] = useState<{
    uri: string;
    name: string;
    mimeType: string;
  } | null>(null);
  const [scanning, setScanning] = useState(false);
  const [job, setJob] = useState<ScanJob | null>(null);
  const [uploadProgress, setUploadProgress] = useState<number | null>(null);
  const [error, setError] = useState<string | null>(null);
  const cancelledRef = useRef(false);

  useEffect(() => {
    if (!visible) {
      cancelledRef.current = true;
      setSelectedFile(null);
      setScanning(false);
      setJob(null);
      setUploadProgress(null);
      setError(null);
    } else {
      cancelledRef.current = false;
    }
  }, [visible]);

  const inferMimeType = (name: string, rawMime?: string | null): string => {
    const normalized = (rawMime || '').split(';')[0].trim().toLowerCase();
    if (normalized === 'image/jpg') return 'image/jpeg';
    if (normalized && normalized !== 'application/octet-stream') return normalized;
    const lowerName = name.toLowerCase();
    if (lowerName.endsWith('.pdf')) return 'application/pdf';
    if (lowerName.endsWith('.png')) return 'image/png';
    if (lowerName.endsWith('.jpg') || lowerName.endsWith('.jpeg')) return 'image/jpeg';
    return 'application/octet-stream';
  };

  const pickFile = async () => {
    setError(null);
    const result = await DocumentPicker.getDocumentAsync({
      type: ['application/pdf', 'image/png', 'image/jpeg'],
      copyToCacheDirectory: true,
    });
    if (!result.canceled && result.assets[0]) {
      const asset = result.assets[0];
      setSelectedFile({
        uri: asset.uri,
        name: asset.name,
        mimeType: inferMimeType(asset.name, asset.mimeType),
      });
    }
  };

  const pollUntilDone = async (initialJob: ScanJob, uploadedDocId: string) => {
    let current = initialJob;
    setJob(current);

    while (
      !cancelledRef.current &&
      (current.status === 'queued' || current.status === 'processing')
    ) {
      await new Promise((r) => setTimeout(r, 800));
      if (cancelledRef.current) return;
      const res = await getScanJob(current.id);
      current = res.scan_job ?? (res as unknown as ScanJob);
      setJob(current);
    }

    if (cancelledRef.current) return;

    if (current.status === 'completed') {
      setScanning(false);
      const docId = current.document_id || current.documentId || uploadedDocId;
      onScanComplete(docId);
    } else if (current.status === 'failed') {
      setScanning(false);
      setError(current.error_message || current.errorMessage || 'Scan job failed.');
    } else if (current.status === 'cancelled') {
      setScanning(false);
      setError('Scan job cancelled.');
    }
  };

  const handleUploadAndScan = async () => {
    if (!selectedFile) {
      setError('Choose a document first.');
      return;
    }
    setError(null);
    setScanning(true);
    setJob(null);
    setUploadProgress(0);
    cancelledRef.current = false;

    try {
      const uploaded = await uploadDocumentInParts(selectedFile, (uploadedParts, totalParts) => {
        setUploadProgress(Math.round((uploadedParts / totalParts) * 100));
      });
      setUploadProgress(null);
      const started = await startDocumentScan(uploaded.id, activePolicy?.id);
      await pollUntilDone(started, uploaded.id);
    } catch (err: unknown) {
      setScanning(false);
      setUploadProgress(null);
      setError(err instanceof Error ? err.message : 'Upload or scan failed.');
    }
  };

  const handleCancelJob = async () => {
    if (!job) return;
    try {
      await cancelScanJob(job.id);
      cancelledRef.current = true;
      setScanning(false);
      setError('Scan job cancelled.');
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to cancel scan.');
    }
  };

  const handleRetryJob = async () => {
    if (!job) return;
    setError(null);
    setScanning(true);
    cancelledRef.current = false;
    try {
      const retried = await retryScanJob(job.id);
      await pollUntilDone(retried, job.document_id || job.documentId || '');
    } catch (err: unknown) {
      setScanning(false);
      setError(err instanceof Error ? err.message : 'Retry failed.');
    }
  };

  return (
    <Modal visible={visible} animationType="slide" transparent>
      <View style={styles.backdrop}>
        <View style={styles.sheet}>
          <View style={styles.header}>
            <Text style={styles.title}>New PII Security Scan</Text>
            <TouchableOpacity
              onPress={() => {
                cancelledRef.current = true;
                onClose();
              }}
            >
              <MaterialCommunityIcons name="close" size={22} color={Colors.onSurface} />
            </TouchableOpacity>
          </View>

          <TouchableOpacity
            style={styles.dropZone}
            disabled={scanning}
            onPress={() => void pickFile()}
          >
            <MaterialCommunityIcons
              name={selectedFile ? 'file-check' : 'file-upload-outline'}
              size={32}
              color={Colors.primary}
            />
            <Text style={styles.dropTitle}>
              {selectedFile ? selectedFile.name : 'Select a PDF, PNG, or JPEG'}
            </Text>
            <Text style={styles.dropSub}>
              PDF, PNG, and JPEG files are supported for private scanning.
            </Text>
          </TouchableOpacity>

          {scanning && (job || uploadProgress !== null) && (
            <View style={styles.statusBox}>
              <ActivityIndicator color={Colors.primary} />
              <View style={{ flex: 1 }}>
                {job ? (
                  <>
                    <Text style={styles.statusTitle}>Status: {job.status}</Text>
                    <Text style={styles.statusSub}>Job ID: {job.id}</Text>
                  </>
                ) : (
                  <>
                    <Text style={styles.statusTitle}>Uploading document</Text>
                    <Text style={styles.statusSub}>{uploadProgress}% complete</Text>
                  </>
                )}
              </View>
              {job && (
                <TouchableOpacity
                  style={styles.cancelChip}
                  onPress={() => void handleCancelJob()}
                >
                  <Text style={styles.cancelChipText}>Cancel</Text>
                </TouchableOpacity>
              )}
            </View>
          )}

          {error && (
            <View style={styles.errorBox}>
              <Text style={styles.errorText}>{error}</Text>
              {job && (job.status === 'failed' || job.status === 'cancelled') && (
                <TouchableOpacity onPress={() => void handleRetryJob()}>
                  <Text style={styles.retryLink}>Retry</Text>
                </TouchableOpacity>
              )}
            </View>
          )}

          <TouchableOpacity
            style={[styles.primaryBtn, scanning && styles.disabled]}
            disabled={scanning}
            onPress={() => void handleUploadAndScan()}
          >
            <Text style={styles.primaryBtnText}>
              {scanning ? 'Scanning Document...' : 'Upload & Start Scan'}
            </Text>
          </TouchableOpacity>
        </View>
      </View>
    </Modal>
  );
};

const styles = StyleSheet.create({
  backdrop: {
    flex: 1,
    backgroundColor: 'rgba(19, 27, 46, 0.45)',
    justifyContent: 'flex-end',
  },
  sheet: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderTopLeftRadius: 24,
    borderTopRightRadius: 24,
    padding: 20,
    gap: 16,
  },
  header: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
  },
  title: { fontSize: 17, fontWeight: '700', color: Colors.onSurface },
  dropZone: {
    borderWidth: 2,
    borderStyle: 'dashed',
    borderColor: Colors.outlineVariant,
    backgroundColor: Colors.surfaceContainerLow,
    borderRadius: 16,
    padding: 24,
    alignItems: 'center',
    gap: 6,
  },
  dropTitle: { fontSize: 14, fontWeight: '600', color: Colors.onSurface },
  dropSub: { fontSize: 11, color: Colors.secondary, textAlign: 'center' },
  statusBox: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
    padding: 12,
    borderRadius: 12,
    backgroundColor: Colors.surfaceContainerLow,
  },
  statusTitle: { fontSize: 13, fontWeight: '600', color: Colors.onSurface },
  statusSub: { fontSize: 11, color: Colors.secondary },
  cancelChip: {
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 8,
    backgroundColor: Colors.errorContainer,
  },
  cancelChipText: { fontSize: 11, fontWeight: '700', color: Colors.error },
  errorBox: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    padding: 12,
    borderRadius: 12,
    backgroundColor: Colors.errorContainer,
  },
  errorText: { flex: 1, fontSize: 12, color: Colors.onErrorContainer },
  retryLink: { fontSize: 12, fontWeight: '700', color: Colors.primary, marginLeft: 8 },
  primaryBtn: {
    height: 48,
    borderRadius: 12,
    backgroundColor: Colors.primaryContainer,
    alignItems: 'center',
    justifyContent: 'center',
  },
  disabled: { opacity: 0.7 },
  primaryBtnText: { fontSize: 14, fontWeight: '700', color: Colors.onPrimary },
});
