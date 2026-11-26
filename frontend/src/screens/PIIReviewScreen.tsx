import React, { useState } from 'react';
import {
  FlatList,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';
import { Colors } from '../theme/colors';
import { PIIAction, PIICategory, PIIDetection } from '../types/api';

interface PIIReviewScreenProps {
  detections: PIIDetection[];
  onUpdateAction: (detectionId: string, action: PIIAction) => void;
  onBulkUpdate: (action: PIIAction) => void;
  onProceedToRedaction: () => void;
}

export const PIIReviewScreen: React.FC<PIIReviewScreenProps> = ({
  detections,
  onUpdateAction,
  onBulkUpdate,
  onProceedToRedaction,
}) => {
  const [filter, setFilter] = useState<'all' | PIICategory>('all');

  const filtered = detections.filter(
    (d) => filter === 'all' || d.category === filter
  );
  const redactedCount = detections.filter((d) => d.action === 'redact').length;

  return (
    <View style={styles.container}>
      <View style={styles.topControls}>
        <View style={styles.bulkRow}>
          <TouchableOpacity
            style={styles.bulkPrimary}
            onPress={() => onBulkUpdate('redact')}
          >
            <Text style={styles.bulkPrimaryText}>
              Redact All ({detections.length})
            </Text>
          </TouchableOpacity>
          <TouchableOpacity
            style={styles.bulkSecondary}
            onPress={() => onBulkUpdate('ignore')}
          >
            <Text style={styles.bulkSecondaryText}>Ignore All</Text>
          </TouchableOpacity>
        </View>

        <View style={styles.chipRow}>
          {(
            [
              { id: 'all', label: 'All' },
              { id: 'gov_id', label: 'Gov ID' },
              { id: 'financial', label: 'Finance' },
              { id: 'names', label: 'Names' },
              { id: 'contact', label: 'Contact' },
            ] as const
          ).map((c) => (
            <TouchableOpacity
              key={c.id}
              style={[styles.chip, filter === c.id && styles.chipActive]}
              onPress={() => setFilter(c.id)}
            >
              <Text
                style={[styles.chipText, filter === c.id && styles.chipTextActive]}
              >
                {c.label}
              </Text>
            </TouchableOpacity>
          ))}
        </View>
      </View>

      <FlatList
        data={filtered}
        keyExtractor={(item) => item.id}
        contentContainerStyle={styles.list}
        ListEmptyComponent={
          <Text style={styles.empty}>No detections in this category.</Text>
        }
        renderItem={({ item }) => {
          const isRedact = item.action === 'redact';
          const masked = item.masked_value || item.maskedValue || '••••';
          return (
            <View style={styles.card}>
              <View style={styles.cardHeader}>
                <Text style={styles.badge}>{item.category.toUpperCase()}</Text>
                <Text style={styles.conf}>{item.confidence.toFixed(1)}% conf.</Text>
              </View>
              <Text style={styles.label}>{item.label}</Text>
              <Text style={styles.value}>
                {isRedact ? masked : item.value} · Pg {item.page}, Line {item.line}
              </Text>

              <View style={styles.toggleTrack}>
                <TouchableOpacity
                  style={[styles.toggleBtn, isRedact && styles.toggleRedactActive]}
                  onPress={() => onUpdateAction(item.id, 'redact')}
                >
                  <Text
                    style={[
                      styles.toggleText,
                      isRedact && styles.toggleTextActive,
                    ]}
                  >
                    Redact
                  </Text>
                </TouchableOpacity>
                <TouchableOpacity
                  style={[styles.toggleBtn, item.action === 'ignore' && styles.toggleIgnoreActive]}
                  onPress={() => onUpdateAction(item.id, 'ignore')}
                >
                  <Text
                    style={[
                      styles.toggleText,
                      item.action === 'ignore' && { color: Colors.onSurface },
                    ]}
                  >
                    Ignore
                  </Text>
                </TouchableOpacity>
              </View>
            </View>
          );
        }}
      />

      <View style={styles.bottomBar}>
        <Text style={styles.bottomCount}>
          {redactedCount} of {detections.length} marked for redaction
        </Text>
        <TouchableOpacity style={styles.proceedBtn} onPress={onProceedToRedaction}>
          <Text style={styles.proceedText}>Configure & Sanitize</Text>
        </TouchableOpacity>
      </View>
    </View>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: Colors.surface },
  topControls: { padding: 16, gap: 10 },
  bulkRow: { flexDirection: 'row', gap: 10 },
  bulkPrimary: {
    flex: 1,
    height: 40,
    borderRadius: 10,
    backgroundColor: Colors.primaryContainer,
    alignItems: 'center',
    justifyContent: 'center',
  },
  bulkPrimaryText: { fontSize: 12, fontWeight: '700', color: Colors.onPrimary },
  bulkSecondary: {
    flex: 1,
    height: 40,
    borderRadius: 10,
    backgroundColor: Colors.surfaceContainerHigh,
    alignItems: 'center',
    justifyContent: 'center',
  },
  bulkSecondaryText: { fontSize: 12, fontWeight: '700', color: Colors.onSurface },
  chipRow: { flexDirection: 'row', gap: 6 },
  chip: {
    paddingHorizontal: 10,
    paddingVertical: 6,
    borderRadius: 999,
    backgroundColor: Colors.surfaceContainerHigh,
  },
  chipActive: { backgroundColor: Colors.primary },
  chipText: { fontSize: 11, fontWeight: '600', color: Colors.onSurfaceVariant },
  chipTextActive: { color: Colors.onPrimary },
  list: { paddingHorizontal: 16, paddingBottom: 110, gap: 10 },
  empty: { textAlign: 'center', color: Colors.secondary, marginTop: 32 },
  card: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 16,
    padding: 14,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    gap: 6,
  },
  cardHeader: { flexDirection: 'row', justifyContent: 'space-between' },
  badge: {
    fontSize: 10,
    fontWeight: '700',
    color: Colors.primary,
    backgroundColor: Colors.primaryFixed,
    paddingHorizontal: 8,
    paddingVertical: 2,
    borderRadius: 6,
  },
  conf: { fontSize: 11, color: Colors.secondary, fontWeight: '600' },
  label: { fontSize: 14, fontWeight: '700', color: Colors.onSurface },
  value: { fontSize: 12, color: Colors.onSurfaceVariant },
  toggleTrack: {
    flexDirection: 'row',
    backgroundColor: Colors.surfaceContainerLow,
    borderRadius: 10,
    padding: 3,
    marginTop: 4,
  },
  toggleBtn: { flex: 1, paddingVertical: 8, borderRadius: 8, alignItems: 'center' },
  toggleRedactActive: { backgroundColor: Colors.primary },
  toggleIgnoreActive: { backgroundColor: Colors.surfaceContainerHigh },
  toggleText: { fontSize: 12, fontWeight: '700', color: Colors.secondary },
  toggleTextActive: { color: Colors.onPrimary },
  bottomBar: {
    position: 'absolute',
    left: 0,
    right: 0,
    bottom: 0,
    backgroundColor: Colors.surfaceContainerLowest,
    borderTopWidth: 1,
    borderTopColor: Colors.outlineVariant,
    padding: 14,
    gap: 8,
  },
  bottomCount: { fontSize: 12, fontWeight: '600', color: Colors.onSurface, textAlign: 'center' },
  proceedBtn: {
    height: 46,
    borderRadius: 12,
    backgroundColor: Colors.primaryContainer,
    alignItems: 'center',
    justifyContent: 'center',
  },
  proceedText: { fontSize: 14, fontWeight: '700', color: Colors.onPrimary },
});
