import React, { useCallback, useEffect, useState } from 'react';
import {
  ActivityIndicator,
  FlatList,
  StyleSheet,
  Text,
  TouchableOpacity,
  View,
} from 'react-native';
import { Colors } from '../theme/colors';
import { AuditLogRecord } from '../types/api';
import { listAuditLogs } from '../api/client';

export const ActivityAuditScreen: React.FC = () => {
  const [items, setItems] = useState<AuditLogRecord[]>([]);
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(false);

  const load = useCallback(async (targetPage = 1) => {
    setLoading(true);
    try {
      const res = await listAuditLogs(targetPage, 20);
      setItems(res.items || []);
      setPage(res.page || targetPage);
      setTotalPages(res.total_pages || 1);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load(1);
  }, [load]);

  return (
    <FlatList
      style={styles.container}
      contentContainerStyle={styles.content}
      data={items}
      keyExtractor={(item) => item.id}
      refreshing={loading}
      onRefresh={() => void load(1)}
      ListEmptyComponent={
        loading ? (
          <ActivityIndicator style={{ marginTop: 40 }} color={Colors.primary} />
        ) : (
          <Text style={styles.empty}>No audit events recorded yet.</Text>
        )
      }
      renderItem={({ item }) => (
        <View style={styles.card}>
          <View style={styles.header}>
            <Text style={styles.title}>{item.title}</Text>
            <Text style={styles.time}>{item.timestamp}</Text>
          </View>
          <Text style={styles.desc}>{item.description}</Text>
        </View>
      )}
      ListFooterComponent={
        totalPages > 1 ? (
          <View style={styles.pagination}>
            <TouchableOpacity
              disabled={page <= 1}
              onPress={() => void load(page - 1)}
              style={[styles.pageBtn, page <= 1 && { opacity: 0.4 }]}
            >
              <Text style={styles.pageText}>Prev</Text>
            </TouchableOpacity>
            <Text style={styles.pageLabel}>
              Page {page} of {totalPages}
            </Text>
            <TouchableOpacity
              disabled={page >= totalPages}
              onPress={() => void load(page + 1)}
              style={[styles.pageBtn, page >= totalPages && { opacity: 0.4 }]}
            >
              <Text style={styles.pageText}>Next</Text>
            </TouchableOpacity>
          </View>
        ) : undefined
      }
    />
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: Colors.surface },
  content: { padding: 16, gap: 10, paddingBottom: 32 },
  empty: { textAlign: 'center', color: Colors.secondary, marginTop: 40 },
  card: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 14,
    padding: 14,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    gap: 4,
  },
  header: { flexDirection: 'row', justifyContent: 'space-between', gap: 8 },
  title: { fontSize: 13, fontWeight: '700', color: Colors.onSurface, flex: 1 },
  time: { fontSize: 11, color: Colors.secondary },
  desc: { fontSize: 12, color: Colors.onSurfaceVariant },
  pagination: {
    flexDirection: 'row',
    justifyContent: 'space-between',
    alignItems: 'center',
    marginTop: 8,
  },
  pageBtn: {
    backgroundColor: Colors.surfaceContainerHigh,
    paddingHorizontal: 14,
    paddingVertical: 8,
    borderRadius: 8,
  },
  pageText: { fontSize: 12, fontWeight: '600', color: Colors.onSurface },
  pageLabel: { fontSize: 12, color: Colors.secondary },
});
