import React, { useCallback, useEffect, useState } from 'react';
import {
  ActivityIndicator,
  FlatList,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';
import { MaterialCommunityIcons } from '@expo/vector-icons';
import { Colors } from '../theme/colors';
import { DocumentItem } from '../types/api';
import { listDocuments } from '../api/client';

interface DocumentsVaultScreenProps {
  onSelectDocument: (document: DocumentItem) => void;
  onOpenScan: () => void;
}

export const DocumentsVaultScreen: React.FC<DocumentsVaultScreenProps> = ({
  onSelectDocument,
  onOpenScan,
}) => {
  const [items, setItems] = useState<DocumentItem[]>([]);
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState<'all' | 'flagged' | 'sanitized'>('all');
  const [page, setPage] = useState(1);
  const [totalPages, setTotalPages] = useState(1);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (targetPage = 1) => {
    setLoading(true);
    setError(null);
    try {
      const res = await listDocuments({
        page: targetPage,
        limit: 12,
        status,
        search: search.trim() || undefined,
      });
      setItems(res.items || []);
      setPage(res.page || targetPage);
      setTotalPages(res.total_pages || 1);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Failed to load documents.');
    } finally {
      setLoading(false);
    }
  }, [status, search]);

  useEffect(() => {
    void load(1);
  }, [load]);

  return (
    <View style={styles.container}>
      <View style={styles.controls}>
        <TextInput
          style={styles.searchInput}
          value={search}
          onChangeText={setSearch}
          placeholder="Search documents..."
          placeholderTextColor={Colors.outline}
        />
        <View style={styles.filterRow}>
          {(['all', 'flagged', 'sanitized'] as const).map((tab) => (
            <TouchableOpacity
              key={tab}
              style={[styles.filterTab, status === tab && styles.filterTabActive]}
              onPress={() => setStatus(tab)}
            >
              <Text
                style={[
                  styles.filterText,
                  status === tab && styles.filterTextActive,
                ]}
              >
                {tab.toUpperCase()}
              </Text>
            </TouchableOpacity>
          ))}
        </View>
      </View>

      {error ? (
        <View style={styles.centerBox}>
          <Text style={styles.errorText}>{error}</Text>
          <TouchableOpacity style={styles.retryBtn} onPress={() => void load(1)}>
            <Text style={styles.retryText}>Retry</Text>
          </TouchableOpacity>
        </View>
      ) : (
        <FlatList
          data={items}
          keyExtractor={(item) => item.id}
          refreshing={loading}
          onRefresh={() => void load(1)}
          contentContainerStyle={styles.listContent}
          ListEmptyComponent={
            loading ? (
              <ActivityIndicator style={{ marginTop: 40 }} color={Colors.primary} />
            ) : (
              <View style={styles.centerBox}>
                <MaterialCommunityIcons
                  name="folder-open-outline"
                  size={36}
                  color={Colors.outline}
                />
                <Text style={styles.emptyText}>No documents match your filter</Text>
                <TouchableOpacity style={styles.retryBtn} onPress={onOpenScan}>
                  <Text style={styles.retryText}>Upload & Scan</Text>
                </TouchableOpacity>
              </View>
            )
          }
          renderItem={({ item }) => {
            const name = item.file_name || item.fileName || 'Document';
            const size = item.file_size_label || item.fileSizeLabel || '';
            const isSanitized = item.status === 'sanitized';
            return (
              <TouchableOpacity
                style={styles.card}
                onPress={() => onSelectDocument(item)}
              >
                <View
                  style={[
                    styles.iconBox,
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
                  <Text style={styles.cardTitle} numberOfLines={1}>
                    {name}
                  </Text>
                  <Text style={styles.cardMeta}>
                    {size ? `${size} · ` : ''}
                    {item.status.toUpperCase()}
                  </Text>
                </View>
                <MaterialCommunityIcons
                  name="chevron-right"
                  size={20}
                  color={Colors.outline}
                />
              </TouchableOpacity>
            );
          }}
          ListFooterComponent={
            totalPages > 1 ? (
              <View style={styles.pagination}>
                <TouchableOpacity
                  disabled={page <= 1}
                  onPress={() => void load(page - 1)}
                  style={[styles.pageBtn, page <= 1 && styles.disabled]}
                >
                  <Text style={styles.pageBtnText}>Prev</Text>
                </TouchableOpacity>
                <Text style={styles.pageLabel}>
                  Page {page} of {totalPages}
                </Text>
                <TouchableOpacity
                  disabled={page >= totalPages}
                  onPress={() => void load(page + 1)}
                  style={[styles.pageBtn, page >= totalPages && styles.disabled]}
                >
                  <Text style={styles.pageBtnText}>Next</Text>
                </TouchableOpacity>
              </View>
            ) : undefined
          }
        />
      )}
    </View>
  );
};

const styles = StyleSheet.create({
  container: { flex: 1, backgroundColor: Colors.surface },
  controls: { padding: 16, gap: 10 },
  searchInput: {
    height: 44,
    borderRadius: 12,
    backgroundColor: Colors.surfaceContainerLowest,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    paddingHorizontal: 14,
    fontSize: 14,
    color: Colors.onSurface,
  },
  filterRow: { flexDirection: 'row', gap: 8 },
  filterTab: {
    flex: 1,
    paddingVertical: 8,
    borderRadius: 10,
    backgroundColor: Colors.surfaceContainerHigh,
    alignItems: 'center',
  },
  filterTabActive: { backgroundColor: Colors.primary },
  filterText: { fontSize: 11, fontWeight: '700', color: Colors.onSurfaceVariant },
  filterTextActive: { color: Colors.onPrimary },
  listContent: { paddingHorizontal: 16, paddingBottom: 32, gap: 10 },
  card: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 16,
    padding: 14,
    flexDirection: 'row',
    alignItems: 'center',
    gap: 12,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
  },
  iconBox: {
    width: 42,
    height: 42,
    borderRadius: 12,
    alignItems: 'center',
    justifyContent: 'center',
  },
  cardTitle: { fontSize: 14, fontWeight: '600', color: Colors.onSurface },
  cardMeta: { fontSize: 11, color: Colors.secondary, marginTop: 2 },
  centerBox: { padding: 32, alignItems: 'center', gap: 10 },
  emptyText: { fontSize: 13, color: Colors.secondary },
  errorText: { fontSize: 13, color: Colors.error, textAlign: 'center' },
  retryBtn: {
    backgroundColor: Colors.primaryContainer,
    paddingHorizontal: 16,
    paddingVertical: 10,
    borderRadius: 10,
  },
  retryText: { fontSize: 13, fontWeight: '600', color: Colors.onPrimary },
  pagination: {
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'space-between',
    marginTop: 8,
  },
  pageBtn: {
    backgroundColor: Colors.surfaceContainerHigh,
    paddingHorizontal: 14,
    paddingVertical: 8,
    borderRadius: 8,
  },
  disabled: { opacity: 0.4 },
  pageBtnText: { fontSize: 12, fontWeight: '600', color: Colors.onSurface },
  pageLabel: { fontSize: 12, color: Colors.secondary },
});
