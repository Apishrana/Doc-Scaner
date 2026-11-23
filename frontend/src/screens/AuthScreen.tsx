import React, { useState } from 'react';
import {
  ActivityIndicator,
  KeyboardAvoidingView,
  Platform,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  TouchableOpacity,
  View,
} from 'react-native';
import { MaterialCommunityIcons } from '@expo/vector-icons';
import { Colors } from '../theme/colors';
import { AuthUser } from '../types/api';
import { login, signup } from '../api/client';

interface AuthScreenProps {
  sessionNotice?: string | null;
  onAuthenticated: (user: AuthUser) => void;
}

export const AuthScreen: React.FC<AuthScreenProps> = ({
  sessionNotice,
  onAuthenticated,
}) => {
  const [mode, setMode] = useState<'login' | 'signup'>('login');
  const [name, setName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(sessionNotice ?? null);

  const handleSubmit = async () => {
    setError(null);
    if (!email.trim() || !password) {
      setError('Email and password are required.');
      return;
    }
    if (mode === 'signup' && !name.trim()) {
      setError('Full name is required.');
      return;
    }

    setLoading(true);
    try {
      const res =
        mode === 'signup'
          ? await signup({ name: name.trim(), email: email.trim(), password })
          : await login({ email: email.trim(), password });
      onAuthenticated(res.user);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : 'Authentication failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <KeyboardAvoidingView
      style={styles.root}
      behavior={Platform.OS === 'ios' ? 'padding' : undefined}
    >
      <ScrollView
        contentContainerStyle={styles.scrollContent}
        keyboardShouldPersistTaps="handled"
      >
        <View style={styles.card}>
          <View style={styles.brandHeader}>
            <View style={styles.logoBox}>
              <MaterialCommunityIcons
                name="shield-lock"
                size={28}
                color={Colors.onPrimary}
              />
            </View>
            <Text style={styles.title}>Privacy Scanner</Text>
            <Text style={styles.subtitle}>
              Zero-knowledge PII detection, compliance auditing, and document redaction.
            </Text>
          </View>

          <View style={styles.tabs}>
            <TouchableOpacity
              style={[styles.tab, mode === 'login' && styles.tabActive]}
              onPress={() => {
                setMode('login');
                setError(null);
              }}
            >
              <Text style={[styles.tabText, mode === 'login' && styles.tabTextActive]}>
                Sign In
              </Text>
            </TouchableOpacity>
            <TouchableOpacity
              style={[styles.tab, mode === 'signup' && styles.tabActive]}
              onPress={() => {
                setMode('signup');
                setError(null);
              }}
            >
              <Text style={[styles.tabText, mode === 'signup' && styles.tabTextActive]}>
                Create Account
              </Text>
            </TouchableOpacity>
          </View>

          {mode === 'signup' && (
            <View style={styles.fieldGroup}>
              <Text style={styles.label}>Full Name</Text>
              <TextInput
                style={styles.input}
                value={name}
                onChangeText={setName}
                placeholder="Elena Rostova"
                placeholderTextColor={Colors.outline}
              />
            </View>
          )}

          <View style={styles.fieldGroup}>
            <Text style={styles.label}>Work Email</Text>
            <TextInput
              style={styles.input}
              value={email}
              onChangeText={setEmail}
              autoCapitalize="none"
              keyboardType="email-address"
              placeholder="name@company.com"
              placeholderTextColor={Colors.outline}
            />
          </View>

          <View style={styles.fieldGroup}>
            <Text style={styles.label}>Password</Text>
            <TextInput
              style={styles.input}
              value={password}
              onChangeText={setPassword}
              secureTextEntry
              placeholder="Minimum 6 characters"
              placeholderTextColor={Colors.outline}
            />
          </View>

          {error && (
            <View style={styles.errorBox}>
              <MaterialCommunityIcons
                name="alert-circle"
                size={16}
                color={Colors.onErrorContainer}
              />
              <Text style={styles.errorText}>{error}</Text>
            </View>
          )}

          <TouchableOpacity
            style={[styles.submitBtn, loading && styles.submitBtnDisabled]}
            disabled={loading}
            onPress={() => void handleSubmit()}
          >
            {loading ? (
              <ActivityIndicator color={Colors.onPrimary} size="small" />
            ) : (
              <MaterialCommunityIcons
                name="shield-check"
                size={18}
                color={Colors.onPrimary}
              />
            )}
            <Text style={styles.submitBtnText}>
              {loading
                ? 'Authenticating...'
                : mode === 'signup'
                ? 'Create Account'
                : 'Sign In'}
            </Text>
          </TouchableOpacity>

          <Text style={styles.footerNote}>
            Tokens are stored locally using Expo SecureStore.
          </Text>
        </View>
      </ScrollView>
    </KeyboardAvoidingView>
  );
};

const styles = StyleSheet.create({
  root: { flex: 1, backgroundColor: Colors.surface },
  scrollContent: { flexGrow: 1, justifyContent: 'center', padding: 20 },
  card: {
    backgroundColor: Colors.surfaceContainerLowest,
    borderRadius: 24,
    padding: 24,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    gap: 14,
  },
  brandHeader: { alignItems: 'center', gap: 8, marginBottom: 4 },
  logoBox: {
    width: 52,
    height: 52,
    borderRadius: 16,
    backgroundColor: Colors.primaryContainer,
    alignItems: 'center',
    justifyContent: 'center',
  },
  title: { fontSize: 22, fontWeight: '700', color: Colors.onSurface },
  subtitle: {
    fontSize: 12,
    color: Colors.secondary,
    textAlign: 'center',
    lineHeight: 18,
  },
  tabs: {
    flexDirection: 'row',
    backgroundColor: Colors.surfaceContainerHigh,
    borderRadius: 12,
    padding: 4,
  },
  tab: { flex: 1, paddingVertical: 9, borderRadius: 9, alignItems: 'center' },
  tabActive: { backgroundColor: Colors.surfaceContainerLowest },
  tabText: { fontSize: 12, fontWeight: '600', color: Colors.onSurfaceVariant },
  tabTextActive: { color: Colors.onSurface },
  fieldGroup: { gap: 5 },
  label: { fontSize: 12, fontWeight: '600', color: Colors.onSurfaceVariant },
  input: {
    height: 44,
    borderRadius: 12,
    backgroundColor: Colors.surfaceContainerLow,
    borderWidth: 1,
    borderColor: Colors.outlineVariant,
    paddingHorizontal: 14,
    fontSize: 14,
    color: Colors.onSurface,
  },
  errorBox: {
    flexDirection: 'row',
    alignItems: 'center',
    gap: 8,
    padding: 12,
    borderRadius: 12,
    backgroundColor: Colors.errorContainer,
  },
  errorText: { flex: 1, fontSize: 12, color: Colors.onErrorContainer, fontWeight: '500' },
  submitBtn: {
    height: 48,
    borderRadius: 12,
    backgroundColor: Colors.primaryContainer,
    flexDirection: 'row',
    alignItems: 'center',
    justifyContent: 'center',
    gap: 8,
    marginTop: 4,
  },
  submitBtnDisabled: { opacity: 0.7 },
  submitBtnText: { fontSize: 14, fontWeight: '700', color: Colors.onPrimary },
  footerNote: { fontSize: 11, color: Colors.secondary, textAlign: 'center' },
});
