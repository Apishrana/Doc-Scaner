import * as SecureStore from 'expo-secure-store';
import * as FileSystem from 'expo-file-system/legacy';
import * as Sharing from 'expo-sharing';
import { Platform } from 'react-native';

import {
  AuditLogRecord,
  AuthUser,
  DashboardStats,
  DocumentItem,
  NotificationRecord,
  PIIAction,
  PIICategory,
  PIIDetection,
  PIIType,
  RedactionConfig,
  RedactionOutput,
  RedactionMode,
  ScanJob,
  ScanPolicy,
} from '../types/api';

const TOKEN_STORE_KEY = 'privacy_scanner_jwt_token';
const API_BASE_URL = (
  process.env.EXPO_PUBLIC_BACKEND_URL || 'http://127.0.0.1:8000'
).replace(/\/+$/, '');

let memoryToken: string | null = null;
let unauthorizedCallback: (() => void) | null = null;

export function setUnauthorizedHandler(callback: (() => void) | null): void {
  unauthorizedCallback = callback;
}

async function readToken(): Promise<string | null> {
  if (memoryToken) return memoryToken;
  if (Platform.OS === 'web') {
    if (typeof localStorage === 'undefined') return null;
    memoryToken = localStorage.getItem(TOKEN_STORE_KEY);
    return memoryToken;
  }
  memoryToken = await SecureStore.getItemAsync(TOKEN_STORE_KEY);
  return memoryToken;
}

export async function initApiConfig(): Promise<{ token: string | null }> {
  return { token: await readToken() };
}

export async function setStoredToken(token: string | null): Promise<void> {
  memoryToken = token;
  if (Platform.OS === 'web') {
    if (typeof localStorage !== 'undefined') {
      if (token) localStorage.setItem(TOKEN_STORE_KEY, token);
      else localStorage.removeItem(TOKEN_STORE_KEY);
    }
    return;
  }
  if (token) await SecureStore.setItemAsync(TOKEN_STORE_KEY, token);
  else await SecureStore.deleteItemAsync(TOKEN_STORE_KEY);
}

export async function clearStoredToken(): Promise<void> {
  await setStoredToken(null);
}

async function apiRequest<T>(
  path: string,
  options: RequestInit = {},
  protectedRequest = true,
): Promise<T> {
  const headers = new Headers(options.headers);
  const multipart = typeof FormData !== 'undefined' && options.body instanceof FormData;
  if (!multipart && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }
  if (protectedRequest) {
    const token = await readToken();
    if (token) headers.set('Authorization', `Bearer ${token}`);
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, { ...options, headers });
  } catch {
    throw new Error('Could not reach the Privacy Scanner service. Check the API URL and network.');
  }

  if (response.status === 401 && protectedRequest) {
    await clearStoredToken();
    unauthorizedCallback?.();
    throw new Error('Your session expired. Please sign in again.');
  }
  if (response.status === 204) return {} as T;

  const responseText = await response.text();
  let payload: unknown = {};
  try {
    payload = responseText ? JSON.parse(responseText) : {};
  } catch {
    payload = {};
  }
  if (!response.ok) {
    const errorObject = isRecord(payload) ? payload : {};
    const rawDetail = errorObject.detail;
    const detail = typeof rawDetail === 'string'
      ? rawDetail
      : Array.isArray(rawDetail)
        ? rawDetail.map((issue) => {
            if (!isRecord(issue)) return '';
            const location = Array.isArray(issue.loc)
              ? issue.loc.filter((part) => typeof part === 'string' && part !== 'body').join('.')
              : '';
            const message = typeof issue.msg === 'string' ? issue.msg : 'Invalid value';
            return location ? `${location}: ${message}` : message;
          }).filter(Boolean).join('; ')
        : '';
    throw new Error(detail || `Request failed (${response.status}) at ${path}.`);
  }
  return payload as T;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function asRecords(value: unknown): Record<string, unknown>[] {
  if (!Array.isArray(value)) return [];
  return value.filter(isRecord);
}

function asUuid(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(value)
    ? value
    : undefined;
}

function getString(raw: Record<string, unknown>, ...keys: string[]): string {
  for (const key of keys) {
    const value = raw[key];
    if (value !== null && value !== undefined) return String(value);
  }
  return '';
}

function normalizeUser(raw: Record<string, unknown>, fallbackEmail = ''): AuthUser {
  const email = getString(raw, 'email', 'Email') || fallbackEmail;
  return {
    id: getString(raw, 'id', 'user_id') || 'me',
    name: getString(raw, 'user_name', 'name', 'Name') || email.split('@')[0] || 'User',
    email,
    role: getString(raw, 'role') || 'User',
    workspace: 'Privacy Scanner',
    created_at: getString(raw, 'created_at', 'createdAt'),
  };
}

function normalizeJob(raw: Record<string, unknown>): ScanJob {
  const rawStatus = getString(raw, 'status').toLowerCase();
  const status = rawStatus === 'running' ? 'processing' : rawStatus === 'done' ? 'completed' : rawStatus;
  return {
    id: getString(raw, 'id'),
    task_type: (getString(raw, 'task_type') || 'scan') as ScanJob['task_type'],
    document_id: getString(raw, 'document_id', 'documentId'),
    policy_id: getString(raw, 'policy_id', 'policyId'),
    status: (status || 'queued') as ScanJob['status'],
    detections_count: Number(raw.pii_count ?? raw.detections_count ?? 0),
    error_message: getString(raw, 'error', 'error_message'),
    created_at: getString(raw, 'created_at', 'createdAt'),
    completed_at: getString(raw, 'finished_at', 'completed_at'),
  };
}

function categoryFor(code: string): PIICategory {
  const name = code.toUpperCase();
  if (/AADHAAR|PAN|PASSPORT|DRIVING_LICENSE|VOTER_ID|GOV|LICENSE/.test(name)) return 'gov_id';
  if (/BANK|IFSC|CREDIT|FINANCIAL|ACCOUNT/.test(name)) return 'financial';
  if (/EMAIL|PHONE|ADDRESS|IP_ADDRESS|PINCODE|CONTACT/.test(name)) return 'contact';
  return 'names';
}

function normalizeDetection(raw: Record<string, unknown>): PIIDetection {
  const code = getString(raw, 'code', 'pii_type_code');
  const label = getString(raw, 'name', 'label', 'pii_type_name') || code || 'Sensitive data';
  const rawConfidence = Number(raw.confidence ?? 0);
  const action = getString(raw, 'action').toLowerCase();
  return {
    id: getString(raw, 'id'),
    pii_type_id: typeof raw.pii_type_id === 'number' || typeof raw.pii_type_id === 'string'
      ? raw.pii_type_id
      : undefined,
    label,
    category: categoryFor(code || label),
    // The backend intentionally does not return the unmasked value.
    value: getString(raw, 'masked_value') || '••••',
    masked_value: getString(raw, 'masked_value') || '••••',
    page: Math.max(1, Number(raw.page_no ?? raw.page ?? 1)),
    line: 1,
    confidence: rawConfidence <= 1 ? rawConfidence * 100 : rawConfidence,
    action: (action === 'ignore' ? 'ignore' : action === 'redact' ? 'redact' : 'pending') as PIIAction,
    context_snippet: getString(raw, 'masked_value') || 'Sensitive value detected',
  };
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return 'Unknown size';
  const units = ['B', 'KB', 'MB', 'GB'];
  const unitIndex = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** unitIndex).toFixed(unitIndex ? 1 : 0)} ${units[unitIndex]}`;
}

function normalizeDocument(raw: Record<string, unknown>): DocumentItem {
  const fileName = getString(raw, 'filename', 'file_name', 'fileName') || 'Document';
  const mimeType = getString(raw, 'mime_type', 'mimeType') || 'application/octet-stream';
  const sizeBytes = Number(raw.size_bytes ?? raw.file_size_bytes ?? 0);
  const sourceStatus = getString(raw, 'status').toLowerCase();
  const rawStatus = sourceStatus === 'redacted' ? 'sanitized' : sourceStatus;
  return {
    id: getString(raw, 'id'),
    file_name: fileName,
    mime_type: mimeType,
    file_type: mimeType === 'application/pdf' ? 'pdf' : mimeType.startsWith('image/') ? 'image' : 'text',
    file_size_bytes: sizeBytes,
    file_size_label: formatBytes(sizeBytes),
    page_count: 1,
    department: 'Private workspace',
    sha256: getString(raw, 'sha256'),
    status: (rawStatus || 'uploaded') as DocumentItem['status'],
    uploaded_at: getString(raw, 'updated_at', 'uploaded_at', 'created_at'),
  };
}

function normalizePolicy(raw: Record<string, unknown>): ScanPolicy {
  return {
    id: getString(raw, 'id'),
    name: getString(raw, 'name') || 'Scan policy',
    min_confidence: Number(raw.min_confidence ?? 0.7),
    pii_type_ids: Array.isArray(raw.pii_type_ids) ? raw.pii_type_ids.map(Number) : [],
  };
}

function normalizeRedaction(raw: Record<string, unknown>, job?: ScanJob): RedactionOutput {
  const redactionMode = getString(raw, 'mode') as RedactionMode;
  const outputFileName =
    getString(raw, 'output_file_name', 'outputFileName') || 'sanitized-document';
  const rawCount = raw.redacted_count ?? raw.redactedCount ?? job?.detections_count ?? 0;
  return {
    id: getString(raw, 'id'),
    scan_job_id: getString(raw, 'scan_job_id'),
    mode: redactionMode || 'blackout',
    output_file_name: outputFileName,
    redacted_count: Number(rawCount),
    sha256: getString(raw, 'sha256'),
    created_at: getString(raw, 'created_at'),
  };
}

function normalizeAuditRecord(raw: Record<string, unknown>): AuditLogRecord {
  const action = getString(raw, 'action') || 'activity';
  return {
    id: getString(raw, 'id'),
    document_id: getString(raw, 'entity_id'),
    action,
    title: action.replace(/[._]/g, ' ').replace(/\b\w/g, (letter) => letter.toUpperCase()),
    description: getString(raw, 'entity') || 'Privacy Scanner activity',
    state: 'completed',
    timestamp: getString(raw, 'created_at'),
  };
}

export async function signup(payload: { name: string; email: string; password: string }) {
  const rawUser = await apiRequest<Record<string, unknown>>(
    '/auth/signup',
    {
      method: 'POST',
      body: JSON.stringify({ Name: payload.name, Email: payload.email, Password: payload.password }),
    },
    false,
  );
  // This API intentionally issues JWTs only from /auth/login.
  return login({ email: payload.email, password: payload.password }, payload.name, rawUser);
}

export async function login(
  payload: { email: string; password: string },
  fallbackName = '',
  signupUser?: Record<string, unknown>,
): Promise<{ access_token: string; user: AuthUser }> {
  const response = await apiRequest<Record<string, unknown>>(
    '/auth/login',
    { method: 'POST', body: JSON.stringify({ Email: payload.email, Password: payload.password }) },
    false,
  );
  const token = getString(response, 'access_token');
  if (!token) throw new Error('The server did not return a sign-in token.');
  await setStoredToken(token);
  try {
    return { access_token: token, user: await getMe() };
  } catch (error) {
    if (signupUser) return { access_token: token, user: normalizeUser(signupUser, payload.email) };
    return {
      access_token: token,
      user: normalizeUser({ email: payload.email, user_name: fallbackName }, payload.email),
    };
  }
}

export async function getMe(): Promise<AuthUser> {
  const raw = await apiRequest<Record<string, unknown>>('/auth/me');
  return normalizeUser(raw);
}

export async function uploadDocumentInParts(
  file: { uri: string; name: string; mimeType: string },
  onProgress?: (uploadedParts: number, totalParts: number) => void,
): Promise<DocumentItem> {
  return uploadDocumentInPartsInternal(file, onProgress);
}

function decodeBase64Bytes(value: string): ArrayBuffer {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes.buffer;
}

async function uploadDocumentInPartsInternal(
  file: { uri: string; name: string; mimeType: string },
  onProgress?: (uploadedParts: number, totalParts: number) => void,
): Promise<DocumentItem> {
  let browserFile: Blob | null = null;
  let fileSize = 0;
  if (Platform.OS === 'web') {
    const fileResponse = await fetch(file.uri);
    if (!fileResponse.ok) throw new Error('Could not read the selected document. Please choose it again.');
    browserFile = await fileResponse.blob();
    fileSize = browserFile.size;
  } else {
    const info = await FileSystem.getInfoAsync(file.uri);
    if (!info.exists || typeof info.size !== 'number') {
      throw new Error('Could not read the selected document. Please choose it again.');
    }
    fileSize = info.size;
  }

  if (!fileSize) throw new Error('The selected file is empty.');

  const session = await apiRequest<Record<string, unknown>>('/documents/uploads', {
    method: 'POST',
    body: JSON.stringify({}),
  });
  const uploadId = getString(session, 'upload_id');
  const chunkSize = Number(session.chunk_size ?? 1024 * 1024);
  const maxFileBytes = Number(session.max_file_bytes ?? 25 * 1024 * 1024);
  if (!uploadId || !Number.isSafeInteger(chunkSize) || chunkSize <= 0) {
    throw new Error('The server could not start this upload.');
  }
  if (fileSize > maxFileBytes) {
    throw new Error(`This file is larger than the ${Math.floor(maxFileBytes / (1024 * 1024))} MB upload limit.`);
  }

  const totalParts = Math.ceil(fileSize / chunkSize);
  let attemptedParts = 0;
  try {
    for (let partIndex = 0; partIndex < totalParts; partIndex += 1) {
      const position = partIndex * chunkSize;
      const length = Math.min(chunkSize, fileSize - position);
      let partBytes: ArrayBuffer;
      if (browserFile) {
        partBytes = await browserFile.slice(position, position + length).arrayBuffer();
      } else {
        const encodedPart = await FileSystem.readAsStringAsync(file.uri, {
          encoding: FileSystem.EncodingType.Base64,
          position,
          length,
        });
        partBytes = decodeBase64Bytes(encodedPart);
      }

      attemptedParts = partIndex + 1;
      await apiRequest(`/documents/uploads/${uploadId}/parts/${partIndex}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'application/octet-stream' },
        body: new Blob([partBytes], { type: 'application/octet-stream' }),
      });
      onProgress?.(partIndex + 1, totalParts);
    }

    const raw = await apiRequest<unknown>(`/documents/uploads/${uploadId}/complete`, {
      method: 'POST',
      body: JSON.stringify({
        filename: file.name,
        mime_type: file.mimeType,
        size_bytes: fileSize,
        part_count: totalParts,
      }),
    });
    const record = isRecord(raw) && isRecord(raw.document) ? raw.document : raw;
    if (!isRecord(record) || !getString(record, 'id')) {
      throw new Error('Upload finished, but the server did not return the saved document.');
    }
    return normalizeDocument(record);
  } catch (error) {
    await apiRequest(`/documents/uploads/${uploadId}?part_count=${attemptedParts}`, {
      method: 'DELETE',
    }).catch(() => undefined);
    throw error;
  }
}

async function listRawDocuments(): Promise<Record<string, unknown>[]> {
  const raw = await apiRequest<unknown>('/documents/');
  if (Array.isArray(raw)) {
    if (raw.every((item) => typeof item === 'string')) {
      return Promise.all(raw.map((id) => apiRequest<Record<string, unknown>>(`/documents/${id}`)));
    }
    return asRecords(raw);
  }
  if (isRecord(raw)) return asRecords(raw.items ?? raw.documents ?? raw.data);
  return [];
}

export async function listDocuments(params?: { page?: number; limit?: number; status?: string; search?: string }) {
  let items = (await listRawDocuments()).map(normalizeDocument);
  const jobs = await listScanJobs(100).catch(() => ({ items: [] as ScanJob[] }));
  const latestJobs = new Map<string, ScanJob>();
  for (const job of jobs.items) {
    if (job.document_id && !latestJobs.has(job.document_id)) latestJobs.set(job.document_id, job);
  }
  items = items.map((item) => {
    const job = latestJobs.get(item.id);
    if (item.status === 'sanitized') return item;
    if (job?.status === 'processing' || job?.status === 'queued') item.status = 'scanning';
    else if (job?.status === 'completed') {
      item.status = (job.detections_count ?? 0) > 0 ? 'flagged' : 'scanned';
    }
    return item;
  });
  const statusFilter = params?.status?.toLowerCase();
  const search = params?.search?.trim().toLowerCase();
  if (statusFilter && statusFilter !== 'all') items = items.filter((item) => item.status === statusFilter);
  if (search) items = items.filter((item) => item.file_name?.toLowerCase().includes(search));
  const limit = Math.max(1, params?.limit ?? 12);
  const total = items.length;
  const totalPages = Math.max(1, Math.ceil(total / limit));
  const page = Math.min(Math.max(1, params?.page ?? 1), totalPages);
  return { items: items.slice((page - 1) * limit, page * limit), total, page, total_pages: totalPages };
}

export async function getDocumentDetails(documentId: string) {
  const document = normalizeDocument(await apiRequest<Record<string, unknown>>(`/documents/${documentId}`));
  const [jobsResponse, auditResponse] = await Promise.all([
    listScanJobs(100),
    listAuditLogs(1, 100).catch(() => ({ items: [] as AuditLogRecord[], total: 0, page: 1, total_pages: 1 })),
  ]);
  const documentJobs = jobsResponse.items.filter((job) => job.document_id === documentId);
  const latestJob = documentJobs.find((job) => job.task_type !== 'redaction') ?? null;
  const [detections, redactions] = latestJob
    ? await Promise.all([listDetections(latestJob.id), listRedactions(latestJob.id)])
    : [{ items: [] as PIIDetection[] }, { items: [] as RedactionOutput[] }];
  const latestRedaction = redactions.items[0] ?? null;
  if (latestRedaction) document.status = 'sanitized';
  else if (latestJob?.status === 'completed') {
    document.status = (latestJob.detections_count ?? 0) > 0 ? 'flagged' : 'scanned';
  } else if (latestJob?.status === 'failed') {
    document.status = 'failed';
  }
  return {
    document,
    latest_scan_job: latestJob,
    detections: detections.items,
    latest_redaction: latestRedaction,
    audit_trail: auditResponse.items.filter((event) => event.document_id === documentId),
  };
}

export async function deleteDocument(documentId: string): Promise<void> {
  await apiRequest(`/documents/${documentId}`, { method: 'DELETE' });
}

export async function startDocumentScan(documentId: string, policyId?: string): Promise<ScanJob> {
  const raw = await apiRequest<unknown>(`/documents/${documentId}/scan`, {
    method: 'POST', body: JSON.stringify({ policy_id: policyId || null }),
  });
  return normalizeJob(isRecord(raw) && isRecord(raw.scan_job) ? raw.scan_job : (raw as Record<string, unknown>));
}

export async function listScanJobs(limit = 50, offset = 0): Promise<{ items: ScanJob[] }> {
  const raw = await apiRequest<unknown>(`/scan-jobs?limit=${limit}&offset=${offset}`);
  return { items: asRecords(raw).map(normalizeJob) };
}

export async function getScanJob(jobId: string): Promise<{ scan_job: ScanJob; detections_count: number }> {
  const raw = await apiRequest<Record<string, unknown>>(`/scan-jobs/${jobId}`);
  const job = normalizeJob(isRecord(raw.scan_job) ? raw.scan_job : raw);
  return { scan_job: job, detections_count: job.detections_count ?? 0 };
}

export async function retryScanJob(jobId: string): Promise<ScanJob> {
  return normalizeJob(await apiRequest<Record<string, unknown>>(`/scan-jobs/${jobId}/retry`, { method: 'POST' }));
}

export async function cancelScanJob(jobId: string): Promise<ScanJob> {
  return normalizeJob(await apiRequest<Record<string, unknown>>(`/scan-jobs/${jobId}/cancel`, { method: 'POST' }));
}

export async function listDetections(jobId: string): Promise<{ items: PIIDetection[] }> {
  const raw = await apiRequest<unknown>(`/scan-jobs/${jobId}/detections?limit=500`);
  return { items: asRecords(raw).map(normalizeDetection) };
}

export async function updateDetectionAction(jobId: string, detectionId: string, action: PIIAction): Promise<void> {
  await apiRequest(`/scan-jobs/${jobId}/detections/${detectionId}`, {
    method: 'PATCH', body: JSON.stringify({ action }),
  });
}

export async function bulkUpdateDetections(jobId: string, action: PIIAction, detectionIds: string[]): Promise<void> {
  if (detectionIds.length) {
    await apiRequest(`/scan-jobs/${jobId}/detections/bulk`, {
      method: 'PATCH', body: JSON.stringify({ detection_ids: detectionIds, action }),
    });
  }
}

export async function generateSanitizedDocument(jobId: string, config: RedactionConfig): Promise<RedactionOutput> {
  const response = await apiRequest<Record<string, unknown>>(`/scan-jobs/${jobId}/redactions`, {
    method: 'POST', body: JSON.stringify({ mode: config.mode }),
  });
  const rawRedaction = isRecord(response.redaction) ? response.redaction : response;
  const redactionId = getString(rawRedaction, 'id');
  const redactionJob = isRecord(response.job) ? normalizeJob(response.job) : null;
  if (!redactionId || !redactionJob) throw new Error('The server did not queue the redaction job.');
  let job = redactionJob;
  while (job.status === 'queued' || job.status === 'processing') {
    await new Promise((resolve) => setTimeout(resolve, 1000));
    job = (await getScanJob(job.id)).scan_job;
  }
  if (job.status !== 'completed') throw new Error(job.error_message || 'Redaction failed.');
  try {
    return (await getRedactionDetails(redactionId)).redaction;
  } catch {
    return normalizeRedaction(rawRedaction, job);
  }
}

export async function listRedactions(jobId: string): Promise<{ items: RedactionOutput[] }> {
  const raw = await apiRequest<unknown>(`/scan-jobs/${jobId}/redactions`);
  return {
    items: asRecords(raw)
      .filter((record) => Boolean(record.output_storage_key))
      .map((record) => normalizeRedaction(record)),
  };
}

export async function getRedactionDetails(redactionId: string): Promise<{ redaction: RedactionOutput }> {
  const raw = await apiRequest<Record<string, unknown>>(`/redactions/${redactionId}`);
  return { redaction: normalizeRedaction(isRecord(raw.redaction) ? raw.redaction : raw) };
}

export async function getSanitizedPreview(redactionId: string) {
  return { redaction: (await getRedactionDetails(redactionId)).redaction, sections: [] };
}

export async function downloadAndShareProtectedFile(endpointPath: string, fileName: string): Promise<void> {
  const token = await readToken();
  if (Platform.OS === 'web') {
    const response = await fetch(`${API_BASE_URL}${endpointPath}`, {
      headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!response.ok) throw new Error(`Download failed (${response.status}).`);
    const blobUrl = URL.createObjectURL(await response.blob());
    const link = document.createElement('a');
    link.href = blobUrl;
    link.download = fileName;
    link.click();
    URL.revokeObjectURL(blobUrl);
    return;
  }
  const targetPath = `${FileSystem.cacheDirectory ?? ''}${fileName.replace(/[^a-zA-Z0-9._-]/g, '_')}`;
  const downloaded = await FileSystem.downloadAsync(`${API_BASE_URL}${endpointPath}`, targetPath, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (downloaded.status === 401) {
    await clearStoredToken();
    unauthorizedCallback?.();
    throw new Error('Your session expired. Please sign in again.');
  }
  if (downloaded.status < 200 || downloaded.status >= 300) throw new Error(`Download failed (${downloaded.status}).`);
  if (await Sharing.isAvailableAsync()) await Sharing.shareAsync(downloaded.uri);
}

export async function listPolicies(): Promise<ScanPolicy[]> {
  return asRecords(await apiRequest<unknown>('/policies')).map(normalizePolicy);
}

export async function createPolicy(payload: { name: string; min_confidence?: number; pii_type_ids?: number[] }): Promise<ScanPolicy> {
  const raw = await apiRequest<Record<string, unknown>>('/policies', {
    method: 'POST', body: JSON.stringify(payload),
  });
  return normalizePolicy(isRecord(raw.policy) ? raw.policy : raw);
}

export async function updatePolicy(
  policyId: string,
  payload: { name?: string; min_confidence?: number; pii_type_ids?: number[] },
): Promise<ScanPolicy> {
  const raw = await apiRequest<Record<string, unknown>>(`/policies/${policyId}`, {
    method: 'PATCH', body: JSON.stringify(payload),
  });
  return normalizePolicy(isRecord(raw.policy) ? raw.policy : raw);
}

export async function deletePolicy(policyId: string): Promise<void> {
  await apiRequest(`/policies/${policyId}`, { method: 'DELETE' });
}

export async function listPiiTypes(): Promise<PIIType[]> {
  const records = asRecords(await apiRequest<unknown>('/pii-types?enabled_only=true'));
  return records.map((raw) => ({
    id: (raw.id ?? '') as number | string,
    name: getString(raw, 'name', 'text', 'code'),
    category: categoryFor(getString(raw, 'code')),
    description: getString(raw, 'text', 'code'),
    is_enabled: Boolean(raw.enabled),
  }));
}

export async function listNotifications(limit = 50, offset = 0): Promise<NotificationRecord[]> {
  const records = asRecords(await apiRequest<unknown>(`/notifications?limit=${limit}&offset=${offset}`));
  return records.map((raw) => ({
    id: getString(raw, 'id'),
    title: getString(raw, 'title'),
    detail: getString(raw, 'body'),
    document_id: getString(raw, 'document_id'),
    read: false,
    created_at: getString(raw, 'created_at'),
  }));
}

export async function getDashboardStats(): Promise<DashboardStats> {
  const raw = await apiRequest<Record<string, unknown>>('/dashboard/stats');
  return {
    total_documents: Number(raw.documents_count ?? 0),
    completed_scans: Number(raw.completed_scans_count ?? 0),
    pii_detected: Number(raw.pii_detections_count ?? 0),
    protected_sanitized: Number(raw.protected_sanitized_count ?? 0),
    avg_accuracy: 0,
  };
}

export async function getRecentScans(limit = 10): Promise<DocumentItem[]> {
  const jobs = asRecords(await apiRequest<unknown>(`/dashboard/recent-scans?limit=${limit}`)).map(normalizeJob);
  const documentIds = [...new Set(jobs.map((job) => job.document_id).filter(Boolean))];
  const documents = await Promise.all(documentIds.map(async (id) => {
    const document = normalizeDocument(await apiRequest<Record<string, unknown>>(`/documents/${id}`));
    const latestJob = jobs.find((job) => job.document_id === id);
    if (document.status !== 'sanitized' && latestJob?.status === 'completed') {
      document.status = (latestJob.detections_count ?? 0) > 0 ? 'flagged' : 'scanned';
    } else if (latestJob?.status === 'queued' || latestJob?.status === 'processing') {
      document.status = 'scanning';
    }
    return document;
  }));
  return documents;
}

export async function listAuditLogs(page = 1, limit = 20) {
  const safeLimit = Math.min(100, Math.max(1, limit));
  const offset = (Math.max(1, page) - 1) * safeLimit;
  const records = asRecords(await apiRequest<unknown>(`/audit-logs?limit=${safeLimit}&offset=${offset}`));
  const items = records.map(normalizeAuditRecord);
  return { items, total: offset + items.length, page: Math.max(1, page), total_pages: Math.max(1, Math.ceil((offset + items.length) / safeLimit)) };
}

export async function checkHealth(): Promise<{ apiStatus: string; dbStatus: string }> {
  const [api, database] = await Promise.all([
    apiRequest<Record<string, unknown>>('/health', {}, false),
    apiRequest<Record<string, unknown>>('/health/db', {}, false),
  ]);
  return { apiStatus: getString(api, 'status') || 'ok', dbStatus: getString(database, 'database', 'status') || 'connected' };
}
