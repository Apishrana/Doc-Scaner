export type PIICategory = 'gov_id' | 'financial' | 'names' | 'contact';
export type PIIAction = 'redact' | 'ignore' | 'pending';
export type RedactionTechnique = 'blackout' | 'masking' | 'synthetic';
export type RedactionMode = 'blackout' | 'mask' | 'remove';
export type DocumentStatus =
  | 'uploaded'
  | 'scanning'
  | 'scanned'
  | 'redacted'
  | 'flagged'
  | 'sanitized'
  | 'failed';
export type ScanJobStatus = 'queued' | 'processing' | 'completed' | 'failed' | 'cancelled';

export interface AuthUser {
  id: string;
  name: string;
  email: string;
  role?: string;
  workspace?: string;
  created_at?: string;
}

export interface DocumentSection {
  page: number;
  heading: string;
  lines: string[];
}

export interface PIIDetection {
  id: string;
  pii_type_id?: string | number;
  piiTypeId?: string | number;
  label: string;
  category: PIICategory;
  value: string;
  masked_value?: string;
  maskedValue?: string;
  synthetic_value?: string;
  syntheticValue?: string;
  page: number;
  line: number;
  confidence: number;
  action: PIIAction;
  context_snippet?: string;
  contextSnippet?: string;
}

export interface ScanJob {
  id: string;
  document_id?: string;
  documentId?: string;
  policy_id?: string;
  policyId?: string;
  policy_name?: string;
  policyName?: string;
  status: ScanJobStatus;
  latency_sec?: number;
  latencySec?: number;
  accuracy_pct?: number;
  accuracyPct?: number;
  detections_count?: number;
  detectionsCount?: number;
  error_message?: string;
  errorMessage?: string;
  created_at?: string;
  createdAt?: string;
  completed_at?: string;
  completedAt?: string;
}

export interface RedactionConfig {
  technique: RedactionTechnique;
  mode?: RedactionMode;
  redact_confirmed: boolean;
  strip_metadata: boolean;
  flatten_layers: boolean;
  retain_ocr_search: boolean;
  output_file_name: string;
  compliance_watermark: boolean;
}

export interface RedactionOutput {
  id: string;
  document_id?: string;
  documentId?: string;
  scan_job_id?: string;
  scanJobId?: string;
  receipt_id?: string;
  receiptId?: string;
  technique?: RedactionTechnique;
  mode?: RedactionMode;
  output_file_name?: string;
  outputFileName?: string;
  compliance_watermark?: boolean;
  complianceWatermark?: boolean;
  redacted_count?: number;
  redactedCount?: number;
  sha256: string;
  created_at?: string;
  createdAt?: string;
}

export interface DocumentItem {
  id: string;
  file_name?: string;
  fileName?: string;
  mime_type?: string;
  mimeType?: string;
  file_type?: 'pdf' | 'image' | 'text';
  fileType?: 'pdf' | 'image' | 'text';
  file_size_bytes?: number;
  fileSizeBytes?: number;
  file_size_label?: string;
  fileSizeLabel?: string;
  page_count?: number;
  pageCount?: number;
  department?: string;
  sha256?: string;
  status: DocumentStatus;
  uploaded_at?: string;
  uploadedAt?: string;
  uploaded_by?: string;
  uploadedBy?: string;
  sections?: DocumentSection[];
  latest_scan_job?: ScanJob | null;
  latest_redaction?: RedactionOutput | null;
  detections_count?: number;
}

export interface ScanPolicy {
  id: string;
  name: string;
  min_confidence?: number;
  confidence_threshold?: number;
  confidenceThreshold?: number;
  pii_type_ids?: number[];
  description?: string;
  badge?: string;
  is_active?: boolean;
  isActive?: boolean;
  is_system_default?: boolean;
  isSystemDefault?: boolean;
}

export interface PIIType {
  id: number | string;
  name: string;
  category: PIICategory;
  description: string;
  example_masked?: string;
  exampleMasked?: string;
  regulatory_standard?: string;
  regulatoryStandard?: string;
  is_enabled?: boolean;
}

export interface NotificationRecord {
  id: string;
  title: string;
  detail: string;
  document_id?: string;
  documentId?: string;
  read: boolean;
  created_at?: string;
  createdAt?: string;
}

export interface AuditLogRecord {
  id: string;
  document_id?: string;
  documentId?: string;
  action: string;
  title: string;
  description: string;
  state: 'completed' | 'alert' | 'pending';
  timestamp: string;
}

export interface DashboardStats {
  total_documents: number;
  completed_scans: number;
  pii_detected: number;
  protected_sanitized: number;
  avg_accuracy: number;
}
