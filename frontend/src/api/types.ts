// Response shapes of the RansomGuard API (see docs/api.md). Keep in sync with the backend.

export type VerdictKey = 'malware_like' | 'review' | 'low';
export type Direction = 'higher' | 'lower' | 'same';

export interface Verdict {
  key: VerdictKey;
  label: string;
}

export interface Contribution {
  feature: string;
  label: string;
  description: string;
  group: string;
  value: number;
  benign_typical: number;
  direction: Direction;
  contribution: number;
  z_score: number;
}

export interface Explanation {
  summary: string;
  raises_score: Contribution[];
  lowers_score: Contribution[];
}

export interface ScanSummary {
  id: string;
  created_at: string;
  sample_id: string | null;
  batch_id: string | null;
  verdict: Verdict;
  score: { logit: number; probability: number };
  threshold_used: number;
  model_version: string;
}

export interface ScanDetail extends ScanSummary {
  thresholds: { malware_like_logit: number; review_logit: number };
  model: { version: string };
  explanation: Explanation;
  input: { out_of_range: string[]; unusual: boolean; notices: string[] };
  features: Record<string, number> | null;
  advisory: string;
}

export interface Paged<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  has_more?: boolean;
}

export interface BatchView {
  id: string;
  created_at: string;
  filename: string;
  status: 'queued' | 'running' | 'cancelling' | 'completed' | 'cancelled' | 'failed';
  rows: { total: number; scored: number; failed: number };
  progress: number;
  counts: Record<VerdictKey, number>;
  started_at: string | null;
  finished_at: string | null;
  error: string | null;
  model_version: string | null;
  threshold_used: number | null;
}

export interface ModelThresholds {
  malware_like_logit: number;
  review_logit: number;
  malware_like_logit_default: number;
  override_active: boolean;
  malware_like_probability: number;
  review_probability: number;
}

export interface DashboardSummary {
  generated_at: string;
  period_days: number;
  totals: {
    all_time: number;
    today: number;
    last_7_days: number;
    by_verdict_all_time: Record<VerdictKey, number>;
    by_verdict_period: Record<VerdictKey, number>;
  };
  flagged_rate: number | null;
  needs_review: number;
  unusual_inputs: number;
  trend: Array<{ date: string } & Record<VerdictKey, number>>;
  recent_scans: ScanSummary[];
  batches: { active: BatchView[]; recent: BatchView[] };
  model: { ready: boolean; version: string | null; thresholds: ModelThresholds | null };
}

export interface FeatureInfo {
  name: string;
  label: string;
  description: string;
  group: string;
  typical: number;
  min: number;
  max: number;
}

export interface FeatureCatalog {
  groups: string[];
  features: FeatureInfo[];
}

export interface ModelInfo {
  available: boolean;
  version?: string;
  verdict_labels?: { high: string; review: string; low: string };
  thresholds?: ModelThresholds;
  known_limitations?: string[];
  advisory: string;
}

export interface SettingsResponse {
  settings: {
    retention_days: number;
    store_features: boolean;
    theme: 'system' | 'light' | 'dark';
    threshold_override_logit: number | null;
  };
  threshold?: {
    default_logit: number;
    active_logit: number;
    override_active: boolean;
    allowed_range_logit: [number, number];
    review_logit: number;
    warning: string;
  };
}

export interface SessionInfo {
  user: { username: string };
  csrf_token: string;
  expires_at: string;
}

export interface ScanRequest {
  features: Record<string, number>;
  sample_id?: string;
}
