// Sample API responses for rendering tests. Values are illustrative, not real samples.
import type { DashboardSummary, FeatureCatalog, ScanDetail } from '../api/types';

export const CATALOG: FeatureCatalog = {
  groups: ['Processes', 'Windows services'],
  features: [
    { name: 'pslist.nproc', label: 'Number of processes', description: 'How many processes were running.', group: 'Processes', typical: 42, min: 20, max: 240 },
    { name: 'pslist.nppid', label: 'Distinct parent processes', description: 'How many parents started them.', group: 'Processes', typical: 12, min: 5, max: 60 },
    { name: 'svcscan.nservices', label: 'Total services', description: 'The number of services.', group: 'Windows services', typical: 395, min: 90, max: 600 },
  ],
};

const base = {
  id: 'e45208bbdd0e47acabf10d6f22e53f8d',
  created_at: '2026-01-01T12:00:00+00:00',
  batch_id: null,
  threshold_used: 1.846,
  model_version: '0.1.0',
  thresholds: { malware_like_logit: 1.846, review_logit: -6.833 },
  model: { version: '0.1.0' },
  advisory: 'Decision-support triage only. This is not antivirus or EDR.',
};

export const SCAN_MALWARE: ScanDetail = {
  ...base,
  sample_id: 'host-17',
  verdict: { key: 'malware_like', label: 'Malware-like profile' },
  score: { logit: 21.4, probability: 0.9999999 },
  explanation: {
    summary: 'These features differ most from typical benign samples and pushed the score up.',
    raises_score: [
      { feature: 'svcscan.nservices', label: 'Total services', description: 'The number of services.', group: 'Windows services', value: 94, benign_typical: 395, direction: 'lower', contribution: 12.3, z_score: -2 },
      { feature: 'pslist.nproc', label: 'Number of processes', description: 'How many processes were running.', group: 'Processes', value: 240, benign_typical: 42, direction: 'higher', contribution: 6.1, z_score: 3 },
    ],
    lowers_score: [],
  },
  input: { out_of_range: [], unusual: false, notices: [] },
  features: { 'pslist.nproc': 240, 'pslist.nppid': 12, 'svcscan.nservices': 94 },
};

export const SCAN_BENIGN: ScanDetail = {
  ...base,
  id: 'b5cc9084aaaabbbbccccddddeeeeffff',
  sample_id: null,
  verdict: { key: 'low', label: 'No malware indicators found' },
  score: { logit: -16.4, probability: 7e-8 },
  explanation: {
    summary: 'Nothing pushed the score past the review threshold.',
    raises_score: [],
    lowers_score: [
      { feature: 'pslist.nppid', label: 'Distinct parent processes', description: 'How many parents started them.', group: 'Processes', value: 12, benign_typical: 12, direction: 'same', contribution: -2.1, z_score: 0 },
    ],
  },
  input: { out_of_range: [], unusual: false, notices: ['Ignored the "Category" column. It is never used for the verdict.'] },
  features: null,
};

export const SUMMARY: DashboardSummary = {
  generated_at: '2026-01-02T08:00:00+00:00',
  period_days: 7,
  totals: {
    all_time: 12, today: 2, last_7_days: 9,
    by_verdict_all_time: { malware_like: 3, review: 1, low: 8 },
    by_verdict_period: { malware_like: 2, review: 1, low: 6 },
  },
  flagged_rate: 0.2222,
  needs_review: 1,
  unusual_inputs: 1,
  trend: Array.from({ length: 7 }, (_, i) => ({ date: `2025-12-${String(27 + i).padStart(2, '0')}`, malware_like: i % 3 === 0 ? 1 : 0, review: i === 2 ? 1 : 0, low: i === 6 ? 0 : 2 })),
  recent_scans: [
    { id: SCAN_MALWARE.id, created_at: '2026-01-02T07:00:00+00:00', sample_id: 'host-17', batch_id: null, verdict: SCAN_MALWARE.verdict, score: SCAN_MALWARE.score, threshold_used: 1.846, model_version: '0.1.0' },
    { id: SCAN_BENIGN.id, created_at: '2026-01-02T06:00:00+00:00', sample_id: null, batch_id: null, verdict: SCAN_BENIGN.verdict, score: SCAN_BENIGN.score, threshold_used: 1.846, model_version: '0.1.0' },
  ],
  batches: {
    active: [{ id: 'a'.repeat(32), created_at: '2026-01-02T07:30:00+00:00', filename: 'sweep.csv', status: 'running', rows: { total: 100, scored: 40, failed: 10 }, progress: 0.5, counts: { malware_like: 4, review: 0, low: 36 }, started_at: null, finished_at: null, error: null, model_version: '0.1.0', threshold_used: 1.846 }],
    recent: [],
  },
  model: {
    ready: true, version: '0.1.0',
    thresholds: { malware_like_logit: 1.846, review_logit: -6.833, malware_like_logit_default: 1.846, override_active: false, malware_like_probability: 0.86, review_probability: 0.001 },
  },
};
