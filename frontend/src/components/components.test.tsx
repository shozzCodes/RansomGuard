import type { ReactElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { CATALOG, SCAN_BENIGN, SCAN_MALWARE, SUMMARY } from '../test/fixtures';
import { AnalyzeView } from '../pages/AnalyzePage';
import { DashboardView } from '../pages/DashboardPage';
import { LoginView } from '../pages/LoginPage';
import { ScanView } from '../pages/ScanPage';
import { ApiError } from '../api/client';
import { RouterProvider } from '../state/router';
import { Ledger, LedgerTable } from './Ledger';
import { MiniRuler, ScoreRuler } from './ScoreRuler';
import { VerdictBadge } from './VerdictBadge';

const page = (el: ReactElement) => renderToStaticMarkup(<RouterProvider initialPath="/">{el}</RouterProvider>);

describe('VerdictBadge', () => {
  it('writes the verdict in words and uses a different shape per verdict', () => {
    const hot = renderToStaticMarkup(<VerdictBadge verdict={{ key: 'malware_like', label: 'Malware-like profile' }} />);
    const rev = renderToStaticMarkup(<VerdictBadge verdict={{ key: 'review', label: 'Needs review' }} />);
    const low = renderToStaticMarkup(<VerdictBadge verdict={{ key: 'low', label: 'No malware indicators found' }} />);
    expect(hot).toContain('Malware-like profile');
    expect(hot).toContain('badge--hot');
    expect(rev).toContain('badge--review');
    expect(low).toContain('badge--calm');
    expect(new Set([hot, rev, low].map((h) => h.match(/<svg[\s\S]*?<\/svg>/)?.[0])).size).toBe(3);
    expect(hot).toContain('aria-hidden="true"');
  });
});

describe('ScoreRuler', () => {
  const R = -6.833;
  const H = 1.846;
  it('describes the score and thresholds for screen readers', () => {
    const html = renderToStaticMarkup(<ScoreRuler logit={21.4} tReview={R} tHigh={H} probability={0.9999999} />);
    expect(html).toContain('role="img"');
    expect(html).toContain('Score 21.40 on the log-odds scale');
    expect(html).toContain('Malware-like profile');
    expect(html).toContain('Review starts at \u22126.83');
    expect(html).toContain('probability &gt;0.9999');
  });
  it('keeps the needle visible at both extremes', () => {
    for (const x of [-1e9, 1e9]) {
      const html = renderToStaticMarkup(<ScoreRuler logit={x} tReview={R} tHigh={H} />);
      const left = Number(/ruler__needle" style="left:([\d.]+)%/.exec(html)?.[1]);
      expect(left).toBeGreaterThanOrEqual(0.4);
      expect(left).toBeLessThanOrEqual(99.6);
    }
  });
  it('mini ruler is decorative', () => {
    expect(renderToStaticMarkup(<MiniRuler logit={0} tReview={R} tHigh={H} />)).toContain('aria-hidden="true"');
  });
});

describe('Ledger', () => {
  it('draws one group per day with a text equivalent and keeps empty days visible', () => {
    const html = renderToStaticMarkup(<Ledger trend={SUMMARY.trend} />);
    expect((html.match(/<g>/g) ?? []).length).toBe(7);
    expect(html).toContain('Daily scans over the last 7 days');
    expect(html).toContain('<title>');
    const tbl = renderToStaticMarkup(<LedgerTable trend={SUMMARY.trend} />);
    expect(tbl).toContain('<caption');
    expect(tbl).toContain('Malware-like');
  });
  it('an empty period still renders', () => {
    const empty = SUMMARY.trend.map((d) => ({ ...d, malware_like: 0, review: 0, low: 0 }));
    expect(renderToStaticMarkup(<Ledger trend={empty} />)).toContain('<svg');
    expect(renderToStaticMarkup(<LedgerTable trend={empty} />)).toContain('No scans in this period');
  });
});

describe('ScanView', () => {
  it('shows verdict, ruler, reasons with direction, pdf link and stored values', () => {
    const html = page(<ScanView scan={SCAN_MALWARE} catalog={CATALOG} />);
    expect(html).toContain('host-17');
    expect(html).toContain('Malware-like profile');
    expect(html).toContain('What raised the score');
    expect(html).toContain('is lower than typical');
    expect(html).toContain('is higher than typical');
    expect(html).not.toContain('What looked benign');
    expect(html).toContain(`/api/v1/reports/scans/${SCAN_MALWARE.id}.pdf`);
    expect(html).toContain('Show all 3 values');
    expect(html).toContain('Number of processes');
  });
  it('a benign result lists no reasons for suspicion and says when values were not stored', () => {
    const html = page(<ScanView scan={SCAN_BENIGN} />);
    expect(html).toContain('No malware indicators found');
    expect(html).toContain('What looked benign');
    expect(html).not.toContain('What raised the score');
    expect(html).toContain('is the same as typical');
    expect(html).toContain('were not stored');
    expect(html).toContain('Ignored the &quot;Category&quot; column');
    expect(html).toContain('Scan b5cc9084');
  });
  it('warns about unusual input and lists the columns', () => {
    const scan = { ...SCAN_MALWARE, input: { out_of_range: ['pslist.nproc', 'pslist.nppid', 'svcscan.nservices'], unusual: true, notices: [] } };
    const html = page(<ScanView scan={scan} />);
    expect(html).toContain('This input looks unusual for the model');
    expect(html).toContain('<code>pslist.nppid</code>');
  });
  it('never renders user-supplied text as HTML', () => {
    const evil = '<img src=x onerror=alert(1)>';
    const html = page(<ScanView scan={{ ...SCAN_MALWARE, sample_id: evil, input: { out_of_range: [], unusual: false, notices: [evil] } }} />);
    expect(html).not.toContain('<img src=x');
    expect(html).toContain('&lt;img src=x onerror=alert(1)&gt;');
  });
  it('the delete dialog is closed by default and labelled', () => {
    const html = page(<ScanView scan={SCAN_MALWARE} />);
    expect(html).toContain('<dialog');
    expect(html).toContain('aria-labelledby="dlg-title"');
    expect(html).toContain('Delete this scan?');
  });
});

describe('DashboardView', () => {
  const props = { days: 7, onDays: () => undefined, asTable: false, onToggleTable: () => undefined, now: new Date('2026-01-02T08:00:00Z') };
  it('leads with a plain sentence, then activity, scans, model and batches', () => {
    const html = page(<DashboardView summary={SUMMARY} {...props} />);
    expect(html).toContain('In the last 7 days you scanned');
    expect(html).toContain('9 samples');
    expect(html).toContain('aria-pressed="true"');
    expect(html).toContain('href="/scans/' + SCAN_MALWARE.id + '"');
    expect(html).toContain('host-17');
    expect(html).toContain('1 h ago');
    expect(html).toContain('sweep.csv');
    expect(html).toContain('role="progressbar"');
    expect(html).toContain('aria-valuenow="50"');
    expect(html).toContain('Model');
    expect(html).not.toContain('Threshold changed');
  });
  it('flags a changed threshold', () => {
    const s = { ...SUMMARY, model: { ...SUMMARY.model, thresholds: { ...SUMMARY.model.thresholds!, override_active: true, malware_like_logit: 4 } } };
    expect(page(<DashboardView summary={s} {...props} />)).toContain('Threshold changed');
  });
  it('a first-time dashboard invites the first scan instead of showing empty charts', () => {
    const empty = { ...SUMMARY, totals: { ...SUMMARY.totals, all_time: 0 }, recent_scans: [] };
    const html = page(<DashboardView summary={empty} {...props} />);
    expect(html).toContain('Nothing has been scanned yet');
    expect(html).toContain('href="/analyze"');
    expect(html).not.toContain('Recent scans');
  });
  it('says so when the model is unavailable', () => {
    const s = { ...SUMMARY, model: { ready: false, version: null, thresholds: null } };
    expect(page(<DashboardView summary={s} {...props} />)).toContain('Model unavailable');
  });
});

describe('LoginView', () => {
  const base = { notice: null, busy: false, error: null, onSubmit: () => undefined };
  it('sign-in asks for two things and offers no account creation', () => {
    const html = renderToStaticMarkup(<LoginView mode="login" {...base} />);
    expect(html).toContain('Sign in');
    expect(html).toMatch(/autocomplete="current-password"/i); // React writes the attribute in camelCase; HTML is case-insensitive
    expect(html).not.toContain('Repeat the passphrase');
  });
  it('first-run setup explains the passphrase rules and asks twice', () => {
    const html = renderToStaticMarkup(<LoginView mode="setup" {...base} />);
    expect(html).toContain('Create the administrator account');
    expect(html).toContain('At least 12 characters');
    expect(html).toContain('Repeat the passphrase');
    expect(html).toMatch(/autocomplete="new-password"/i);
    expect(html).toContain('disabled=""');
  });
  it('shows notices and errors in the right roles', () => {
    const html = renderToStaticMarkup(<LoginView mode="login" {...base} notice="You signed out." error="Invalid username or password." />);
    expect(html).toContain('You signed out.');
    expect(html).toContain('role="alert"');
    expect(html).toContain('Invalid username or password.');
  });
});

describe('AnalyzeView', () => {
  const base = { catalog: CATALOG, onSubmit: () => undefined, submitting: false, error: null };
  it('starts with an explained, disabled form and accessible tabs', () => {
    const html = page(<AnalyzeView {...base} />);
    expect(html).toContain('role="tablist"');
    expect(html).toContain('aria-selected="true"');
    expect(html).toContain('Sample data');
    expect(html).toContain('Nothing is sent until you press Analyze');
    expect(html).toMatch(/<button[^>]*type="submit"[^>]*disabled/);
    expect(html).toContain('/api/v1/template.csv');
  });
  it('shows what the server said, in plain words with the reference', () => {
    const error = new ApiError(400, 'invalid_columns', 'bad', { missing: ['pslist.nproc'], missing_count: 1, unexpected: [], unexpected_count: 0 }, 'req-1');
    const html = page(<AnalyzeView {...base} error={error} />);
    expect(html).toContain('1 expected column is missing.');
    expect(html).toContain('<code>pslist.nproc</code>');
    expect(html).toContain('req-1');
  });
  it('shows progress while submitting', () => {
    expect(page(<AnalyzeView {...base} submitting />)).toContain('Analyzing');
  });
});
