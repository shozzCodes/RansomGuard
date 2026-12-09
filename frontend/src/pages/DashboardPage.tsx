import { useState } from 'react';
import { api } from '../api/client';
import type { BatchView, DashboardSummary } from '../api/types';
import { Ledger, LedgerTable } from '../components/Ledger';
import { MiniRuler } from '../components/ScoreRuler';
import { Banner, EmptyState, ErrorState, Loading } from '../components/StateViews';
import { VerdictBadge } from '../components/VerdictBadge';
import { dashboardSentence } from '../lib/dashboardText';
import { formatDateTime, formatLogit, formatProbability, plural, relativeTime, shortId } from '../lib/format';
import { Link } from '../state/router';
import { useAsync, useInterval, usePageTitle } from '../state/useAsync';

const PERIODS = [7, 30, 90];

function BatchRow({ b }: { b: BatchView }) {
  const running = b.status === 'queued' || b.status === 'running' || b.status === 'cancelling';
  return (
    <li>
      <div style={{ display: 'flex', justifyContent: 'space-between', gap: '0.75rem' }}>
        <span style={{ fontWeight: 500, overflowWrap: 'anywhere' }}>{b.filename}</span>
        <span className="muted small" style={{ whiteSpace: 'nowrap' }}>{b.status}</span>
      </div>
      {running ? (
        <div className="progress" role="progressbar" aria-label={`Progress of ${b.filename}`} aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(b.progress * 100)}>
          <div style={{ width: `${Math.round(b.progress * 100)}%` }} />
        </div>
      ) : null}
      <p className="small muted num">{plural(b.rows.scored, 'row')} scored{b.rows.failed ? `, ${b.rows.failed} skipped` : ''}{b.counts.malware_like ? `, ${b.counts.malware_like} malware-like` : ''}</p>
    </li>
  );
}

export interface DashboardViewProps {
  summary: DashboardSummary;
  days: number;
  onDays: (d: number) => void;
  asTable: boolean;
  onToggleTable: () => void;
  now?: Date;
}

export function DashboardView({ summary, days, onDays, asTable, onToggleTable, now }: DashboardViewProps) {
  const t = summary.model.thresholds;
  const empty = summary.totals.all_time === 0;
  const periodTotal = Object.values(summary.totals.by_verdict_period).reduce((a, b) => a + b, 0);
  const batches = [...summary.batches.active, ...summary.batches.recent.filter((r) => !summary.batches.active.some((a) => a.id === r.id))].slice(0, 4);

  return (
    <div className="page">
      <header className="page__head">
        <h1>Dashboard</h1>
        <div className="seg" role="group" aria-label="Time period">
          {PERIODS.map((p) => (
            <button key={p} type="button" aria-pressed={days === p} onClick={() => onDays(p)}>{p} days</button>
          ))}
        </div>
      </header>

      {empty ? (
        <EmptyState title="Nothing has been scanned yet" action={<Link to="/analyze" className="btn btn--primary">Analyze a sample</Link>}>
          Paste the memory features of a sample and RansomGuard will tell you whether they look like malware, and why.
        </EmptyState>
      ) : (
        <p className="lede">{dashboardSentence(summary).map((s, i) => (s.bold ? <strong key={i}>{s.text}</strong> : <span key={i}>{s.text}</span>))}</p>
      )}

      {!empty ? (
        <div className="split section">
          <div>
            <section aria-labelledby="h-activity">
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'baseline', gap: '1rem' }}>
                <h2 id="h-activity">Activity</h2>
                <button type="button" className="btn btn--small btn--ghost" onClick={onToggleTable} aria-pressed={asTable}>{asTable ? 'Show chart' : 'Show as table'}</button>
              </div>
              {periodTotal === 0 ? <p className="muted">No scans in this period.</p> : asTable ? <LedgerTable trend={summary.trend} /> : <Ledger trend={summary.trend} />}
            </section>

            <section className="section" aria-labelledby="h-recent">
              <h2 id="h-recent">Recent scans</h2>
              <div className="table-wrap">
                <table className="table">
                  <thead><tr><th scope="col">Sample</th><th scope="col">Verdict</th><th scope="col">Score</th><th scope="col">When</th></tr></thead>
                  <tbody>
                    {summary.recent_scans.map((s) => (
                      <tr key={s.id}>
                        <td><Link to={`/scans/${s.id}`} className="row-link">{s.sample_id ?? shortId(s.id)}</Link></td>
                        <td><VerdictBadge verdict={s.verdict} /></td>
                        <td className="num nowrap">
                          {t ? <MiniRuler logit={s.score.logit} tReview={t.review_logit} tHigh={s.threshold_used} /> : null}{' '}
                          <span className="muted small">{formatProbability(s.score.probability)}</span>
                        </td>
                        <td className="muted small nowrap"><time dateTime={s.created_at} title={formatDateTime(s.created_at)}>{relativeTime(s.created_at, now)}</time></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </section>
          </div>

          <aside aria-label="Details">
            <section className="panel" aria-labelledby="h-glance">
              <h2 id="h-glance">At a glance</h2>
              <dl className="kv num">
                <dt>Scanned today</dt><dd>{summary.totals.today}</dd>
                <dt>Last 7 days</dt><dd>{summary.totals.last_7_days}</dd>
                <dt>All time</dt><dd>{summary.totals.all_time}</dd>
                <dt>Needs review</dt><dd>{summary.needs_review}</dd>
                <dt>Unusual inputs</dt><dd>{summary.unusual_inputs}</dd>
              </dl>
              {summary.unusual_inputs > 0 ? <p className="small muted" style={{ marginTop: '0.6rem' }}>Unusual inputs have several values outside the range the model was trained on. Treat those verdicts with extra caution.</p> : null}
            </section>

            <section className="panel" aria-labelledby="h-model">
              <h2 id="h-model">Model</h2>
              {summary.model.ready && t ? (
                <>
                  <dl className="kv num">
                    <dt>Version</dt><dd>{summary.model.version}</dd>
                    <dt>Malware-like from</dt><dd>{formatLogit(t.malware_like_logit)}</dd>
                    <dt>Needs review from</dt><dd>{formatLogit(t.review_logit)}</dd>
                  </dl>
                  <p className="small muted" style={{ marginTop: '0.5rem' }}>Scores are log-odds: higher means more malware-like.</p>
                  {t.override_active ? (
                    <div style={{ marginTop: '0.8rem' }}>
                      <Banner tone="warn" title="Threshold changed"><p className="small">The malware-like cut-off differs from the validated default ({formatLogit(t.malware_like_logit_default)}).</p></Banner>
                    </div>
                  ) : null}
                </>
              ) : (
                <Banner tone="error" title="Model unavailable"><p className="small">Scans cannot be scored right now.</p></Banner>
              )}
            </section>

            <section className="panel" aria-labelledby="h-batches">
              <h2 id="h-batches">Batches</h2>
              {batches.length ? <ul className="list">{batches.map((b) => <BatchRow key={b.id} b={b} />)}</ul> : <p className="muted small">No batches yet.</p>}
            </section>
          </aside>
        </div>
      ) : null}
    </div>
  );
}

export function DashboardPage() {
  usePageTitle('Dashboard');
  const [days, setDays] = useState(30);
  const [asTable, setAsTable] = useState(false);
  const { data, error, loading, reload } = useAsync((signal) => api.get<DashboardSummary>('/dashboard/summary', { query: { days }, signal }), [days]);
  const running = (data?.batches.active.length ?? 0) > 0;
  useInterval(reload, 3000, running); // follow running batches

  if (!data && loading) return <div className="page"><Loading label="Loading the dashboard" /></div>;
  if (!data && error) return <div className="page"><ErrorState error={error} onRetry={reload} /></div>;
  if (!data) return null;
  return <DashboardView summary={data} days={days} onDays={setDays} asTable={asTable} onToggleTable={() => setAsTable((v) => !v)} />;
}
