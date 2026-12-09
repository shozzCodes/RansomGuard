import { useState } from 'react';
import { ApiError, api, downloadUrl } from '../api/client';
import type { Contribution, FeatureCatalog, ScanDetail } from '../api/types';
import { ConfirmDialog } from '../components/ConfirmDialog';
import { Icon } from '../components/Icon';
import { ScoreRuler } from '../components/ScoreRuler';
import { Banner, Chips, EmptyState, ErrorState, Loading } from '../components/StateViews';
import { formatDateTime, formatLogit, formatNumber, formatProbability, shortId } from '../lib/format';
import { verdictMeta } from '../lib/verdict';
import { Link, useRouter } from '../state/router';
import { useToast } from '../state/toast';
import { useAsync, usePageTitle } from '../state/useAsync';

function Evidence({ items, kind }: { items: Contribution[]; kind: 'raise' | 'lower' }) {
  const max = Math.max(...items.map((i) => Math.abs(i.contribution)), 1e-9);
  return (
    <ol>
      {items.map((c) => (
        <li key={c.feature}>
          <p className="evidence__label">{c.label}</p>
          <p className="small muted">{c.description}</p>
          <p className="evidence__values num">
            <strong>{formatNumber(c.value)}</strong>
            <span className="muted"> is {c.direction === 'same' ? 'the same as' : `${c.direction} than`} typical ({formatNumber(c.benign_typical)})</span>
          </p>
          <div className={`bar bar--${kind === 'raise' ? 'hot' : 'calm'}`} aria-hidden="true">
            <div style={{ width: `${Math.max(4, (Math.abs(c.contribution) / max) * 100)}%` }} />
          </div>
          <p className="small muted num">{kind === 'raise' ? 'Raised' : 'Lowered'} the score by {Math.abs(c.contribution).toFixed(2)}</p>
        </li>
      ))}
    </ol>
  );
}

export interface ScanViewProps {
  scan: ScanDetail;
  catalog?: FeatureCatalog;
  onDelete?: () => void;
  deleting?: boolean;
  confirmOpen?: boolean;
  onAskDelete?: () => void;
  onCancelDelete?: () => void;
}

export function ScanView({ scan, catalog, onDelete = () => undefined, deleting = false, confirmOpen = false, onAskDelete = () => undefined, onCancelDelete = () => undefined }: ScanViewProps) {
  const m = verdictMeta(scan.verdict.key);
  const { malware_like_logit: tHigh, review_logit: tReview } = scan.thresholds;
  const ex = scan.explanation;
  const byName = new Map(catalog?.features.map((f) => [f.name, f]) ?? []);
  const oor = new Set(scan.input.out_of_range);
  const title = scan.sample_id ?? `Scan ${shortId(scan.id)}`;

  return (
    <div className="page">
      <Link to="/" className="crumb"><Icon name="back" />Dashboard</Link>
      <header className="page__head" style={{ marginBottom: '0.5rem' }}>
        <div>
          <h1 style={{ overflowWrap: 'anywhere' }}>{title}</h1>
          <div className="meta" style={{ marginTop: '0.4rem' }}>
            <span>Scanned <time dateTime={scan.created_at}>{formatDateTime(scan.created_at)}</time></span>
            {scan.sample_id ? <span>Scan <code>{shortId(scan.id)}</code></span> : null}
            <span>Model {scan.model_version}</span>
            {scan.batch_id ? <span>Part of a batch</span> : null}
          </div>
        </div>
        <div className="page__actions">
          <a className="btn" href={downloadUrl(`/reports/scans/${scan.id}.pdf`)} download><Icon name="download" />PDF report</a>
          <button type="button" className="btn btn--danger" onClick={onAskDelete}><Icon name="trash" />Delete</button>
        </div>
      </header>

      <section className="verdict-hero" aria-labelledby="verdict-h">
        <h2 id="verdict-h" className="visually-hidden">Verdict</h2>
        <p className={`verdict-hero__word verdict-hero__word--${m.tone}`}><Icon name={m.glyph} />{scan.verdict.label}</p>
        <ScoreRuler logit={scan.score.logit} tReview={tReview} tHigh={tHigh} probability={scan.score.probability} />
        <p className="muted small num">
          Score {formatLogit(scan.score.logit)} (log-odds) · probability {formatProbability(scan.score.probability)} · malware-like from {formatLogit(tHigh)}, review from {formatLogit(tReview)}
        </p>
      </section>

      {scan.input.unusual ? (
        <div className="section">
          <Banner tone="warn" title="This input looks unusual for the model">
            <p>{scan.input.out_of_range.length} values are outside the range the model was trained on, so treat this verdict with extra caution.</p>
            <Chips items={scan.input.out_of_range} />
          </Banner>
        </div>
      ) : null}
      {scan.input.notices.length ? <div className="section">{scan.input.notices.map((n) => <Banner key={n} tone="info"><p>{n}</p></Banner>)}</div> : null}

      <section className="section" aria-labelledby="why-h">
        <h2 id="why-h">Why this verdict</h2>
        <p style={{ marginTop: '0.3rem' }}>{ex.summary}</p>
        <div className="evidence">
          {ex.raises_score.length ? (
            <div>
              <h2>What raised the score</h2>
              <p className="small muted">Features that differ most from typical benign samples.</p>
              <Evidence items={ex.raises_score} kind="raise" />
            </div>
          ) : null}
          {ex.lowers_score.length ? (
            <div>
              <h2>What looked benign</h2>
              <p className="small muted">Features that pulled the score down.</p>
              <Evidence items={ex.lowers_score} kind="lower" />
            </div>
          ) : null}
        </div>
      </section>

      <section className="section" aria-labelledby="inputs-h">
        <h2 id="inputs-h">Submitted values</h2>
        {scan.features ? (
          <details className="disclose">
            <summary>Show all {Object.keys(scan.features).length} values</summary>
            <div className="table-wrap" style={{ marginTop: '0.6rem' }}>
              <table className="table num">
                <thead><tr><th scope="col">Feature</th><th scope="col" className="right">Value</th><th scope="col" className="right">Typical benign</th><th scope="col">Range check</th></tr></thead>
                <tbody>
                  {Object.entries(scan.features).map(([name, value]) => {
                    const info = byName.get(name);
                    return (
                      <tr key={name}>
                        <td>{info?.label ?? name}</td>
                        <td className="right">{formatNumber(value)}</td>
                        <td className="right">{info ? formatNumber(info.typical) : '-'}</td>
                        <td>{oor.has(name) ? <span className="flag">Outside training range</span> : <span className="muted">Within range</span>}</td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </details>
        ) : (
          <p className="muted">The submitted values were not stored (privacy setting). Scores and explanations were kept.</p>
        )}
      </section>

      <p className="advisory">{scan.advisory}</p>

      <ConfirmDialog open={confirmOpen} title="Delete this scan?" confirmLabel="Delete scan" danger busy={deleting} onConfirm={onDelete} onCancel={onCancelDelete}>
        <p>This removes the result and its stored values. Reports you already downloaded are not affected. This cannot be undone.</p>
      </ConfirmDialog>
    </div>
  );
}

export function ScanPage({ id }: { id: string }) {
  const { navigate } = useRouter();
  const toast = useToast();
  const scan = useAsync((signal) => api.get<ScanDetail>(`/scans/${id}`, { signal }), [id]);
  const catalog = useAsync((signal) => api.get<FeatureCatalog>('/features', { signal }), []);
  const [confirm, setConfirm] = useState(false);
  const [deleting, setDeleting] = useState(false);
  usePageTitle(scan.data ? (scan.data.sample_id ?? `Scan ${shortId(scan.data.id)}`) : 'Scan');

  const remove = async () => {
    setDeleting(true);
    try {
      await api.del(`/scans/${id}`);
      toast.show('Scan deleted.');
      navigate('/', { replace: true });
    } catch (e) {
      toast.show(e instanceof ApiError ? e.message : 'Could not delete the scan.', 'error');
      setDeleting(false);
      setConfirm(false);
    }
  };

  if (!scan.data && scan.loading) return <div className="page"><Loading label="Loading the scan" /></div>;
  if (!scan.data && scan.error) {
    if (scan.error.status === 404) {
      return <div className="page"><EmptyState title="Scan not found" action={<Link to="/" className="btn">Back to the dashboard</Link>}>It may have been deleted, or the link is wrong.</EmptyState></div>;
    }
    return <div className="page"><ErrorState error={scan.error} onRetry={scan.reload} /></div>;
  }
  if (!scan.data) return null;
  return <ScanView scan={scan.data} catalog={catalog.data} confirmOpen={confirm} deleting={deleting} onAskDelete={() => setConfirm(true)} onCancelDelete={() => setConfirm(false)} onDelete={remove} />;
}
