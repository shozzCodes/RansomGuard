import { useMemo, useRef, useState } from 'react';
import type { ChangeEvent, FormEvent } from 'react';
import { ApiError, api, downloadUrl } from '../api/client';
import type { FeatureCatalog, ScanDetail, ScanRequest } from '../api/types';
import { Icon } from '../components/Icon';
import { Banner, Chips, ErrorState, Loading } from '../components/StateViews';
import { friendlyError } from '../lib/errors';
import { formatNumber } from '../lib/format';
import {
  MAX_INPUT_CHARS, featuresToText, formValuesFrom, parseSampleInput, readForm, validSampleId,
} from '../lib/parseInput';
import type { ParseResult } from '../lib/parseInput';
import { useRouter } from '../state/router';
import { useToast } from '../state/toast';
import { useAsync, usePageTitle } from '../state/useAsync';

type Mode = 'paste' | 'form';

function ValidationPanel({ parsed, total }: { parsed: ParseResult; total: number }) {
  if (parsed.format === 'empty') {
    return <p className="hint">Paste a sample on the left and it is checked here as you type. Nothing is sent until you press Analyze.</p>;
  }
  if (parsed.ok) {
    return (
      <Banner tone="ok" title={`Ready: all ${total} columns found`}>
        {parsed.sampleId ? <p className="small">Sample ID: <code>{parsed.sampleId}</code></p> : null}
        {parsed.notices.map((n) => <p key={n} className="small">{n}</p>)}
      </Banner>
    );
  }
  return (
    <Banner tone="error" title={`${parsed.counts.recognized} of ${total} values are usable`}>
      {parsed.problems.map((p) => (
        <div key={p.code}>
          <p>{p.message}</p>
          {p.fields?.length ? <Chips items={p.fields} /> : null}
        </div>
      ))}
      {parsed.notices.map((n) => <p key={n} className="small">{n}</p>)}
    </Banner>
  );
}

function ServerError({ error }: { error: ApiError }) {
  const d = error.details as { missing?: string[]; unexpected?: string[]; fields?: string[] };
  return (
    <Banner tone="error" title="The sample was not analyzed">
      <p>{friendlyError(error)}</p>
      {d.missing?.length ? <><p className="small">Missing:</p><Chips items={d.missing} /></> : null}
      {d.unexpected?.length ? <><p className="small">Not recognised:</p><Chips items={d.unexpected} /></> : null}
      {d.fields?.length ? <Chips items={d.fields} /> : null}
      {error.requestId ? <p className="small">Reference: <code>{error.requestId}</code></p> : null}
    </Banner>
  );
}

export interface AnalyzeViewProps {
  catalog: FeatureCatalog;
  onSubmit: (payload: ScanRequest) => void;
  submitting: boolean;
  error: ApiError | null;
}

export function AnalyzeView({ catalog, onSubmit, submitting, error }: AnalyzeViewProps) {
  const columns = useMemo(() => catalog.features.map((f) => f.name), [catalog]);
  const [mode, setMode] = useState<Mode>('paste');
  const [text, setText] = useState('');
  const [sampleId, setSampleId] = useState('');
  const [values, setValues] = useState<Record<string, string>>({});
  const [fileNote, setFileNote] = useState<string | null>(null);
  const fileInput = useRef<HTMLInputElement>(null);

  const parsed = useMemo(() => parseSampleInput(text, columns), [text, columns]);
  const form = useMemo(() => readForm(values, columns), [values, columns]);
  const idOk = validSampleId(sampleId.trim());
  const filled = columns.length - form.empty.length;
  const ready = idOk && (mode === 'paste' ? parsed.ok : form.empty.length === 0 && form.invalid.length === 0);

  const typical = () => Object.fromEntries(catalog.features.map((f) => [f.name, f.typical]));
  const fillTypical = () => {
    if (mode === 'form') setValues(formValuesFrom(typical(), columns));
    else setText(featuresToText(typical(), columns, null));
  };
  const switchTo = (next: Mode) => {
    if (next === mode) return;
    if (next === 'form' && parsed.format !== 'empty') setValues(formValuesFrom(parsed.features, columns));
    if (next === 'paste' && Object.keys(form.features).length > 0) setText(featuresToText(form.features, columns, null));
    setMode(next);
  };
  const onFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (file.size > MAX_INPUT_CHARS) { setFileNote(`"${file.name}" is too large for one sample (limit 1 MB).`); return; }
    setText(await file.text());
    setFileNote(`Loaded "${file.name}" into the box. It stays in your browser until you press Analyze.`);
  };
  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!ready || submitting) return;
    const features = mode === 'paste' ? parsed.features : form.features;
    const id = sampleId.trim() || (mode === 'paste' ? parsed.sampleId : null);
    onSubmit({ features, ...(id ? { sample_id: id } : {}) });
  };

  return (
    <div className="page">
      <header className="page__head">
        <div>
          <h1>Analyze a sample</h1>
          <p className="muted">Give the 55 memory features of one sample. RansomGuard returns a verdict and the features behind it. It never opens or runs files.</p>
        </div>
      </header>

      <form onSubmit={submit} noValidate>
        <div className="seg" role="tablist" aria-label="Input method" style={{ marginBottom: '1.25rem' }}>
          <button type="button" role="tab" id="tab-paste" aria-selected={mode === 'paste'} aria-controls="panel-input" onClick={() => switchTo('paste')}>Paste or upload</button>
          <button type="button" role="tab" id="tab-form" aria-selected={mode === 'form'} aria-controls="panel-input" onClick={() => switchTo('form')}>Guided form</button>
        </div>

        <div id="panel-input" role="tabpanel" aria-labelledby={mode === 'paste' ? 'tab-paste' : 'tab-form'}>
          {mode === 'paste' ? (
            <div className="analyze">
              <div className="stack">
                <div className="field">
                  <label htmlFor="sample-text">Sample data</label>
                  <textarea id="sample-text" className="textarea" spellCheck={false} value={text} onChange={(e) => setText(e.target.value)}
                    placeholder={'JSON, or a header row and one data row copied from a spreadsheet or CSV file'} aria-describedby="paste-hint" />
                  <span id="paste-hint" className="hint">Accepted: a JSON object, or comma-, tab- or semicolon-separated text with a header row. Columns can be in any order.</span>
                </div>
                <div className="page__actions">
                  <input ref={fileInput} type="file" accept=".csv,.json,.txt,text/csv,application/json,text/plain" className="visually-hidden" tabIndex={-1} aria-hidden="true" onChange={onFile} />
                  <button type="button" className="btn" onClick={() => fileInput.current?.click()}><Icon name="upload" />Upload a file</button>
                  <button type="button" className="btn" onClick={fillTypical}>Fill with typical values</button>
                  <a className="btn btn--ghost" href={downloadUrl('/template.csv')} download><Icon name="download" />Download template</a>
                </div>
                {fileNote ? <p className="small muted" role="status">{fileNote}</p> : null}
              </div>
              <div className="stack" aria-live="polite">
                <h2>Check</h2>
                <ValidationPanel parsed={parsed} total={columns.length} />
              </div>
            </div>
          ) : (
            <div>
              <p className="hint" style={{ marginBottom: '1rem' }}>Every field needs a plain number. Grey placeholder text shows a typical value for benign samples.</p>
              {catalog.groups.map((g) => {
                const feats = catalog.features.filter((f) => f.group === g);
                const done = feats.filter((f) => (values[f.name] ?? '').trim() !== '').length;
                return (
                  <details key={g} className="group" open>
                    <summary><span>{g}</span><span className="muted num">{done} of {feats.length}</span></summary>
                    <div className="group__fields">
                      {feats.map((f) => {
                        const v = values[f.name] ?? '';
                        const n = readForm({ [f.name]: v }, [f.name]);
                        const bad = n.invalid.length > 0;
                        const outside = n.features[f.name] !== undefined && (n.features[f.name]! < f.min || n.features[f.name]! > f.max);
                        const id = `f-${f.name.replace(/[^a-z0-9]/gi, '-')}`;
                        return (
                          <div className="field" key={f.name}>
                            <label htmlFor={id}>{f.label}</label>
                            <input id={id} className="input num" inputMode="decimal" autoComplete="off" spellCheck={false} value={v}
                              placeholder={formatNumber(f.typical)} aria-invalid={bad} aria-describedby={`${id}-hint`}
                              onChange={(e) => setValues((prev) => ({ ...prev, [f.name]: e.target.value }))} />
                            <span id={`${id}-hint`} className="hint">
                              {bad ? <span className="flag">Enter a plain number. </span> : null}
                              {f.description}
                              {outside ? <span className="flag"> Outside the range seen in training ({formatNumber(f.min)} to {formatNumber(f.max)}).</span> : null}
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </details>
                );
              })}
            </div>
          )}
        </div>

        <div className="actionbar">
          <div className="field grow">
            <label htmlFor="sample-id">Sample ID <span className="muted">(optional)</span></label>
            <input id="sample-id" className="input" value={sampleId} onChange={(e) => setSampleId(e.target.value)} autoComplete="off" spellCheck={false}
              placeholder={mode === 'paste' && parsed.sampleId ? parsed.sampleId : 'for example host-17'} aria-invalid={!idOk} aria-describedby="id-hint" />
            <span id="id-hint" className="hint">{idOk ? 'A label to find this scan later. Letters, digits and . _ : @ / - only.' : <span className="flag">Use letters, digits and . _ : @ / - only, up to 64 characters.</span>}</span>
          </div>
          {mode === 'form' ? (
            <button type="button" className="btn" onClick={fillTypical}>Fill with typical values</button>
          ) : null}
          {mode === 'form' ? <span className="muted num" role="status">{filled} of {columns.length} filled</span> : null}
          <button type="submit" className="btn btn--primary" disabled={!ready || submitting} aria-disabled={!ready || submitting}>
            {submitting ? <span className="spinner" aria-hidden="true" /> : <Icon name="search" />}
            {submitting ? 'Analyzing' : 'Analyze sample'}
          </button>
        </div>
        {error ? <div style={{ marginTop: '1rem' }}><ServerError error={error} /></div> : null}
      </form>
    </div>
  );
}

export function AnalyzePage() {
  usePageTitle('Analyze');
  const { navigate } = useRouter();
  const toast = useToast();
  const catalog = useAsync((signal) => api.get<FeatureCatalog>('/features', { signal }), []);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<ApiError | null>(null);

  const submit = async (payload: ScanRequest) => {
    setSubmitting(true);
    setError(null);
    try {
      const scan = await api.post<ScanDetail>('/scans', payload);
      navigate(`/scans/${scan.id}`);
    } catch (e) {
      const err = e instanceof ApiError ? e : new ApiError(0, 'unexpected', 'Something went wrong. Try again.');
      setError(err);
      if (err.code === 'network_error') toast.show(err.message, 'error');
      setSubmitting(false);
    }
  };

  if (!catalog.data && catalog.loading) return <div className="page"><Loading label="Loading the form" /></div>;
  if (!catalog.data && catalog.error) return <div className="page"><ErrorState error={catalog.error} onRetry={catalog.reload} /></div>;
  if (!catalog.data) return null;
  return <AnalyzeView catalog={catalog.data} onSubmit={submit} submitting={submitting} error={error} />;
}
