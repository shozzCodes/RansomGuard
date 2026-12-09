// Turns what a person pastes (JSON, or a header row + one data row from a spreadsheet) into the
// request body for POST /scans, and explains every problem before anything is sent.
// The server validates again; this is for fast, specific feedback.

export type InputFormat = 'empty' | 'json' | 'table' | 'unknown';

export interface Problem {
  code: string;
  message: string;
  fields?: string[];
}

export interface ParseResult {
  format: InputFormat;
  ok: boolean;
  features: Record<string, number>;
  sampleId: string | null;
  problems: Problem[];
  notices: string[];
  counts: { expected: number; recognized: number; missing: string[]; unexpected: string[]; invalid: string[] };
}

export const IGNORED_COLUMNS = ['Category', 'Class'];
export const MAX_INPUT_CHARS = 1_000_000;
const MAX_ABS = 1e12;
const NUMBER = /^[+-]?(\d+\.?\d*|\.\d+)([eE][+-]?\d+)?$/;
const SAMPLE_ID = /^[A-Za-z0-9._:@/-]{1,64}$/;

/** Plain decimal numbers only: no hex, no thousands separators, no Infinity/NaN. */
export function parseNumber(text: string): number | null {
  const t = text.trim();
  if (!NUMBER.test(t)) return null;
  const n = Number(t);
  return Number.isFinite(n) && Math.abs(n) <= MAX_ABS ? n : null;
}

function toNumber(raw: unknown): number | null {
  if (typeof raw === 'number') return Number.isFinite(raw) && Math.abs(raw) <= MAX_ABS ? raw : null;
  if (typeof raw === 'string') return parseNumber(raw);
  return null; // null, booleans, objects, arrays
}

export function splitLine(line: string, delimiter: string): string[] {
  const out: string[] = [];
  let cur = '';
  let quoted = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i] as string;
    if (quoted) {
      if (ch === '"' && line[i + 1] === '"') {
        cur += '"';
        i++;
      } else if (ch === '"') quoted = false;
      else cur += ch;
    } else if (ch === '"') quoted = true;
    else if (ch === delimiter) {
      out.push(cur.trim());
      cur = '';
    } else cur += ch;
  }
  out.push(cur.trim());
  return out;
}

function detectDelimiter(headerLine: string): string | null {
  const tabs = (headerLine.match(/\t/g) ?? []).length;
  const commas = (headerLine.match(/,/g) ?? []).length;
  const semis = (headerLine.match(/;/g) ?? []).length;
  if (tabs > 0 && tabs >= commas) return '\t'; // copied from a spreadsheet
  if (commas > 0 && commas >= semis) return ',';
  if (semis > 0) return ';';
  return null;
}

function blank(format: InputFormat, columns: string[]): ParseResult {
  return {
    format, ok: false, features: {}, sampleId: null, problems: [], notices: [],
    counts: { expected: columns.length, recognized: 0, missing: [], unexpected: [], invalid: [] },
  };
}

function fail(r: ParseResult, code: string, message: string): ParseResult {
  r.problems.push({ code, message });
  r.ok = false;
  return r;
}

/** Validate a name -> raw value map against the expected columns and fill the result. */
function finish(r: ParseResult, raw: Record<string, unknown>, columns: string[]): ParseResult {
  const want = new Set(columns);
  for (const c of IGNORED_COLUMNS) {
    if (c in raw) r.notices.push(`Ignored the "${c}" column. It is never used for the verdict.`);
  }
  const keys = Object.keys(raw).filter((k) => k !== 'sample_id' && !IGNORED_COLUMNS.includes(k));
  const missing = columns.filter((c) => !(c in raw));
  const unexpected = keys.filter((k) => !want.has(k));
  const invalid: string[] = [];
  for (const c of columns) {
    if (!(c in raw)) continue;
    const n = toNumber(raw[c]);
    if (n === null) invalid.push(c);
    else r.features[c] = n;
  }
  if ('sample_id' in raw && raw.sample_id !== null && raw.sample_id !== '') {
    const id = raw.sample_id;
    if (typeof id === 'string' && SAMPLE_ID.test(id)) r.sampleId = id;
    else r.problems.push({ code: 'invalid_sample_id', message: 'The sample ID may use letters, digits and . _ : @ / - (up to 64 characters).' });
  }
  r.counts = { expected: columns.length, recognized: Object.keys(r.features).length, missing, unexpected, invalid };
  if (missing.length) r.problems.push({ code: 'missing_columns', message: `${missing.length} expected column${missing.length === 1 ? ' is' : 's are'} missing.`, fields: missing });
  if (unexpected.length) r.problems.push({ code: 'unexpected_columns', message: `${unexpected.length} column${unexpected.length === 1 ? ' is' : 's are'} not part of the 55 expected features.`, fields: unexpected });
  if (invalid.length) r.problems.push({ code: 'invalid_values', message: `${invalid.length} value${invalid.length === 1 ? ' is' : 's are'} empty or not a plain number.`, fields: invalid });
  r.ok = r.problems.length === 0;
  return r;
}

export function parseSampleInput(text: string, columns: string[]): ParseResult {
  const t = text.trim();
  if (!t) return blank('empty', columns);
  if (t.length > MAX_INPUT_CHARS) return fail(blank('unknown', columns), 'too_large', 'That is too much text for one sample.');

  if (t.startsWith('{') || t.startsWith('[')) {
    const r = blank('json', columns);
    let data: unknown;
    try {
      data = JSON.parse(t);
    } catch {
      return fail(r, 'invalid_json', 'That is not valid JSON. Check for a missing comma, quote or bracket.');
    }
    if (Array.isArray(data) || data === null || typeof data !== 'object') {
      return fail(r, 'not_an_object', 'Send one sample as a single JSON object, not a list.');
    }
    const obj = data as Record<string, unknown>;
    const inner = obj.features;
    if (inner !== undefined) {
      if (inner === null || typeof inner !== 'object' || Array.isArray(inner)) return fail(r, 'not_an_object', '"features" must be an object of column names and numbers.');
      return finish(r, { ...(inner as Record<string, unknown>), ...(obj.sample_id !== undefined ? { sample_id: obj.sample_id } : {}) }, columns);
    }
    return finish(r, obj, columns);
  }

  const lines = t.split(/\r?\n/).filter((l) => l.trim() !== '');
  const delimiter = detectDelimiter(lines[0] as string);
  const r = blank('table', columns);
  if (!delimiter) return fail({ ...r, format: 'unknown' }, 'unknown_format', 'This is neither JSON nor a table. Paste a header row and one data row, or JSON.');
  if (lines.length < 2) return fail(r, 'no_data_row', 'Only a header row was found. Add one row of values below it.');
  if (lines.length > 2) return fail(r, 'multiple_rows', `${lines.length - 1} rows found. Analyze scores one sample at a time: keep one row, or use batch scanning for several.`);
  const header = splitLine(lines[0] as string, delimiter);
  const row = splitLine(lines[1] as string, delimiter);
  const dupes = header.filter((h, i) => header.indexOf(h) !== i);
  if (dupes.length) return fail(r, 'duplicate_columns', `These columns appear more than once: ${[...new Set(dupes)].slice(0, 5).join(', ')}.`);
  if (header.length !== row.length) return fail(r, 'field_count', `The header has ${header.length} columns but the row has ${row.length} values.`);
  const raw: Record<string, unknown> = {};
  header.forEach((h, i) => { raw[h] = row[i]; });
  return finish(r, raw, columns);
}

/** Pretty JSON for the paste box (used when switching from the form). */
export function featuresToText(features: Record<string, number>, columns: string[], sampleId: string | null): string {
  const ordered: Record<string, unknown> = {};
  if (sampleId) ordered.sample_id = sampleId;
  for (const c of columns) if (c in features) ordered[c] = features[c];
  return JSON.stringify(ordered, null, 2);
}

export interface FormRead {
  features: Record<string, number>;
  empty: string[];
  invalid: string[];
}

/** Read the guided form: every field must hold a plain number. */
export function readForm(values: Record<string, string>, columns: string[]): FormRead {
  const out: FormRead = { features: {}, empty: [], invalid: [] };
  for (const c of columns) {
    const v = (values[c] ?? '').trim();
    if (v === '') out.empty.push(c);
    else {
      const n = parseNumber(v);
      if (n === null) out.invalid.push(c);
      else out.features[c] = n;
    }
  }
  return out;
}

export function formValuesFrom(features: Record<string, number>, columns: string[]): Record<string, string> {
  const out: Record<string, string> = {};
  for (const c of columns) if (c in features) out[c] = String(features[c]);
  return out;
}

export function validSampleId(id: string): boolean {
  return id === '' || SAMPLE_ID.test(id);
}
