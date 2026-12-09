import { describe, expect, it } from 'vitest';
import { featuresToText, formValuesFrom, parseNumber, parseSampleInput, readForm, splitLine, validSampleId } from './parseInput';

const COLS = ['a.one', 'a.two', 'b.three'];

describe('parseNumber', () => {
  it('accepts plain decimals and exponents', () => {
    for (const [t, n] of [['5', 5], [' 5 ', 5], ['-3.25', -3.25], ['.5', 0.5], ['1e3', 1000], ['+2', 2], ['0', 0]] as const) {
      expect(parseNumber(t)).toBe(n);
    }
  });
  it('rejects everything that is not a plain number', () => {
    for (const t of ['', ' ', 'abc', '0x10', '1,5', 'Infinity', '-Infinity', 'NaN', '1e30', '5 5', '--5', '1_000', '١٢٣']) {
      expect(parseNumber(t)).toBeNull();
    }
  });
});

describe('splitLine', () => {
  it('handles quotes, escaped quotes and trimming', () => {
    expect(splitLine('a, "b,c" ,"d""e"', ',')).toEqual(['a', 'b,c', 'd"e']);
    expect(splitLine('x\t y \t', '\t')).toEqual(['x', 'y', '']);
  });
});

describe('parseSampleInput: empty and unknown', () => {
  it('empty text is not ok but has no problems yet', () => {
    const r = parseSampleInput('   \n ', COLS);
    expect(r.format).toBe('empty');
    expect(r.ok).toBe(false);
    expect(r.problems).toHaveLength(0);
  });
  it('plain words are not recognised', () => {
    const r = parseSampleInput('hello world', COLS);
    expect(r.ok).toBe(false);
    expect(r.problems[0]?.code).toBe('unknown_format');
  });
});

describe('parseSampleInput: JSON', () => {
  const flat = '{"a.one": 1, "a.two": 2.5, "b.three": -3}';
  it('accepts a flat object', () => {
    const r = parseSampleInput(flat, COLS);
    expect(r.ok).toBe(true);
    expect(r.features).toEqual({ 'a.one': 1, 'a.two': 2.5, 'b.three': -3 });
    expect(r.counts.recognized).toBe(3);
  });
  it('accepts the API shape with a sample id', () => {
    const r = parseSampleInput('{"sample_id":"host-1","features":{"a.one":1,"a.two":2,"b.three":3}}', COLS);
    expect(r.ok).toBe(true);
    expect(r.sampleId).toBe('host-1');
  });
  it('accepts numeric strings and converts them', () => {
    const r = parseSampleInput('{"a.one":"1","a.two":" 2 ","b.three":"3e2"}', COLS);
    expect(r.ok).toBe(true);
    expect(r.features['b.three']).toBe(300);
  });
  it('reports invalid JSON, lists and non-objects', () => {
    expect(parseSampleInput('{"a.one": 1,', COLS).problems[0]?.code).toBe('invalid_json');
    expect(parseSampleInput('[1,2]', COLS).problems[0]?.code).toBe('not_an_object');
    expect(parseSampleInput('{"features": [1]}', COLS).problems[0]?.code).toBe('not_an_object');
  });
  it('flags missing, unexpected and invalid values by name', () => {
    const r = parseSampleInput('{"a.one": 1, "a.two": "x", "extra": 5, "b.three": null}', COLS);
    expect(r.ok).toBe(false);
    expect(r.counts.invalid).toEqual(['a.two', 'b.three']);
    expect(r.counts.unexpected).toEqual(['extra']);
    expect(r.counts.missing).toHaveLength(0);
    expect(r.problems.map((p) => p.code)).toEqual(['unexpected_columns', 'invalid_values']);
  });
  it('rejects booleans and huge numbers', () => {
    const r = parseSampleInput('{"a.one": true, "a.two": 1e13, "b.three": 1}', COLS);
    expect(r.counts.invalid).toEqual(['a.one', 'a.two']);
  });
  it('ignores Category and Class with a notice', () => {
    const r = parseSampleInput('{"a.one":1,"a.two":2,"b.three":3,"Category":"Benign","Class":"Benign"}', COLS);
    expect(r.ok).toBe(true);
    expect(r.notices).toHaveLength(2);
  });
  it('rejects a bad sample id', () => {
    const r = parseSampleInput('{"sample_id":"<script>","a.one":1,"a.two":2,"b.three":3}', COLS);
    expect(r.ok).toBe(false);
    expect(r.problems[0]?.code).toBe('invalid_sample_id');
  });
});

describe('parseSampleInput: tables copied from spreadsheets or CSV files', () => {
  it('comma separated header + row, any column order', () => {
    const r = parseSampleInput('b.three,a.one,a.two\n3,1,2', COLS);
    expect(r.ok).toBe(true);
    expect(r.format).toBe('table');
    expect(r.features).toEqual({ 'a.one': 1, 'a.two': 2, 'b.three': 3 });
  });
  it('tab separated (spreadsheet paste) and semicolon separated', () => {
    expect(parseSampleInput('a.one\ta.two\tb.three\n1\t2\t3', COLS).ok).toBe(true);
    expect(parseSampleInput('a.one;a.two;b.three\n1;2;3', COLS).ok).toBe(true);
  });
  it('windows line endings, blank lines, quoted fields and a sample_id column', () => {
    const r = parseSampleInput('sample_id,a.one,a.two,b.three\r\n\r\n"host,1",1,2,3\r\n', COLS);
    expect(r.ok).toBe(false); // the quoted id contains a comma, which is not an allowed character
    const r2 = parseSampleInput('sample_id,a.one,a.two,b.three\r\nhost-1,1,2,3\r\n', COLS);
    expect(r2.ok).toBe(true);
    expect(r2.sampleId).toBe('host-1');
  });
  it('several rows are refused with guidance', () => {
    const r = parseSampleInput('a.one,a.two,b.three\n1,2,3\n4,5,6\n7,8,9', COLS);
    expect(r.ok).toBe(false);
    expect(r.problems[0]?.code).toBe('multiple_rows');
    expect(r.problems[0]?.message).toContain('3 rows');
  });
  it('header only, field-count mismatch and duplicate headers', () => {
    expect(parseSampleInput('a.one,a.two,b.three', COLS).problems[0]?.code).toBe('no_data_row');
    expect(parseSampleInput('a.one,a.two,b.three\n1,2', COLS).problems[0]?.code).toBe('field_count');
    expect(parseSampleInput('a.one,a.one,b.three\n1,2,3', COLS).problems[0]?.code).toBe('duplicate_columns');
  });
  it('a dataset row with Category and Class pastes fine', () => {
    const r = parseSampleInput('Category,a.one,a.two,b.three,Class\nBenign,1,2,3,Benign', COLS);
    expect(r.ok).toBe(true);
    expect(r.notices).toHaveLength(2);
  });
  it('empty cells and text cells are invalid values, listed by column', () => {
    const r = parseSampleInput('a.one,a.two,b.three\n,x,3', COLS);
    expect(r.counts.invalid).toEqual(['a.one', 'a.two']);
    expect(r.counts.recognized).toBe(1);
  });
});

describe('form helpers', () => {
  it('readForm separates empty from invalid fields', () => {
    const r = readForm({ 'a.one': '1', 'a.two': '', 'b.three': 'oops' }, COLS);
    expect(r.features).toEqual({ 'a.one': 1 });
    expect(r.empty).toEqual(['a.two']);
    expect(r.invalid).toEqual(['b.three']);
  });
  it('round trips between text, features and form values', () => {
    const features = { 'a.one': 1, 'a.two': 2.5, 'b.three': -3 };
    const text = featuresToText(features, COLS, 'x-1');
    const r = parseSampleInput(text, COLS);
    expect(r.ok).toBe(true);
    expect(r.features).toEqual(features);
    expect(r.sampleId).toBe('x-1');
    expect(readForm(formValuesFrom(features, COLS), COLS).features).toEqual(features);
  });
  it('validSampleId allows blank and safe ids only', () => {
    expect(validSampleId('')).toBe(true);
    expect(validSampleId('host-1.a')).toBe(true);
    expect(validSampleId('a b')).toBe(false);
    expect(validSampleId('x'.repeat(65))).toBe(false);
  });
});
