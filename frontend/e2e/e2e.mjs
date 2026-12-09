import { chromium } from 'playwright';
import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));

const PORT = process.env.E2E_PORT ?? '8765';
const BASE = `http://localhost:${PORT}`;
const LOOP = `http://127.0.0.1:${PORT}`;
const SHOTS = join(here, 'shots');
mkdirSync(SHOTS, { recursive: true });
const TMP = tmpdir();
const bundle = join(here, '..', '..', 'artifacts', 'model');
const model = JSON.parse(readFileSync(`${bundle}/model.json`, 'utf8'));
const ref = JSON.parse(readFileSync(`${bundle}/reference_stats.json`, 'utf8')).features;
const card = JSON.parse(readFileSync(`${bundle}/model_card.json`, 'utf8'));
const cols = model.feature_columns;
const benign = Object.fromEntries(cols.map((c) => [c, ref[c].benign_median]));
const extreme = { ...benign };
model.used_idx.forEach((j, i) => { extreme[cols[j]] = model.coef[i] > 0 ? ref[cols[j]].max : ref[cols[j]].min; });
const logit = (rec) => model.used_idx.reduce((s, j, i) => s + model.coef[i] * ((rec[cols[j]] - model.scaler_mean[i]) / model.scaler_scale[i]), model.intercept);
const T = card.thresholds;
let review = null;
for (let i = 0; i <= 4000 && !review; i++) {
  const t = i / 4000, rec = Object.fromEntries(cols.map((c) => [c, benign[c] + t * (extreme[c] - benign[c])]));
  const l = logit(rec); if (l >= T.review_logit && l < T.malware_like_logit) review = rec;
}
const odd = { ...benign }; cols.slice(0, 4).forEach((c) => { odd[c] = ref[c].max + 5000; });

const results = []; const consoleProblems = [];
async function step(name, fn) {
  try { await fn(); results.push([true, name]); console.log('  ok  ', name); }
  catch (e) { results.push([false, name]); console.log('  FAIL', name, '\n       ', String(e.message).split('\n')[0].slice(0, 260)); }
}
const ok = (c, m) => { if (!c) throw new Error(m); };

const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1280, height: 860 }, colorScheme: 'light', locale: 'en-GB', timezoneId: 'UTC' });
const page = await ctx.newPage();
page.on('console', (m) => { if (['error', 'warning'].includes(m.type())) consoleProblems.push(`${m.type()}: ${m.text()}`); });
page.on('pageerror', (e) => consoleProblems.push(`pageerror: ${e.message}`));
const shot = (n, full = true) => page.screenshot({ path: `${SHOTS}/${n}.png`, fullPage: full });
const heading = (name) => page.getByRole('heading', { name, level: 1 });

console.log('First run and sign-in');
await step('first start shows the account-creation form', async () => {
  await page.goto(BASE + '/'); await heading('Create the administrator account').waitFor({ timeout: 8000 });
  await shot('01-setup-empty', false);
});
await step('weak passphrase keeps the button disabled and explains why', async () => {
  await page.getByLabel('Username').fill('admin');
  await page.getByLabel('Passphrase', { exact: true }).fill('short');
  ok(await page.getByRole('button', { name: /Create account/ }).isDisabled(), 'button should be disabled');
  ok((await page.locator('#pw-checks li[data-ok="false"]').count()) >= 1, 'unmet rules should be listed');
  await shot('02-setup-weak', false);
});
await step('mismatched confirmation is flagged', async () => {
  await page.getByLabel('Passphrase', { exact: true }).fill('correct horse battery staple');
  await page.getByLabel('Repeat the passphrase').fill('different');
  await page.getByText('The two entries do not match.').waitFor();
  ok(await page.getByRole('button', { name: /Create account/ }).isDisabled(), 'still disabled');
});
await step('valid setup signs in and shows the dashboard', async () => {
  await page.getByLabel('Repeat the passphrase').fill('correct horse battery staple');
  await page.getByRole('button', { name: /Create account/ }).click();
  await heading('Dashboard').waitFor({ timeout: 8000 });
});

console.log('Dashboard');
await step('summary sentence, chart, recent scans, model and batches render', async () => {
  const lede = await page.locator('.lede').innerText();
  ok(/In the last 30 days you scanned \d+ samples?\./.test(lede), 'lede: ' + lede);
  ok(await page.locator('svg.ledger').isVisible(), 'chart missing');
  ok((await page.locator('table tbody tr').count()) >= 5, 'recent scans rows');
  ok(await page.getByText('0.1.0').first().isVisible(), 'model version');
  ok(await page.getByText('quarterly-sweep.csv').isVisible(), 'running batch');
  const bar = page.getByRole('progressbar').first(); ok((await bar.getAttribute('aria-valuenow')) === '43', 'progress counts skipped rows: ' + (await bar.getAttribute('aria-valuenow')));
  ok(!(await page.getByRole('button', { name: 'Menu' }).isVisible()), 'menu button must be hidden on desktop');
  ok((await page.locator('td a.row-link').first().evaluate((a) => a.getBoundingClientRect().height)) < 30, 'sample id should not wrap');
  await shot('03-dashboard-light');
});
await step('chart can be shown as a table and period can change', async () => {
  await page.getByRole('button', { name: 'Show as table' }).click();
  await page.getByRole('table', { name: 'Scans per day by verdict' }).waitFor();
  await page.getByRole('button', { name: 'Show chart' }).click();
  await page.getByRole('button', { name: '7 days' }).click();
  await page.waitForFunction(() => /last 7 days/.test(document.querySelector('.lede')?.textContent ?? ''));
  await page.getByRole('button', { name: '30 days' }).click();
  await page.waitForFunction(() => /last 30 days/.test(document.querySelector('.lede')?.textContent ?? ''));
});
await step('dark theme applies, persists to the account and survives a reload', async () => {
  await page.getByRole('button', { name: 'Dark' }).click();
  ok((await page.locator('html').getAttribute('data-theme')) === 'dark', 'data-theme');
  await page.waitForTimeout(400);
  await shot('04-dashboard-dark');
  const saved = await page.evaluate(async () => (await (await fetch('/api/v1/settings')).json()).settings.theme);
  ok(saved === 'dark', 'saved theme: ' + saved);
  await page.reload(); await heading('Dashboard').waitFor();
  ok((await page.locator('html').getAttribute('data-theme')) === 'dark', 'after reload');
  await page.getByRole('button', { name: 'Light' }).click();
});

console.log('Analyze');
await step('navigating to Analyze loads the form and moves focus to the page', async () => {
  await page.getByRole('link', { name: 'Analyze' }).click();
  await heading('Analyze a sample').waitFor();
  ok(await page.evaluate(() => document.activeElement?.id === 'main'), 'focus on main');
});
await step('a bad paste is explained before anything is sent', async () => {
  await page.getByLabel('Sample data').fill('{"pslist.nproc": 41, "bogus": "x"}');
  await page.getByText(/values are usable/).waitFor();
  ok((await page.getByText(/columns? (is|are) missing/).count()) >= 1, 'missing explained');
  ok((await page.getByText(/not part of the 55 expected/).count()) >= 1, 'unexpected explained');
  ok(await page.getByRole('button', { name: 'Analyze sample' }).isDisabled(), 'submit disabled');
  await shot('05-analyze-errors', false);
});
await step('multiple rows get guidance, tab-separated spreadsheet paste works', async () => {
  const head = cols.join('\t'), row = cols.map((c) => benign[c]).join('\t');
  await page.getByLabel('Sample data').fill(`${head}\n${row}\n${row}`);
  await page.getByText(/2 rows found/).waitFor();
  await page.getByLabel('Sample data').fill(`${head}\n${row}`);
  await page.getByText('Ready: all 55 columns found').waitFor();
});
await step('upload a CSV file into the box', async () => {
  const csvPath = join(TMP, 'sample.csv'); writeFileSync(csvPath, `sample_id,${cols.join(',')},Category,Class\nup-1,${cols.map((c) => benign[c]).join(',')},Benign,Benign\n`);
  await page.locator('input[type=file]').setInputFiles(csvPath);
  await page.getByText(/Loaded "sample.csv"/).waitFor();
  await page.getByText('Ready: all 55 columns found').waitFor();
  ok((await page.getByText(/Ignored the "Category" column/).count()) >= 1, 'ignored notice');
});
await step('typical values analyze as "No malware indicators found"', async () => {
  await page.getByLabel('Sample data').fill(''); await page.getByRole('button', { name: 'Fill with typical values' }).first().click();
  await page.getByText('Ready: all 55 columns found').waitFor();
  await page.getByRole('button', { name: 'Analyze sample' }).click();
  await page.waitForURL(/\/scans\/[0-9a-f]{32}$/);
  await page.getByText('No malware indicators found').first().waitFor();
  ok((await page.locator('.evidence').innerText()).includes('What looked benign'), 'benign evidence');
  ok(!(await page.locator('.evidence').innerText()).includes('What raised the score'), 'no suspicion list for benign');
  await shot('06-scan-benign');
});
await step('extreme values give "Malware-like profile" with evidence, ruler and a working PDF', async () => {
  await page.getByRole('link', { name: 'Analyze' }).click(); await heading('Analyze a sample').waitFor();
  await page.getByLabel('Sample data').fill(JSON.stringify({ sample_id: 'ransom-demo', features: extreme }));
  await page.getByText('Ready: all 55 columns found').waitFor();
  await page.getByRole('button', { name: 'Analyze sample' }).click();
  await page.waitForURL(/\/scans\/[0-9a-f]{32}$/);
  await heading('ransom-demo').waitFor();
  ok((await page.locator('.verdict-hero__word').innerText()).includes('Malware-like profile'), 'verdict word');
  ok((await page.locator('.evidence li').count()) === 5, 'five reasons');
  ok(/lower than typical|higher than typical/.test(await page.locator('.evidence').innerText()), 'direction wording');
  const aria = await page.locator('figure.ruler').getAttribute('aria-label');
  ok(/Malware-like profile/.test(aria) && /Review starts at/.test(aria), 'ruler aria: ' + aria);
  const href = await page.getByRole('link', { name: 'PDF report' }).getAttribute('href');
  const r = await page.request.get(BASE + href); ok(r.status() === 200 && r.headers()['content-type'] === 'application/pdf', 'pdf ' + r.status());
  ok((await r.body()).slice(0, 4).toString() === '%PDF', 'pdf header');
  await page.getByText('Show all 55 values').click(); await page.waitForTimeout(150);
  await shot('07-scan-malware');
});
await step('review-band sample shows "Needs review"', async () => {
  await page.getByRole('link', { name: 'Analyze' }).click(); await heading('Analyze a sample').waitFor();
  await page.getByLabel('Sample data').fill(JSON.stringify(review));
  await page.getByRole('button', { name: 'Analyze sample' }).click();
  await page.waitForURL(/\/scans\/[0-9a-f]{32}$/);
  await page.locator('.verdict-hero__word', { hasText: 'Needs review' }).waitFor();
  ok((await page.locator('.evidence').innerText()).includes('What raised the score'), 'reasons for review');
  await shot('08-scan-review');
});
await step('unusual input is called out with the offending columns', async () => {
  await page.getByRole('link', { name: 'Analyze' }).click(); await heading('Analyze a sample').waitFor();
  await page.getByLabel('Sample data').fill(JSON.stringify(odd));
  await page.getByRole('button', { name: 'Analyze sample' }).click();
  await page.getByText('This input looks unusual for the model').waitFor();
  ok((await page.locator('.banner--warn code').count()) >= 3, 'columns listed');
  await shot('09-scan-unusual', false);
});
await step('guided form: grouped fields, progress, range and number hints', async () => {
  await page.getByRole('link', { name: 'Analyze' }).click(); await heading('Analyze a sample').waitFor();
  await page.getByRole('tab', { name: 'Guided form' }).click();
  ok((await page.locator('.group__fields input').count()) === 55, '55 inputs');
  ok((await page.locator('details.group').count()) >= 8, 'groups');
  await page.getByRole('button', { name: 'Fill with typical values' }).click();
  await page.getByText('55 of 55 filled').waitFor();
  const first = page.locator('.group__fields input').first();
  await first.fill('1e9'); await page.getByText(/Outside the range seen in training/).first().waitFor();
  await first.fill('abc'); await page.getByText('Enter a plain number.').first().waitFor();
  ok(await page.getByRole('button', { name: 'Analyze sample' }).isDisabled(), 'disabled on invalid');
  await shot('10-analyze-form');
  await first.fill('41');
});
await step('values carry over when switching between form and paste', async () => {
  await page.getByRole('tab', { name: 'Paste or upload' }).click();
  const t = await page.getByLabel('Sample data').inputValue(); ok(t.includes('"pslist.nproc": 41'), 'json carried over');
  await page.getByText('Ready: all 55 columns found').waitFor();
});
await step('server rejection is shown in plain language with details', async () => {
  await page.route('**/api/v1/scans', (r) => r.request().method() === 'POST' ? r.fulfill({ status: 400, contentType: 'application/json', headers: { 'x-request-id': 'req-123' }, body: JSON.stringify({ error: { code: 'invalid_columns', message: 'bad', details: { missing: ['pslist.nproc'], missing_count: 1, unexpected: [], unexpected_count: 0 } } }) }) : r.continue());
  await page.getByRole('button', { name: 'Analyze sample' }).click();
  await page.getByText('1 expected column is missing.').waitFor();
  ok(await page.getByText('req-123').isVisible(), 'request id shown'); await shot('11-analyze-server-error', false);
  await page.unroute('**/api/v1/scans');
});
await step('network failure gives a friendly message and a toast', async () => {
  await page.route('**/api/v1/scans', (r) => r.request().method() === 'POST' ? r.abort('failed') : r.continue());
  await page.getByRole('button', { name: 'Analyze sample' }).click();
  await page.getByText(/Cannot reach the server/).first().waitFor();
  await page.unroute('**/api/v1/scans');
});

console.log('Scan actions');
await step('delete asks first, can be cancelled, then removes the scan', async () => {
  await page.getByRole('button', { name: 'Analyze sample' }).click(); await page.waitForURL(/\/scans\/[0-9a-f]{32}$/);
  const url = page.url();
  await page.getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('dialog', { name: 'Delete this scan?' }).waitFor();
  await page.getByRole('button', { name: 'Cancel' }).click();
  await page.getByRole('dialog').waitFor({ state: 'hidden' });
  await page.getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('button', { name: 'Delete scan' }).click();
  await heading('Dashboard').waitFor(); await page.getByText('Scan deleted.').waitFor();
  await page.goto(url); await page.getByText('Scan not found').waitFor();
});
await step('unknown address shows a not-found page', async () => {
  await page.goto(BASE + '/nope'); await page.getByText('Page not found').first().waitFor();
});

console.log('Session');
await step('signing out returns to sign-in; wrong password is refused; right one works', async () => {
  await page.goto(BASE + '/'); await heading('Dashboard').waitFor();
  await page.getByRole('button', { name: 'Sign out' }).click();
  await heading('Sign in').waitFor(); await page.getByText('You signed out.').waitFor(); await shot('12-login', false);
  await page.getByLabel('Username').fill('admin'); await page.getByLabel('Password').fill('wrong password here');
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByText('Invalid username or password.').waitFor();
  await page.getByLabel('Password').fill('correct horse battery staple'); await page.getByRole('button', { name: 'Sign in' }).click();
  await heading('Dashboard').waitFor();
});
await step('an expired session sends you to sign-in with an explanation, then you can sign back in', async () => {
  await page.goto(BASE + '/'); await heading('Dashboard').waitFor();
  await ctx.clearCookies();                                  // the server no longer knows this browser
  await page.getByRole('link', { name: 'Analyze' }).click();  // the next API call comes back 401
  await heading('Sign in').waitFor(); await page.getByText('Your session ended. Sign in again.').waitFor();
  await page.getByLabel('Username').fill('admin'); await page.getByLabel('Password').fill('correct horse battery staple');
  await page.getByRole('button', { name: 'Sign in' }).click(); await heading('Analyze a sample').waitFor();
});

console.log('Responsive and accessibility');
const m = await browser.newContext({ viewport: { width: 390, height: 844 }, deviceScaleFactor: 2, colorScheme: 'light' });
const mp = await m.newPage();
await step('mobile: menu button, dashboard and scan detail fit the screen', async () => {
  // sign in through the API (the earlier lockout is per IP, so use the other loopback address)
  await mp.goto(LOOP + '/'); await mp.getByLabel('Username').fill('admin'); await mp.getByLabel('Password').fill('correct horse battery staple');
  await mp.getByRole('button', { name: 'Sign in' }).click();
  await mp.getByRole('heading', { name: 'Dashboard', level: 1 }).waitFor({ timeout: 8000 });
  const overflow = await mp.evaluate(() => document.documentElement.scrollWidth - window.innerWidth); ok(overflow <= 1, 'horizontal overflow ' + overflow);
  await mp.getByRole('button', { name: 'Menu' }).click(); await mp.getByRole('link', { name: 'Analyze' }).waitFor();
  await mp.screenshot({ path: `${SHOTS}/13-mobile-menu.png` }); await mp.getByRole('button', { name: 'Menu' }).click();
  await mp.screenshot({ path: `${SHOTS}/14-mobile-dashboard.png`, fullPage: true });
  await mp.locator('a.row-link').first().click(); await mp.waitForURL(/\/scans\//);
  await mp.locator('.verdict-hero').waitFor();
  const o2 = await mp.evaluate(() => document.documentElement.scrollWidth - window.innerWidth); ok(o2 <= 1, 'scan overflow ' + o2);
  const fb = await mp.locator('.ruler__flag').boundingBox(); ok(fb && fb.x >= 0 && fb.x + fb.width <= 390, 'score flag inside the screen: ' + JSON.stringify(fb));
  const wb = await mp.locator('.verdict-hero__word svg').boundingBox(), tb = await mp.locator('.verdict-hero__word').boundingBox();
  ok(wb && tb && wb.y < tb.y + 20, 'verdict icon sits on the first line with the words');
  await mp.screenshot({ path: `${SHOTS}/15-mobile-scan.png`, fullPage: true });
});
await step('every form control has an accessible name; each page has one h1 and a main landmark', async () => {
  const check = async (p) => p.evaluate(() => {
    const bad = [...document.querySelectorAll('input:not([type=file]), textarea, select')].filter((el) => !(el.labels?.length || el.getAttribute('aria-label') || el.getAttribute('aria-labelledby')));
    return { bad: bad.map((e) => e.id || e.name), h1: document.querySelectorAll('h1').length, main: document.querySelectorAll('main').length };
  });
  for (const path of ['/', '/analyze']) { await mp.goto(LOOP + path); await mp.locator('h1').waitFor(); const r = await check(mp); ok(r.bad.length === 0 && r.h1 === 1 && r.main === 1, `${path}: ${JSON.stringify(r)}`); }
  await mp.getByRole('tab', { name: 'Guided form' }).click(); const r = await check(mp); ok(r.bad.length === 0, 'form: ' + JSON.stringify(r.bad));
});
await step('keyboard: skip link appears on first Tab and focuses main', async () => {
  await mp.goto(LOOP + '/'); await mp.locator('h1').waitFor();
  await mp.keyboard.press('Tab');
  ok(await mp.evaluate(() => document.activeElement?.textContent === 'Skip to content'), 'first tab stop');
  await mp.keyboard.press('Enter'); ok(await mp.evaluate(() => location.hash === '#main'), 'jumped to #main');
});
await step('dark mode screenshots of the scan page', async () => {
  const dctx = await browser.newContext({ viewport: { width: 1280, height: 860 }, colorScheme: 'dark' }); const dp = await dctx.newPage();
  await dp.goto(LOOP + '/'); await dp.getByLabel('Username').fill('admin'); await dp.getByLabel('Password').fill('correct horse battery staple');
  await dp.getByRole('button', { name: 'Sign in' }).click(); await dp.getByRole('heading', { name: 'Dashboard', level: 1 }).waitFor();
  await dp.getByRole('button', { name: 'Dark' }).click(); ok((await dp.locator('html').getAttribute('data-theme')) === 'dark', 'dark applied');
  await dp.locator('a.row-link').first().click(); await dp.locator('.verdict-hero').waitFor(); await dp.waitForTimeout(300);
  await dp.screenshot({ path: `${SHOTS}/16-scan-dark.png`, fullPage: true });
  await dctx.close();
});

console.log('Lockout (last, because it blocks this address on purpose)');
await step('repeated failures lock the form out with a readable wait', async () => {
  const lc = await browser.newContext({ viewport: { width: 1280, height: 860 } }); const lp = await lc.newPage();
  await lp.goto(BASE + '/'); await lp.getByRole('heading', { name: 'Sign in', level: 1 }).waitFor();
  for (let i = 0; i < 6; i++) {
    await lp.getByLabel('Username').fill('admin'); await lp.getByLabel('Password').fill('nope nope nope nope');
    await lp.getByRole('button', { name: 'Sign in' }).click();
    await lp.locator('.banner--error').waitFor();
    await lp.waitForFunction(() => !document.querySelector('button[type=submit]')?.disabled);
  }
  const msg = await lp.locator('.banner--error').innerText();
  ok(/Too many attempts\. Try again in \d+ (minute|second)/.test(msg), 'lock message: ' + msg);
  await lp.screenshot({ path: `${SHOTS}/17-login-locked.png` }); await lc.close();
});
await browser.close();
const failed = results.filter(([p]) => !p).length;
console.log(`\nE2E: ${results.length - failed} passed, ${failed} failed`);
const real = consoleProblems.filter((m) => !/Failed to load resource/.test(m));
console.log(`Console problems: ${real.length}`); real.slice(0, 8).forEach((m) => console.log('   ', m.slice(0, 200)));
process.exit(failed || real.length ? 1 : 0);
