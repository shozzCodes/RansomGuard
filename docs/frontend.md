# Frontend notes (Phase 7)

## What exists
Sign-in and first-run account creation, app shell, **Dashboard**, **Analyze** (paste, upload, guided form) and
**Scan detail**. Batch scan, History, Reports and Settings appear in the navigation as "Soon" and arrive in Phase 8
(the API for them already exists).

## Design
- **One idea.** The *score ruler*: a three-zone scale (no indicators | needs review | malware-like) with the
  validated thresholds labelled and a needle for this sample. Log-odds can be huge (an extreme input scores in the
  hundreds), so the scale saturates inside the outer zones and is proportional only inside the review zone. It is
  the hero of Scan detail and a small version sits in the dashboard table. Everything else stays quiet.
- **Voice.** The dashboard opens with a sentence ("In the last 30 days you scanned 142 samples. 18 (12.7%) had a
  malware-like profile, and 3 need review.") instead of a wall of counters. Evidence is explained in plain language
  with direction ("94 is lower than typical (395)"), because a lower-than-normal value can raise the score.
- **Tokens.** Colours live in `src/styles.css`; light and dark come from one `light-dark()` definition. Type is
  Fira Sans (self-hosted subset) with tabular numerals for data. Verdict colours are tied to verdict *shapes* (alert,
  eye, check) and words, so colour is never the only signal.
- **Accessibility.** WCAG AA contrast is enforced by a test over every foreground/background pair in both themes
  (it found, and we fixed, control borders at 2.2:1). Skip link, landmarks, focus moves to the page after navigation,
  visible focus ring, native `<dialog>`, `aria-live` for toasts/progress, reduced-motion respected, native tooltips
  only as extras. Charts have a table alternative and a text label.

## Architecture
- **Container / view split.** `DashboardPage` fetches, `DashboardView` renders from props. Views are rendered in tests
  with fixtures; containers are thin.
- **No router/query/chart/CSS libraries.** A 40-line router (`lib/routes.ts` + `state/router.tsx`), a small
  `useAsync` hook (cancels stale requests, keeps old data while reloading), an SVG chart, and plain CSS. Reasons: far
  fewer packages to audit in a security product, a smaller bundle (about 240 KB with React), and code that could be
  executed and tested end to end. Deviation from the original plan (React Router, TanStack Query, Recharts,
  Tailwind). Revisit if the app grows many more screens.
- **Input handling.** `lib/parseInput.ts` accepts JSON, or a header row plus one data row separated by commas, tabs
  (spreadsheet paste) or semicolons, with quotes; ignores `Category`/`Class`; reports missing, unexpected and invalid
  columns by name before anything is sent. The server validates again.
- **Session.** `GET /auth/me` on load restores the session and the CSRF token. Any 401 (other than sign-in itself)
  returns the user to sign-in with "Your session ended".

## How it was verified (and what was not)
| Check | Result |
|---|---|
| Strict TypeScript (`noUncheckedIndexedAccess`, unused code) over all 33 source files | clean |
| 87 unit/rendering/contrast tests (parsing, formatting, scale, routing, API client, error wording, views, XSS, WCAG) | pass |
| Deliberate-bug check: broken scale and number parser | tests failed as they should |
| 28 real-browser steps in Chromium against the real backend core: setup, sign-in, every verdict, form, upload, errors, delete, sign-out, expiry, lockout, mobile, dark, keyboard, no console errors | pass |
| Visual review of screenshots (found and fixed: stray menu button, clipped needle, clipped score label, wrapping cells, weak borders) | done |

**Not yet run on a normal machine:** `npm install`, `vite build`, ESLint and Vitest themselves (they could not be
installed where this was built). The code was type-checked with stand-in React types, bundled with esbuild against
real React 19, and tested with a Vitest-compatible harness, so expect small configuration issues at most. Run
`python tasks.py web-check` and `python tasks.py web-build` first and send me any output that fails.

The browser tests use a stub server built on the real backend core, not the FastAPI routes (which also have not run
yet). So the contract between interface and API is verified; the FastAPI wiring still needs its first real run.
