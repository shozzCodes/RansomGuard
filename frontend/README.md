# RansomGuard frontend

React 19 + TypeScript, built with Vite. Runtime dependencies: **React and React DOM only**.

## Run it (Windows PowerShell, macOS, Linux)

Needs Node.js 20 or newer. From the repository root, in two terminals:

    python tasks.py api            # terminal 1: the backend on http://localhost:8000
    python tasks.py web-install    # once
    python tasks.py web            # terminal 2: the interface on http://localhost:5173

(or `cd frontend`, `npm install`, `npm run dev`). Open <http://localhost:5173>. On the very first start the
interface asks you to create the administrator account. In development Vite proxies `/api` to the backend, so the
browser talks to a single origin and cookies, CSRF checks and redirects behave as they will in production.

| Command | What it does |
|---|---|
| `npm run dev` | development server with hot reload |
| `npm run typecheck` | strict TypeScript, no emit |
| `npm run lint` | ESLint (typescript-eslint + react-hooks) |
| `npm test` | Vitest: logic, rendering and colour-contrast tests (no browser needed) |
| `npm run build` | type check, then a production build into `dist/` |
| `npm run e2e` | optional real-browser tests, see `e2e/README.md` |

## Layout

    src/api/        typed API client (CSRF header, stable errors) and response types
    src/lib/        pure logic: input parsing, formatting, score scale, routing, error wording (all unit-tested)
    src/state/      router, data hook, auth, theme, toasts (no libraries)
    src/components/ Shell, ScoreRuler, Ledger chart, badges, dialog, state views
    src/pages/      Login/Setup, Dashboard, Analyze, Scan detail. Each page = a container (fetches) + a view (renders)
    src/test/       fixtures for rendering tests
    public/         fonts (Fira Sans, SIL OFL, self-hosted), favicon, theme-init.js

See `docs/frontend.md` for the design system, decisions and what has been verified.

## Rules this code follows
- No `dangerouslySetInnerHTML`; all text goes through React escaping (a test checks a hostile sample ID).
- The CSRF token is kept in memory only. `localStorage` holds nothing but the theme choice.
- No third-party requests: fonts are self-hosted, nothing is loaded from a CDN.
- Verdicts are always written in words, never colour alone. Every control has an accessible name.
- Never claim more than the model supports: wording is "Malware-like profile", never "safe" or "ransomware detected".
