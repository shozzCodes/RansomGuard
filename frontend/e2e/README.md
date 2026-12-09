# Browser tests (optional)

Drives a real Chromium through the whole interface: first-run setup, sign-in, dashboard, theme, Analyze (paste,
file upload, guided form), every verdict, error handling, delete, sign-out, session expiry, mobile layout,
keyboard access and login lockout. Takes screenshots into `e2e/shots/` (git-ignored).

    npm install
    npx playwright install chromium     # once
    npm run e2e

It uses `stub_server.py`, which serves the built app and implements the API routes the interface needs **on top
of the real backend core** (scoring, sessions, CSRF, explanations, dashboard queries) with demo data. It is a test
harness, not the product server, and it needs Python 3.12 but not FastAPI.
