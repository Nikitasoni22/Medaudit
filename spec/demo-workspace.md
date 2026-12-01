# Single-tab presentation workspace

Requested by the owner on 2026-12-01: improve the app UI and demonstrate all users
without opening multiple tabs. Implement directly within the existing project.

## Acceptance

- One local URL, one browser tab; switch all six demo accounts without typing passwords.
- Every role uses the existing login, authorization, patient, review and evidence APIs.
- Guided steps cover reception, assigned/unassigned doctors, read-only nursing,
  justified emergency access, administration, independent review and integrity failure.
- Actual responses explain decisions; no fabricated clinical data, success or test status.
- Fresh, temporary synthetic workspace on startup; reset replaces only this workspace.
  Normal `data/` and normal application authentication are never changed by the demo.
- A reversible tamper experiment proves that verification fails and exports are refused.
- Clear identity, empty/error/loading states, keyboard access and responsive layouts.
- Existing hospital/auditor apps remain available; no new dependencies.

## Design and implementation

Keep the existing teal clinical palette; add a cream presentation canvas, strong
typography, a persistent persona switcher and a compact guided step panel. The
central workspace contains real role-specific tools; a decision panel explains
the current permission. Avoid multiple windows, iframes and fake security scores.

Use FastAPI mounted sub-applications to retain both existing API trust boundaries.
The demonstration combines them in one process only for local presentation; it
does not claim production host/key isolation. Restrict its host, peer address and
mutation origins to loopback. Demo credentials are intentionally published only
inside this disposable environment. Tokens stay in memory and are revoked on switch.

Build order: isolated backend and security tests; unified UI and walkthrough;
browser regression and mobile checks; launcher/docs; commit and push.

Checks: `python -m pytest tests -q --cov=medaudit`,
`python -m ruff check medaudit tests scripts`,
`python scripts/demo_browser_check.py`.

Framework references: https://fastapi.tiangolo.com/advanced/sub-applications/
and https://www.starlette.io/middleware/. Child scheduler is intentionally off:
mounted-app lifespans are not run by the parent; verification/checkpoints are manual.

## UI refinement / 2026-12-01

Owner requested a better UI without added complexity. Use a light sidebar and
neutral surfaces, one primary demo action, six direct role cards, shorter page
titles and step instructions. Put talking points in optional Presenter notes.
Keep the existing role and security flows. Verify the full browser rehearsal on
desktop, mobile and tablet, including card-based switching and note disclosure.

## Brand and layout / 2026-12-01

Use one local SVG mark across the demo, hospital, auditor, sign-in pages and
favicons. The shield, M and check identify protected medical access and verified
evidence. The demo uses compact top navigation and a centered, wider workspace.
The independent service UIs share its neutral surfaces, teal accent and form
spacing. Keep security operations and the existing single-tab walkthrough.
