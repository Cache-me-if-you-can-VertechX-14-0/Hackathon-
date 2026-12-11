# Aurora interface refresh — v1.1

- Split-layout sign-in screen with local inline vector illustration.
- Responsive sidebar with role-specific section links.
- Dark and light appearance modes, remembered on this browser only.
- Redesigned metric cards, workflow indicators and empty results state.
- Clearer candidate question/option controls and saved-answer progress.
- Button loading indicators, keyboard focus styles, skip link and reduced-motion support.
- Mobile-friendly layout; no external fonts, images, analytics or CDN resources.

Workflow indicators use real API state; saved-answer progress counts confirmed saved answers. Visual polish does not change the documented security scope. The prototype warning remains visible.

Validation: Python regression tests, live HTTP/API coverage in the existing suite, JavaScript syntax and HTML ID checks. No graphical browser rendering, screenshots, visual accessibility audit or Windows launcher test was performed in this environment.


Update: v1.2 was subsequently exercised in real headless Microsoft Edge, including desktop/mobile layouts and functional controls. See QA_REPORT_v1.2.md.
