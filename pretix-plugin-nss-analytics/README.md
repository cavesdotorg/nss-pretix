# pretix-plugin-nss-analytics

Cookieless page-view tracking for tickets.caves.org via NSS's self-hosted Umami
(https://stats.caves.org). Separate from the member plugins on purpose.

- Hooks pretix's `global_html_head` signal, so it covers every public page with no
  per-event setting (hidden from the plugin list).
- Widens the CSP only for `https://stats.caves.org` (script-src, connect-src) and the
  sha256 of one inline helper. No `unsafe-inline`.
- The helper scrubs before anything is sent: query strings and fragments dropped;
  everything after `order`, `ticket`, `invoice`, `download`, `position`, `unlock`,
  `answer` replaced with `:redacted`; 16+ character tokens replaced with `:id`; page
  title replaced on redacted pages.
- Not added on PCI payment pages, `/control/` or `/api/`. No recordings, no cookies.
- Kill switch: `NSS_UMAMI=off` in the pretix container env, then recreate it.

Tests: `python3 pretix-plugin-nss-analytics/tests/test_umami.py`; `tests/scrub_cases.json`
holds URL cases for the inline helper (run them in node against `SCRUB_JS`).
