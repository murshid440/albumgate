# Changelog

## 0.1.1 — Unreleased

- Live partner audit now sends the required `direction` parameter
  (`shared-by` and `shared-with`); the API key needs `partner.read`.
- Incomplete coverage (uninterpretable links/albums/partners) now reports
  `complete: false` and exits `3`, whatever `--fail-on` is set.

## 0.1.0 — Unreleased

- Initial release candidate.
