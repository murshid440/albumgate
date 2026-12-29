# AlbumGate

**Find the Immich links you forgot you shared — before someone else does.**

AlbumGate is a read-only sharing-risk auditor for Immich. It flags public
links with no expiry or password, downloads/uploads enabled, metadata
visible, guessable slugs, stale forgotten links, album editors, and outgoing
partner sharing. It does not change anything, and it never prints share-link
keys, passwords, filenames, GPS data, or your API key.

```bash
# Not yet on PyPI. From a checkout: pip install .  (PyPI name albumgate to be claimed at publish)
albumgate demo

# Live audit: create a least-privilege Immich API key with
# sharedLink.read, album.read and partner.read permissions, then:
IMMICH_API_KEY=... albumgate audit --url https://photos.example.com
IMMICH_API_KEY=... albumgate audit --url https://photos.example.com --json

# Offline audit of an export you already have:
albumgate audit --from-file export.json
```

## What it checks

- No expiry + no password; public uploads (critical); download + metadata
  (originals may carry EXIF/GPS); metadata visible; short custom slugs;
  stale live links; expired links for cleanup.
- Album users with editor role; outgoing partner sharing.
- Missing/renamed API fields are reported as **unknown**, never as safe,
  and make the audit incomplete (exit `3`) whatever `--fail-on` says.

Live mode is not yet verified against a real Immich server; API shapes are
fixture-based and may drift. Offline/demo mode is fully tested.

## Coverage and safety

- An API key sees the links owned by that user. Other users' links on the
  instance are **not covered**, and every report says so.
- API key comes from `IMMICH_API_KEY` only — never a CLI argument.
- Only allowlisted GET requests are made. No fix/remediate mode.
- Plain HTTP to a non-local host is refused unless `--allow-http` is passed.
- Exit codes: `0` clean, `1` findings at/above `--fail-on`, `2` usage/auth
  error, `3` audit incomplete. Incomplete is never a pass.

AlbumGate complements Immich and Immich Public Proxy; it does not secure
Immich by itself. Review each finding in the Immich UI and expire, password,
or delete links you no longer need.

## Development

```bash
PYTHONPATH=src python -m unittest discover -s tests -v
```

MIT licensed.

Not affiliated with Immich. AlbumGate only reports; it does not enforce or change sharing settings.
