# Contributing

```sh
dotnet test tests/AISI.AcumaticaWebhookAuthenticator.Core.Tests
```

No Acumatica instance is required for that suite: everything testable lives in the core, and CI
builds and tests exactly that. The adapter (`*.Acumatica`) needs licensed `PX.*` assemblies, so it
is built locally against a 2025 R2 or 2026 R1 site `Bin` (`-p:AcumaticaBinPath=…` or the
`ACUMATICA_BIN` environment variable).

New signature schemes need a known-good and a known-bad vector in `SenderVectorTests`, preferably
published by the sender (the GitHub pair comes from GitHub's own docs). Timing safety is asserted
structurally; wall-clock timing tests flake in CI and get deleted.

Do not copy `PX.*` assemblies into the repo, the customization zip, or the nupkg.

## Smoke-testing on a site

`tests/AISI.AcumaticaWebhookAuthenticator.SiteSmokeTest` holds three scheme handlers (GitHub HMAC with a
1 KB body cap, BASIC, and Bearer JWT) that answer an authenticated request with
`{"ok":true,"scheme":…,"bytes":…}`. Build it with `-p:AcumaticaBinPath=<site Bin>`, copy
`AISI.AcumaticaWebhookAuthenticator.SiteSmokeTest.dll` into that `Bin` alongside the published
customization package, register each handler on SM304000, enter its secret on AS301000, and POST
signed, unsigned and oversized requests at the webhook URL. Remove the registrations and the DLL
when done.

`RetrySmokeTestHandler` (GitHub HMAC) covers manual retries:

1. A signed request with `X-Retry-Smoke: fail` must answer `202` (or `500` when **Failure Response**
   is set to `500` on SM304000) and add a Needs Processing row on AS301010.
2. An unsigned request must answer `401` and add no row.
3. **Retry** on AS301010 must mark the row Succeeded (clearing its stored body), because the replay
   carries no headers.
4. A signed request with `X-Retry-Smoke: replay` replays every Needs Processing row from code and
   reports the count as `"replayed"`.
5. **Discard** on a ticked Needs Processing row, confirmed with Yes, must mark it Discarded and drop
   it from the grid; answering No must leave it Needs Processing.

`DedupSmokeTestHandler` (GitHub HMAC) covers deduplication and retry convergence:

1. On SM304000, tick **Use Default: 72h ID / 15-min SHA-256** and set **Webhook ID Header** to
   `X-GitHub-Delivery`. Send the same signed request twice with the same `X-GitHub-Delivery`: the
   first answers `200` (`"processedCount":1`), the second answers `200` (`"duplicate":true`) without
   incrementing the counter and logs a `Duplicate` row (with body kept for recovery) on AS301010.
2. Send a signed request with `X-Dedup-Smoke: fail` and a new `X-GitHub-Delivery` twice: both
   answer `202` (or `500` if configured), and AS301010 shows **one** `Needs Processing` row with
   `Attempts = 2`. Resend without the fail header (same `X-GitHub-Delivery`): answers `200`, flips
   that row to `Succeeded` (clearing `Body`), and leaves no `Needs Processing` row behind.
3. Clear **Webhook ID Header** on SM304000 (keeping **Use Default** ticked) and send two identical
   signed bodies within 15 minutes: the second answers `200` (`"suspected":true`) and appears under
   the `Suspected Duplicate` filter on AS301010, where **Retry** processes it and **Retry All** is
   disabled.
