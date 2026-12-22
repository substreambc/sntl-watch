# sntl-watch

A tiny, dependency-free witness watcher for the SNTL attestation rail
(`pop-os.tail08831d.ts.net`). Node 18+.

## What it checks

- **Live telemetry** via `GET /api/v2/stream` (SSE), with automatic gap
  backfill from `GET /api/v2/witness/delta?since=<seq>`.
- **Anchor integrity**: every `anchor` event is cross-checked against
  `GET /api/v2/proof/:root` (root and count must agree).
- **Inclusion proofs**: with `--touch <recordHash>`, asks the proof endpoint
  for a Merkle path and folds it (sorted-pair SHA-256) to the anchor root.
- **Identity drift**: `limit` events are compared against any locally saved
  `sntl-gift-*.json` records. If the event's `sntlId` disagrees with the stored
  record for the same fingerprint prefix, it alerts.
- **Audit mode**: `--audit` verifies saved gifts (and any `--check <id>`
  identifiers) via `/attestation/verify/:identifier` and flags records whose
  `sntlId` differs from their fingerprint.

Read-only: it only issues GETs and never pays. Exit code is 2 when alerts fired.

## Usage

```bash
node watch.mjs                                  # follow live for 60s
node watch.mjs --duration 0                     # follow until Ctrl-C
node watch.mjs --touch <recordHash>             # also verify inclusion proofs
node watch.mjs --audit                         # audit saved gifts
node watch.mjs --audit --check <identifier>     # audit an arbitrary id
node watch.mjs --url https://other-host         # point at another rail
```

Gift files are read from the current directory (`--gifts <dir>` to change).

## Caveats

- The Merkle fold is a heuristic (sorted-pair SHA-256) until an actual proof
  shape has been observed and confirmed.
- Anchor history is per-era RAM: after a rail restart there are no anchors to
  verify until the next one is cut (every 900s or 1000 records).
- `fp8` is only the first 8 hex of a fingerprint, so drift checks can only use
  records you actually hold.
