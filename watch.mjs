#!/usr/bin/env node
// sntl-watch: a small witness watcher for the SNTL attestation rail.
// Follows the SSE telemetry stream, fills gaps from the delta feed,
// verifies anchor proofs, and flags identity drift.
// Dependency-free. Node 18+.
//
//   node watch.mjs                             # follow live for 60s
//   node watch.mjs --duration 0                # follow until Ctrl-C
//   node watch.mjs --audit                    # check saved gifts + --check ids
//   node watch.mjs --audit --check 913b1e18... # audit an arbitrary identifier
//   node watch.mjs --touch 8ac5317f...         # verify inclusion of a recordHash

import { createHash } from "node:crypto";
import { readFileSync, readdirSync, existsSync } from "node:fs";
import { join } from "node:path";

const args = process.argv.slice(2);
const opt = (name, def = undefined) => {
  const i = args.indexOf(`--${name}`);
  if (i === -1) return def;
  const v = args[i + 1];
  return v === undefined || v.startsWith("--") ? true : v;
};
const BASE = String(opt("url", "https://pop-os.tail08831d.ts.net")).replace(/\/$/, "");
const DURATION = Number(opt("duration", 60)); // seconds; 0 = forever
const AUDIT = Boolean(opt("audit", false));
const TOUCH = opt("touch", null);
const GIFTS_DIR = String(opt("gifts", process.cwd()));
const CHECKS = [];
for (let i = 0; i < args.length; i++) if (args[i] === "--check" && args[i + 1]) CHECKS.push(args[i + 1]);

const sha256 = (b) => createHash("sha256").update(b).digest();
const short = (s, n = 8) => (s ? String(s).slice(0, n) : "");
let TS = null; // when set, log with the event's own timestamp instead of now
const stamp = () => TS ?? new Date().toISOString().slice(11, 19);
const log = (...a) => console.log(`[${stamp()}]`, ...a);
const alert = (...a) => console.log(`[${stamp()}] [ALERT]`, ...a);

async function api(path) {
  const res = await fetch(BASE + path);
  const text = await res.text();
  try { return { status: res.status, body: JSON.parse(text) }; }
  catch { return { status: res.status, body: text }; }
}

// ---- gift registry: any sntl-gift-*.json lying around ----------------------
function loadGifts() {
  const out = [];
  if (!existsSync(GIFTS_DIR)) return out;
  for (const f of readdirSync(GIFTS_DIR)) {
    if (!/^sntl-gift-.*\.json$/.test(f)) continue;
    try {
      const j = JSON.parse(readFileSync(join(GIFTS_DIR, f), "utf8"));
      if (j.fingerprint && j.sntlId) out.push({ file: f, ...j });
    } catch { /* ignore malformed */ }
  }
  return out;
}
const gifts = loadGifts();

// ---- merkle verification (heuristic until the proof shape is confirmed) ---
function findHexPath(obj, rootHex) {
  // find the first array of >=1 64-hex strings that isn't the root itself
  let found = null;
  const walk = (v) => {
    if (found || v == null) return;
    if (Array.isArray(v)) {
      if (v.length >= 1 && v.every((x) => typeof x === "string" && /^[0-9a-fA-F]{64}$/.test(x)) &&
          !(v.length === 1 && v[0].toLowerCase() === String(rootHex).toLowerCase())) found = v;
      else v.forEach(walk);
    } else if (typeof v === "object") Object.values(v).forEach(walk);
  };
  walk(obj);
  return found;
}
function merkleVerify(leafHex, pathHex, rootHex) {
  let cur = Buffer.from(leafHex, "hex");
  for (const p of pathHex) {
    const sib = Buffer.from(p, "hex");
    const a = Buffer.concat([cur, sib]);
    const b = Buffer.concat([sib, cur]);
    cur = a.compare(b) <= 0 ? sha256(a) : sha256(b); // sorted-pair construction
  }
  return cur.toString("hex") === String(rootHex).toLowerCase();
}

// ---- event processing ------------------------------------------------------
const state = { lastSeq: 0, eraBoot: null, knocks: 0, alerts: 0, anchors: 0 };
const giftByFp8 = new Map(gifts.map((g) => [g.fingerprint.slice(0, 8), g]));

function checkLimit(ev) {
  const fp8 = ev.fp8;
  const claimed = ev.detail?.sntlId;
  const known = giftByFp8.get(fp8);
  if (!known || !claimed) return;
  if (claimed !== known.sntlId) {
    state.alerts++;
    alert(`identity drift: limit event says ${claimed} but stored record for ${fp8} says ${known.sntlId}`);
  }
}

async function checkAnchor(ev) {
  const { root, count, reason } = ev.detail || {};
  if (!root) return;
  state.anchors++;
  const q = TOUCH ? `?touch=${TOUCH}` : "";
  const p = await api(`/api/v2/proof/${root}${q}`);
  if (p.status !== 200 || !p.body || p.body.found === false) {
    state.alerts++;
    alert(`anchor ${short(root)} announced but /api/v2/proof says ${p.status}`);
    return;
  }
  const okRoot = p.body.root === root;
  const okCount = count === undefined || p.body.count === undefined || p.body.count === count;
  log(`anchor ${short(root)} count=${count ?? "?"} reason=${reason ?? "?"} proof=${okRoot && okCount ? "consistent" : "MISMATCH"}`);
  if (!(okRoot && okCount)) { state.alerts++; alert(`anchor mismatch: event=${short(root)}/${count} proof=${short(p.body.root)}/${p.body.count}`); }
  if (TOUCH) {
    const path = findHexPath(p.body, root);
    if (!path) {
      log(`  inclusion for ${short(TOUCH)}: not in this anchor (pending)`);
    } else {
      const ok = merkleVerify(TOUCH, path, root);
      if (!ok) state.alerts++;
      log(`  inclusion for ${short(TOUCH)}: ${ok ? "VERIFIED" : "did not verify"} (${path.length}-node path, sorted-pair sha256 heuristic)`);
    }
  }
}

async function processEvent(ev, replay = false) {
  TS = ev.ts ? String(ev.ts).slice(11, 19) : null; // replay with the event's own time
  if (typeof ev.seq === "number") {
    if (!replay && state.lastSeq && ev.seq > state.lastSeq + 1) {
      // A delta may include the triggering event. A cursor alone does not prove delivery.
      const timestamp = TS;
      const included = await backfill(state.lastSeq, ev.seq);
      TS = included ? null : timestamp;
      if (included) return;
    }
    state.lastSeq = Math.max(state.lastSeq, ev.seq);
  }
  switch (ev.type) {
    case "era": {
      const d = ev.detail || {};
      state.eraBoot = d.eraBoot ?? state.eraBoot;
      log(`era ${state.eraBoot} events=${d.events} knocks=${d.knocks} anchors=${d.anchors}`);
      break;
    }
    case "knock": {
      state.knocks++;
      log(`knock ${ev.method ?? "?"} ${ev.path} ${ev.status} cls=${ev.class ?? "-"} fp8=${ev.fp8 ?? "-"}`);
      break;
    }
    case "anchor": await checkAnchor(ev); break;
    case "limit": {
      log(`limit fp8=${ev.fp8} ${ev.detail?.reason ?? ""} sntlId=${short(ev.detail?.sntlId, 20)}`);
      checkLimit(ev);
      break;
    }
    case "mint": log(`mint fp8=${ev.fp8} via=${ev.detail?.via ?? "?"}`); break;
    case "verify": log(`verify fp8=${ev.fp8}`); break;
    default: log(`event ${ev.type}${ev.path ? " " + ev.path : ""}`);
  }
  TS = null;
}

async function backfill(since, triggerSeq) {
  const d = await api(`/api/v2/witness/delta?since=${since}`);
  let included = false;
  for (const ev of d.body?.events || []) {
    await processEvent(ev, true);
    if (ev.seq === triggerSeq) included = true;
  }
  if (d.body?.upTo) state.lastSeq = Math.max(state.lastSeq, d.body.upTo);
  return included;
}

// ---- audit mode ------------------------------------------------------------
async function audit() {
  const ids = new Set([
    ...gifts.map((g) => g.sntlId),
    ...gifts.map((g) => g.fingerprint),
    ...CHECKS,
  ]);
  if (!ids.size) { log("nothing to audit: no sntl-gift-*.json here and no --check given"); return; }
  for (const id of ids) {
    const r = await api(`/attestation/verify/${id}`);
    if (r.status !== 200 || !r.body?.exists) {
      state.alerts++;
      alert(`verify ${short(id, 24)}: ${r.status}`);
      continue;
    }
    const rec = r.body.record;
    const drift = rec.sntlId !== `SNTL-ID:${rec.fingerprint}`;
    const line = `${short(id, 24)} -> ${short(rec.sntlId, 24)} fp=${short(rec.fingerprint)} tier=${rec.tier}`;
    if (drift) { state.alerts++; alert(`${line}  (sntlId != fingerprint)`); }
    else log(line);
  }
}

// ---- main ------------------------------------------------------------------
async function follow() {
  const hb = await api("/api/v2/heartbeat");
  log(`heartbeat era=${hb.body?.eraBoot} seq=${hb.body?.seq} anchors=${hb.body?.anchors}`);
  state.lastSeq = hb.body?.seq ?? 0;
  state.eraBoot = hb.body?.eraBoot ?? null;
  if (state.lastSeq) await backfill(Math.max(0, state.lastSeq - 20));

  const deadline = DURATION > 0 ? Date.now() + DURATION * 1000 : Infinity;
  while (Date.now() < deadline) {
    const ac = new AbortController();
    const timer = Number.isFinite(deadline)
      ? setTimeout(() => ac.abort(), Math.max(1000, deadline - Date.now()))
      : undefined;
    try {
      const res = await fetch(`${BASE}/api/v2/stream`, { signal: ac.signal });
      const reader = res.body.getReader();
      const dec = new TextDecoder();
      let buf = "";
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        buf += dec.decode(value, { stream: true });
        let idx;
        while ((idx = buf.indexOf("\n\n")) !== -1) {
          const chunk = buf.slice(0, idx);
          buf = buf.slice(idx + 2);
          const lines = chunk.split("\n");
          const data = lines.filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trim()).join("\n");
          if (!data) continue; // keepalive
          try { await processEvent(JSON.parse(data)); } catch { /* ignore malformed */ }
        }
      }
    } catch (e) {
      if (Date.now() >= deadline) break;
      log(`stream error (${e.name === "AbortError" ? "deadline" : e.message}); reconnecting`);
      await new Promise((r) => setTimeout(r, 2000));
    } finally { clearTimeout(timer); }
  }
  log(`done: knocks=${state.knocks} anchors=${state.anchors} alerts=${state.alerts} lastSeq=${state.lastSeq}`);
  if (state.alerts) process.exitCode = 2;
}

if (AUDIT) {
  await audit();
  log(`audit done: alerts=${state.alerts}`);
  if (state.alerts) process.exitCode = 2;
} else {
  await follow();
}
