import test from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { mkdtemp, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";

const watcher = fileURLToPath(new URL("./watch.mjs", import.meta.url));
const knock = seq => ({ type: "knock", seq, method: "GET", path: "/event/" + seq, status: 200 });

async function run(mode) {
  const dir = await mkdtemp(join(tmpdir(), "sntl-test-"));
  const server = createServer((req, res) => {
    const json = (body, code = 200) => {
      res.writeHead(code, { "Content-Type": "application/json" });
      res.end(JSON.stringify(body));
    };
    if (req.url === "/attestation/verify/abc") {
      if (mode === "missing") return json({ exists: false }, 404);
      const sntlId = mode === "drift" ? "SNTL-ID:xyz" : "SNTL-ID:abc";
      return json({ exists: true, record: { sntlId, fingerprint: "abc", tier: "demo" } });
    }
    if (req.url === "/api/v2/heartbeat") return json({ seq: 0, eraBoot: "test", anchors: 0 });
    if (req.url === "/api/v2/witness/delta?since=1") {
      return json({ events: mode === "overlap" ? [knock(2), knock(3)] : [knock(2)], upTo: 3 });
    }
    if (req.url === "/api/v2/proof/" + "a".repeat(64)) return json({ found: false }, 404);
    if (req.url !== "/api/v2/stream") return json({}, 404);
    res.writeHead(200, { "Content-Type": "text/event-stream" });
    const send = event => res.write("data: " + JSON.stringify(event) + "\n\n");
    if (mode === "proof") {
      send({ type: "anchor", seq: 1, detail: { root: "a".repeat(64), count: 3 } });
    } else {
      send(knock(1));
      if (mode === "overlap" || mode === "gap") send(knock(3));
      if (mode === "continuous") {
        const timer = setTimeout(() => send(knock(2)), 300);
        res.on("close", () => clearTimeout(timer));
      }
    }
  });
  let child, timer;
  try {
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    const url = "http://127.0.0.1:" + server.address().port;
    const args = ["valid", "missing", "drift"].includes(mode)
      ? ["--audit", "--check", "abc"] : ["--duration", mode === "continuous" ? "0" : "1"];
    child = spawn(process.execPath, [watcher, "--url", url, "--gifts", dir, ...args], { cwd: dir });
    let log = "", stopped = false;
    child.stderr.on("data", data => { log += data; });
    child.stdout.on("data", data => {
      log += data;
      if (mode === "continuous" && log.includes("/event/2 ") && !stopped) {
        stopped = true;
        child.kill();
      }
    });
    timer = setTimeout(() => child.kill(), mode === "continuous" ? 2500 : 7000);
    const [code] = await once(child, "close");
    return { code, log, stopped };
  } finally {
    clearTimeout(timer);
    if (child && child.exitCode === null && !child.killed) child.kill();
    server.close();
    server.closeAllConnections();
    await rm(dir, { recursive: true, force: true });
  }
}

for (const [mode, status, expected] of [
  ["valid", 0, /audit done: alerts=0/],
  ["drift", 2, /sntlId != fingerprint/],
  ["missing", 2, /verify abc: 404/],
  ["proof", 2, /proof says 404/],
  ["stream", 0, /done: knocks=1 anchors=0 alerts=0 lastSeq=1/],
  ["overlap", 0, /done: knocks=3 anchors=0 alerts=0 lastSeq=3/],
  ["gap", 0, /done: knocks=3 anchors=0 alerts=0 lastSeq=3/],
]) {
  test(mode, async () => {
    const { code, log } = await run(mode);
    assert.equal(code, status, log);
    assert.match(log, expected);
    if (status === 2) {
      assert.match(log, /\[ALERT\]/);
      assert.match(log, /alerts=1/);
    }
    if (mode === "overlap" || mode === "gap") {
      assert.deepEqual(log.match(/\/event\/\d+/g), ["/event/1", "/event/2", "/event/3"]);
    }
  });
}

test("continuous mode receives a delayed event on one connection", async () => {
  const { log, stopped } = await run("continuous");
  assert.doesNotMatch(log, /TimeoutOverflowWarning|reconnecting/);
  assert.ok(stopped, log);
  assert.deepEqual(log.match(/\/event\/\d+/g), ["/event/1", "/event/2"]);
});
