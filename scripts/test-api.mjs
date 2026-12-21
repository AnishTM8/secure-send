import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync } from "node:fs";
import path from "node:path";

const PORT = Number(process.env.TEST_PORT ?? "3457");
const BASE = `http://127.0.0.1:${PORT}`;
const PBKDF2_ITERATIONS = 210_000;

if (!existsSync(path.join(process.cwd(), ".next", "BUILD_ID"))) {
  console.error("Missing production build (.next/BUILD_ID). Run `npm run build` first.");
  process.exit(1);
}

function b64urlEncode(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

function b64urlDecode(str) {
  return new Uint8Array(Buffer.from(str, "base64url"));
}

async function deriveWrappingKey(passphrase, saltBytes, usages) {
  const keyMaterial = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(passphrase),
    "PBKDF2",
    false,
    ["deriveKey"],
  );
  return crypto.subtle.deriveKey(
    { name: "PBKDF2", salt: saltBytes, iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    keyMaterial,
    { name: "AES-GCM", length: 256 },
    false,
    usages,
  );
}

async function encryptLocal(plaintext, passphrase) {
  const contentKey = await crypto.subtle.generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(plaintext);
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, contentKey, encoded);
  const rawKey = await crypto.subtle.exportKey("raw", contentKey);

  if (passphrase) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const wrapIv = crypto.getRandomValues(new Uint8Array(12));
    const wrappingKey = await deriveWrappingKey(passphrase, salt, ["encrypt"]);
    const wrapped = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: wrapIv },
      wrappingKey,
      rawKey,
    );
    const combined = new Uint8Array(60);
    combined.set(wrapIv, 0);
    combined.set(new Uint8Array(wrapped), 12);
    return {
      ciphertext: b64urlEncode(new Uint8Array(ct)),
      iv: b64urlEncode(iv),
      key: b64urlEncode(combined),
      hasPassphrase: true,
      kdfSalt: b64urlEncode(salt),
    };
  }

  return {
    ciphertext: b64urlEncode(new Uint8Array(ct)),
    iv: b64urlEncode(iv),
    key: b64urlEncode(new Uint8Array(rawKey)),
    hasPassphrase: false,
  };
}

async function decryptLocal(ciphertext, iv, keyFragment, opts) {
  let rawKeyBytes;
  if (opts?.kdfSalt) {
    const saltBytes = b64urlDecode(opts.kdfSalt);
    const combined = b64urlDecode(keyFragment);
    const wrapIv = combined.slice(0, 12);
    const wrappedKeyBytes = combined.slice(12);
    const wrappingKey = await deriveWrappingKey(opts.passphrase, saltBytes, ["decrypt"]);
    const unwrapped = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: wrapIv },
      wrappingKey,
      wrappedKeyBytes,
    );
    rawKeyBytes = new Uint8Array(unwrapped);
  } else {
    rawKeyBytes = b64urlDecode(keyFragment);
  }

  const key = await crypto.subtle.importKey(
    "raw",
    rawKeyBytes,
    { name: "AES-GCM", length: 256 },
    false,
    ["decrypt"],
  );
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64urlDecode(iv) },
    key,
    b64urlDecode(ciphertext),
  );
  return new TextDecoder().decode(pt);
}

async function waitForServer() {
  for (let i = 0; i < 60; i += 1) {
    try {
      const res = await fetch(`${BASE}/`);
      if (res.status === 200) return;
    } catch {}
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Server did not start on ${BASE} in time`);
}

function pass(label) {
  console.log(`  PASS  ${label}`);
}

const server = spawn(
  process.execPath,
  ["node_modules/next/dist/bin/next", "start", "-H", "127.0.0.1", "-p", String(PORT)],
  { stdio: ["ignore", "pipe", "pipe"] },
);

let serverStderr = "";
server.stderr.on("data", (chunk) => {
  serverStderr += chunk.toString();
});

try {
  await waitForServer();
  console.log(`Running API & security smoke tests against ${BASE}...`);

  // 1. Security headers on home page
  const home = await fetch(`${BASE}/`);
  assert.equal(home.status, 200);
  assert.equal(home.headers.get("referrer-policy"), "no-referrer");
  assert.equal(home.headers.get("x-frame-options"), "DENY");
  assert.equal(home.headers.get("x-content-type-options"), "nosniff");
  assert.ok(home.headers.get("content-security-policy")?.includes("connect-src 'self'"));
  pass("Security headers present on / (Referrer-Policy, X-Frame-Options, nosniff, CSP)");

  // 2. Reject unexpected fields and invalid payloads with 400
  const invalidPayloads = [
    ["unexpected field: key", { ciphertext: "abcd", iv: "AAAAAAAAAAAAAAAA", ttl: "1h", key: "leak" }],
    ["unexpected field: passphrase", { ciphertext: "abcd", iv: "AAAAAAAAAAAAAAAA", ttl: "1h", passphrase: "secret" }],
    ["unexpected field: plaintext", { ciphertext: "abcd", iv: "AAAAAAAAAAAAAAAA", ttl: "1h", plaintext: "hello" }],
    ["missing kdfSalt when hasPassphrase=true", { ciphertext: "abcd", iv: "AAAAAAAAAAAAAAAA", ttl: "1h", hasPassphrase: true }],
    ["invalid kdfSalt length", { ciphertext: "abcd", iv: "AAAAAAAAAAAAAAAA", ttl: "1h", hasPassphrase: true, kdfSalt: "short" }],
    ["kdfSalt supplied when hasPassphrase=false", { ciphertext: "abcd", iv: "AAAAAAAAAAAAAAAA", ttl: "1h", hasPassphrase: false, kdfSalt: "AAAAAAAAAAAAAAAAAAAAAA" }],
    ["non-boolean hasPassphrase", { ciphertext: "abcd", iv: "AAAAAAAAAAAAAAAA", ttl: "1h", hasPassphrase: "true" }],
    ["non-boolean burnAfterReading", { ciphertext: "abcd", iv: "AAAAAAAAAAAAAAAA", ttl: "1h", burnAfterReading: "false" }],
    ["invalid ttl", { ciphertext: "abcd", iv: "AAAAAAAAAAAAAAAA", ttl: "99d" }],
  ];
  for (const [label, body] of invalidPayloads) {
    const res = await fetch(`${BASE}/api/secrets`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });
    assert.equal(res.status, 400, `Expected 400 for ${label}, got ${res.status}`);
    assert.ok(res.headers.get("cache-control")?.includes("no-store"));
    assert.equal(res.headers.get("referrer-policy"), "no-referrer");
  }
  pass("POST /api/secrets rejects unexpected fields (key, passphrase, plaintext) & bad inputs with 400");

  // 3. burnAfterReading: true returns [200, 404, 404, 404, 404] on 5 concurrent reveals
  const burnPlaintext = "atomic-burn-secret-payload 🔐";
  const encBurn = await encryptLocal(burnPlaintext);
  const createBurn = await fetch(`${BASE}/api/secrets`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      ciphertext: encBurn.ciphertext,
      iv: encBurn.iv,
      ttl: "10m",
      burnAfterReading: true,
    }),
  });
  assert.equal(createBurn.status, 201);
  assert.ok(createBurn.headers.get("cache-control")?.includes("no-store"));
  assert.equal(createBurn.headers.get("x-robots-tag"), "noindex, nofollow, noarchive");
  const burnCreated = await createBurn.json();
  assert.match(burnCreated.id, /^[A-Za-z0-9_-]{22}$/);
  assert.equal(burnCreated.burnAfterReading, true);

  // Bot-safe GET /s/[id] and GET /reveal must not burn
  const viewerBurn = await fetch(`${BASE}/s/${burnCreated.id}`);
  assert.equal(viewerBurn.status, 200);
  assert.ok(viewerBurn.headers.get("cache-control")?.includes("no-store"));
  assert.equal(viewerBurn.headers.get("referrer-policy"), "no-referrer");
  assert.equal(viewerBurn.headers.get("x-robots-tag"), "noindex, nofollow, noarchive");
  assert.ok((await viewerBurn.text()).includes("Reveal Secret"));

  const getReveal = await fetch(`${BASE}/api/secrets/${burnCreated.id}/reveal`);
  assert.equal(getReveal.status, 405);
  assert.equal(getReveal.headers.get("allow"), "POST");

  const raceResponses = await Promise.all(
    Array.from({ length: 5 }, async () => {
      const r = await fetch(`${BASE}/api/secrets/${burnCreated.id}/reveal`, { method: "POST" });
      assert.ok(r.headers.get("cache-control")?.includes("no-store"));
      return { status: r.status, body: await r.json() };
    }),
  );
  const raceStatuses = raceResponses.map((x) => x.status).sort((a, b) => a - b);
  assert.deepEqual(raceStatuses, [200, 404, 404, 404, 404]);
  const winner = raceResponses.find((x) => x.status === 200).body;
  assert.equal(await decryptLocal(winner.ciphertext, winner.iv, encBurn.key), burnPlaintext);
  pass("burnAfterReading: true returns [200, 404, 404, 404, 404] across 5 concurrent reveals");

  // 4. burnAfterReading: false returns 200 on multiple sequential reveals
  const keepPlaintext = "multi-view-secret ✨ line2";
  const encKeep = await encryptLocal(keepPlaintext);
  const createKeep = await fetch(`${BASE}/api/secrets`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      ciphertext: encKeep.ciphertext,
      iv: encKeep.iv,
      ttl: "24h",
      burnAfterReading: false,
    }),
  });
  assert.equal(createKeep.status, 201);
  const keepCreated = await createKeep.json();
  assert.equal(keepCreated.burnAfterReading, false);

  for (let i = 0; i < 3; i += 1) {
    const r = await fetch(`${BASE}/api/secrets/${keepCreated.id}/reveal`, { method: "POST" });
    assert.equal(r.status, 200);
    assert.ok(r.headers.get("cache-control")?.includes("no-store"));
    const body = await r.json();
    assert.equal(body.burnAfterReading, false);
    assert.ok(body.expiresAt);
    assert.equal(await decryptLocal(body.ciphertext, body.iv, encKeep.key), keepPlaintext);
  }
  pass("burnAfterReading: false returns 200 on multiple sequential reveals and decrypts cleanly");

  // 5. hasPassphrase: true with kdfSalt stores and returns cleanly without exposing secret material
  const passPlaintext = "two-channel-api-secret 🛡️";
  const rightPass = "correct-horse-battery-staple";
  const wrongPass = "wrong-passphrase";
  const encPass = await encryptLocal(passPlaintext, rightPass);
  assert.equal(encPass.key.length, 80);
  assert.equal(encPass.kdfSalt.length, 22);

  const createPass = await fetch(`${BASE}/api/secrets`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      ciphertext: encPass.ciphertext,
      iv: encPass.iv,
      ttl: "1h",
      burnAfterReading: true,
      hasPassphrase: true,
      kdfSalt: encPass.kdfSalt,
    }),
  });
  assert.equal(createPass.status, 201);
  assert.ok(createPass.headers.get("cache-control")?.includes("no-store"));
  const passCreatedText = await createPass.text();
  assert.ok(!passCreatedText.includes(passPlaintext));
  assert.ok(!passCreatedText.includes(rightPass));
  assert.ok(!passCreatedText.includes(encPass.key));
  const passCreated = JSON.parse(passCreatedText);
  assert.equal(passCreated.hasPassphrase, true);

  const revealPass = await fetch(`${BASE}/api/secrets/${passCreated.id}/reveal`, { method: "POST" });
  assert.equal(revealPass.status, 200);
  assert.ok(revealPass.headers.get("cache-control")?.includes("no-store"));
  const revealPassText = await revealPass.text();
  assert.ok(!revealPassText.includes(passPlaintext));
  assert.ok(!revealPassText.includes(rightPass));
  assert.ok(!revealPassText.includes(encPass.key));
  const passPayload = JSON.parse(revealPassText);
  assert.equal(passPayload.hasPassphrase, true);
  assert.equal(passPayload.kdfSalt, encPass.kdfSalt);
  assert.equal(passPayload.burnAfterReading, true);

  const revealPassSecond = await fetch(`${BASE}/api/secrets/${passCreated.id}/reveal`, { method: "POST" });
  assert.equal(revealPassSecond.status, 404);

  await assert.rejects(() =>
    decryptLocal(passPayload.ciphertext, passPayload.iv, encPass.key, {
      passphrase: wrongPass,
      kdfSalt: passPayload.kdfSalt,
    }),
  );
  const decrypted = await decryptLocal(passPayload.ciphertext, passPayload.iv, encPass.key, {
    passphrase: rightPass,
    kdfSalt: passPayload.kdfSalt,
  });
  assert.equal(decrypted, passPlaintext);
  pass("hasPassphrase: true + kdfSalt stores & reveals without leaking plaintext, passphrase, or key");

  console.log("\nAll API & security smoke tests passed.");
} finally {
  server.kill("SIGTERM");
  if (serverStderr && !serverStderr.includes("using in-memory fallback Map")) {
    console.error("Server stderr:", serverStderr.trim());
  }
}
