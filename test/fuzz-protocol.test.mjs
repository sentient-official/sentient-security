/*
 * Mutation fuzzing of everything that parses attacker-controlled input. For every mutated input:
 *   - it is rejected with an Error, or accepted with exactly the genuine result (the mutation changed nothing);
 *   - a rejection leaves the caller's state usable: the genuine message still works afterwards;
 *   - no single attempt takes long (a counter in a header must not buy unbounded work).
 * FUZZ_ITERATIONS (default 150 per target) and FUZZ_SEED (default 1) make a longer or a repeated run.
 */
import test from "node:test";
import assert from "node:assert/strict";

import * as R from "../build-experimental/experimental/ratchet.js";
import * as X from "../build-experimental/experimental/pqxdh.js";
import * as D from "../build-experimental/experimental/device-list.js";
import * as G from "../build-experimental/experimental/group-sender-keys.js";

const ITERATIONS = Number(process.env.FUZZ_ITERATIONS) || 150;
const SEED = Number(process.env.FUZZ_SEED) || 1;
const SLOW_MS = 5_000;

function prng(seed) {
  let s = seed >>> 0 || 1;
  return (n) => { s ^= s << 13; s >>>= 0; s ^= s >>> 17; s ^= s << 5; s >>>= 0; return s % n; };
}
const json = (v) => JSON.parse(JSON.stringify(v));
const JUNK = [null, "", "A", "AAAA", "!!!!", "x".repeat(70_000), 0, -1, 1, 255, 65_536, 2 ** 31, 2 ** 53, 1e308, 1.5, true, [], {}, [1, 2, 3], { a: 1 }, "__proto__", "constructor"];

function paths(value, prefix = [], out = []) {
  if (value && typeof value === "object") for (const key of Object.keys(value)) { out.push([...prefix, key]); paths(value[key], [...prefix, key], out); }
  return out;
}
/** One to three random changes to a JSON value. */
function mutate(original, rand) {
  const copy = json(original);
  for (let changes = 1 + rand(3); changes > 0; changes--) {
    const all = paths(copy);
    if (!all.length) break;
    const path = all[rand(all.length)];
    const parent = path.slice(0, -1).reduce((o, k) => o?.[k], copy);
    const key = path.at(-1);
    if (!parent || typeof parent !== "object") continue;
    const current = parent[key];
    const kind = rand(8);
    if (kind === 0) delete parent[key];
    else if (kind === 1) parent[key] = json(JUNK[rand(JUNK.length)]); // a fresh copy: a shared object could end up inside itself
    else if (kind === 2 && typeof current === "string" && current.length) { const i = rand(current.length); parent[key] = current.slice(0, i) + (current[i] === "A" ? "B" : "A") + current.slice(i + 1); }
    else if (kind === 3 && typeof current === "string") parent[key] = current.slice(0, rand(current.length + 1));
    else if (kind === 4 && typeof current === "number") parent[key] = current + [1, -1, 1000, 1_000_000, 4_000_000_000][rand(5)];
    else if (kind === 5) { const other = all[rand(all.length)]; parent[key] = json(other.reduce((o, k) => o?.[k], copy) ?? null); }
    else if (kind === 6 && Array.isArray(current)) parent[key] = [...current, ...current];
    else parent[`x${rand(9)}`] = json(JUNK[rand(JUNK.length)]);
  }
  return copy;
}

async function fuzz(name, genuine, attempt, expected) {
  const rand = prng(SEED * 7919 + name.length);
  let rejected = 0;
  for (let i = 0; i < ITERATIONS; i++) {
    const input = mutate(genuine, rand);
    const started = Date.now();
    let result, failed = null;
    try { result = await attempt(input); } catch (error) { failed = error; }
    const where = `${name} seed ${SEED} iteration ${i}: ${JSON.stringify(input).slice(0, 300)}`;
    assert.ok(Date.now() - started < SLOW_MS, `slow input, ${where}`);
    if (failed) { assert.ok(failed instanceof Error, `non-Error thrown, ${where}`); rejected++; }
    else assert.deepEqual(result, expected, `accepted a changed input with a different result, ${where}`);
  }
  assert.ok(rejected > ITERATIONS / 3, `${name}: only ${rejected} mutations were rejected; the fuzzer is not reaching the checks`);
}

function session() {
  const alice = X.newDeviceIdentity("user-alice", "dev-a1");
  const bob = X.newDeviceIdentity("user-bob", "dev-b1");
  const pre = X.generatePrekeys(bob, { oneTimeCount: 2, protocols: [X.PQXDH_PROTOCOL, R.RATCHET_PROTOCOL] });
  const bundle = pre.bundle(0);
  const init = X.initiate({ self: alice, bundle, expectedResponder: X.publicIdentity(bob), plaintext: "hello bob", pqEpochInterval: 1 });
  const resp = X.respond({ self: bob, store: pre.store, message: init.message, expectedInitiator: X.publicIdentity(alice), pqEpochInterval: 1 });
  return { alice, bob, pre, bundle, init, a: init.state, b: resp.state };
}

test("fuzz: ratchet messages", async () => {
  const c = session();
  // A few exchanges, so headers carry post-quantum epoch material too.
  let { a, b } = c;
  for (let i = 0; i < 4; i++) {
    let out = R.encrypt(b, `b${i}`); b = out.state; a = R.decrypt(a, out.message).state;
    out = R.encrypt(a, `a${i}`); a = out.state; b = R.decrypt(b, out.message).state;
  }
  const sent = R.encrypt(a, "the genuine message");
  const before = JSON.stringify(b);
  await fuzz("ratchet", sent.message, (m) => R.decrypt(b, m).plaintext, "the genuine message");
  assert.equal(JSON.stringify(b), before, "a rejected message changed the receiver's state");
  assert.equal(R.decrypt(b, sent.message).plaintext, "the genuine message");
});

test("fuzz: PQXDH first messages and prekey bundles", async () => {
  const c = session();
  const store = json(c.pre.store);
  await fuzz("pqxdh-respond", c.init.message, (m) => X.respond({ self: c.bob, store: json(store), message: m, expectedInitiator: X.publicIdentity(c.alice), pqEpochInterval: 1 }).plaintext, "hello bob");
  // A changed bundle may only be refused, or lead to a session the genuine responder can still open
  // (for example when an optional one-time prekey is dropped, which the protocol allows).
  await fuzz("pqxdh-initiate", c.bundle, (bundle) => {
    const init = X.initiate({ self: c.alice, bundle, expectedResponder: X.publicIdentity(c.bob), plaintext: "hi", pqEpochInterval: 1 });
    return X.respond({ self: c.bob, store: json(store), message: init.message, expectedInitiator: X.publicIdentity(c.alice), pqEpochInterval: 1 }).plaintext;
  }, "hi");
});

test("fuzz: group sender-key messages and hand-offs", async () => {
  const { own, distribution } = await G.newSenderChain({ groupId: "g1", epoch: 3, sender: { userId: "u1", deviceId: "d1" } });
  const chain = G.acceptDistribution(distribution, { userId: "u1", deviceId: "d1" }, { groupId: "g1", epoch: 3 });
  const sent = await G.encryptGroup(own, "group text");
  const before = JSON.stringify(chain);
  await fuzz("group-message", sent.message, async (m) => (await G.decryptGroup(chain, m)).plaintext, "group text");
  assert.equal(JSON.stringify(chain), before, "a rejected group message changed the chain");
  assert.equal((await G.decryptGroup(chain, sent.message)).plaintext, "group text");
  // A hand-off arrives over an authenticated session; a changed one must never open this sender's message as something else.
  await fuzz("group-distribution", distribution, async (d) => (await G.decryptGroup(G.acceptDistribution(d, { userId: "u1", deviceId: "d1" }, { groupId: "g1", epoch: 3 }), sent.message)).plaintext, "group text");
});

const signedPart = (s) => ({ v: s.v, userId: s.userId, version: s.version, issuedAt: s.issuedAt, expiresAt: s.expiresAt, signerDeviceId: s.signerDeviceId, ed: s.signature.ed25519, dsa: s.signature.mlDsa,
  devices: s.devices.map((d) => [d.userId, d.deviceId, d.ik, d.ed25519_public_key, d.ml_dsa_public_key]) });

test("fuzz: signed device lists", async () => {
  const one = X.newDeviceIdentity("u1", "d1");
  const two = X.newDeviceIdentity("u1", "d2");
  const pinned = D.signDeviceList({ signer: one, userId: "u1", version: 1, devices: [X.publicIdentity(one)] });
  const next = D.signDeviceList({ signer: one, userId: "u1", version: 2, devices: [X.publicIdentity(one), X.publicIdentity(two)] });
  const genuine = D.evaluateDeviceList(pinned, next).status;
  assert.equal(genuine, "changed");
  const rand = prng(SEED * 31);
  for (let i = 0; i < ITERATIONS; i++) {
    const input = mutate(next, rand);
    let verdict;
    try { verdict = D.evaluateDeviceList(pinned, input); } catch (error) { assert.ok(error instanceof Error); continue; }
    if (verdict.status === "changed") {
      // Every SIGNED value must be genuine. Extra unsigned fields are ignored (but do change deviceListDigest: a
      // server could use that to raise a false split-view warning; hardening it needs a library release).
      assert.deepEqual(signedPart(verdict.accepted), signedPart(next), `a changed list was accepted, seed ${SEED} iteration ${i}: ${JSON.stringify(input).slice(0, 300)}`);
    }
  }
});
