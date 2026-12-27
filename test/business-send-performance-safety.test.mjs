// The send-path speed changes must not change what is accepted: remembered identity verifications,
// concurrent per-device encryption, and record sealing on a native provider.
import test from "node:test";
import assert from "node:assert/strict";
import * as X from "../dist/experimental/pqxdh.js";
import * as L from "../dist/business/live.js";
import * as A from "../dist/business/archive.js";
import { noblePqProvider, registerPqProvider } from "../dist/experimental/crypto-provider.js";

test("a remembered verification never covers a changed identity, signature or verifying key", async () => {
  const session = X.newDeviceIdentity("cust", "phone");
  const live = X.newDeviceIdentity("cust", "phone");
  const binding = await L.bindCustomerIdentity({ identity: X.publicIdentity(live), sessionIdentity: session });
  const sessionPublic = X.publicIdentity(session);
  assert.ok(L.verifyCustomerIdentity(binding, sessionPublic));
  assert.ok(L.verifyCustomerIdentity(structuredClone(binding), sessionPublic), "remembered");

  const other = X.publicIdentity(X.newDeviceIdentity("cust", "phone"));
  assert.equal(L.verifyCustomerIdentity(binding, other), null, "another session key");
  const swapped = { ...binding, identity: X.publicIdentity(X.newDeviceIdentity("cust", "phone")) };
  assert.equal(L.verifyCustomerIdentity(swapped, sessionPublic), null, "substituted identity");
  const tampered = { ...binding, identity: { ...binding.identity, ik: other.ik } };
  assert.equal(L.verifyCustomerIdentity(tampered, sessionPublic), null, "changed DH key");
  const forged = { ...binding, signature: { ...binding.signature, mlDsa: swapped.identity.binding.mlDsa } };
  assert.equal(L.verifyCustomerIdentity(forged, sessionPublic), null, "changed signature");

  const signingKeys = X.signingKeysOf(session);
  const terminal = X.publicIdentity(X.newDeviceIdentity("agent", "bterm:1"));
  const tb = L.bindTerminalIdentity({ organizationId: "org1", keyId: "bterm:1", identity: terminal, signingKeys });
  const roster = { ed25519_public_key: sessionPublic.ed25519_public_key, ml_dsa_public_key: sessionPublic.ml_dsa_public_key };
  assert.ok(L.verifyTerminalIdentity(tb, "org1", roster));
  assert.equal(L.verifyTerminalIdentity(tb, "org1", null), null, "no longer on the roster");
  assert.equal(L.verifyTerminalIdentity(tb, "org2", roster), null, "other organization");
  assert.equal(L.verifyTerminalIdentity(tb, "org1", { ed25519_public_key: other.ed25519_public_key, ml_dsa_public_key: other.ml_dsa_public_key }), null, "roster lists another key");
});

test("concurrent encryption keeps recipient order and reports each failure against its own device", async () => {
  const published = new Map();
  const make = async (userId, deviceId, claim) => {
    const self = X.newDeviceIdentity(userId, deviceId);
    const data = new Map();
    const session = L.createBusinessLive({
      self,
      store: { get: async (k) => data.get(k) ?? null, putMany: async (es) => { for (const [k, v] of es) data.set(k, v); }, withLock: (_n, run) => run() },
      claimBundle: claim,
      expectedIdentity: async (a) => published.get(a.deviceId)?.identity ?? null,
    });
    published.set(deviceId, await session.maintainPrekeys(0));
    return session;
  };
  const bundle = (p) => ({ v: X.PQXDH_PROTOCOL, identity: p.identity, capabilities: p.capabilities, spk: p.spk, pqspk: p.pqspk });
  let inFlight = 0;
  let peak = 0;
  const sender = await make("s", "s", async (a) => {
    peak = Math.max(peak, ++inFlight);
    await new Promise((r) => setTimeout(r, 15 - Number(a.deviceId.slice(1))));
    inFlight--;
    return a.deviceId === "d3" ? null : bundle(published.get(a.deviceId));
  });
  const others = [];
  for (let i = 0; i < 10; i++) others.push(await make(`u${i}`, `d${i}`, async () => null));
  const out = await sender.encrypt({ organizationId: "o", interactionId: "i", messageId: "m", senderType: "business", createdAt: "2026-12-26T00:00:00.000Z" }, { text: "hi" }, others.map((o) => o.address));
  assert.deepEqual(out.envelopes.map((e) => e.to.deviceId), ["d0", "d1", "d2", "d4", "d5", "d6", "d7", "d8", "d9"]);
  assert.deepEqual(out.failed, [{ to: others[3].address, code: "no_prekeys" }]);
  assert.ok(peak > 1 && peak <= 6, `claims in flight: ${peak}`);
});

test("a record sealed through a native provider opens like any other, and uses the provider", async () => {
  let generated = 0;
  await registerPqProvider({ ...noblePqProvider, name: "test-native", x25519Generate: () => { generated++; return noblePqProvider.x25519Generate(); } }, { proof: "kat" });
  const admin = X.newDeviceIdentity("admin", "bterm:a");
  const seeds = A.newKeySeeds();
  const target = A.createKeyStatement({ organizationId: "o", key: { kind: "department", id: "o", generation: 1 }, seeds, signer: { keyId: "bterm:a", signingKeys: X.signingKeysOf(admin) }, createdAt: "2026-12-26T00:00:00.000Z" });
  const sender = X.newDeviceIdentity("cust", "phone");
  const context = { organizationId: "o", interactionId: "i", messageId: "m", senderType: "consumer", senderId: "cust", senderKeyId: "phone", createdAt: "2026-12-26T00:00:00.000Z", sequence: 1, previousDigest: "" };
  const before = generated;
  const record = await A.sealRecordWithIdentity({ target, context, content: { text: "kept" }, self: sender });
  assert.equal(generated, before + 1, "the ephemeral key came from the provider");
  assert.deepEqual(A.openRecord({ record, seeds, senderPublicKeys: X.publicIdentity(sender), expected: context }), { text: "kept" });
  assert.throws(() => A.openRecord({ record, seeds: A.newKeySeeds(), senderPublicKeys: X.publicIdentity(sender), expected: context }));
});
