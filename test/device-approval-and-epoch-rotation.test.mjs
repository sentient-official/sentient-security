// 0.16.0: new devices are signed only after approval, and business keys rotate by age.
import test from "node:test";
import assert from "node:assert/strict";
import * as X from "@sentient-official/security/session/pqxdh";
import * as D from "@sentient-official/security/session/device-list";
import * as B from "@sentient-official/security/business";
import * as K from "@sentient-official/security/business/conversation-keys";

const phone = X.newDeviceIdentity("u-1", "phone");
const tablet = X.newDeviceIdentity("u-1", "tablet");
const rogue = X.newDeviceIdentity("u-1", "rogue");
const stranger = X.newDeviceIdentity("u-2", "other");
const pub = X.publicIdentity;
const ids = (list) => list.map((d) => d.deviceId);

test("an unapproved device is pending, not signed", () => {
  const trusted = D.signDeviceList({ signer: phone, userId: "u-1", version: 1, devices: [pub(phone)] });
  const plan = D.planOwnDeviceList({ trusted, self: pub(phone), registered: [pub(phone), pub(rogue), pub(stranger)] });
  assert.deepEqual(ids(plan.devices), ["phone"]);
  assert.deepEqual(ids(plan.pending), ["rogue"]);
});

test("with no list at all, other registered devices still wait for approval", () => {
  const plan = D.planOwnDeviceList({ trusted: null, self: pub(phone), registered: [pub(tablet)] });
  assert.deepEqual(ids(plan.devices), ["phone"]);
  assert.deepEqual(ids(plan.pending), ["tablet"]);
});

test("approval admits exactly the approved identity", () => {
  const trusted = D.signDeviceList({ signer: phone, userId: "u-1", version: 1, devices: [pub(phone)] });
  const impostor = pub(X.newDeviceIdentity("u-1", "tablet"));
  const plan = D.planOwnDeviceList({ trusted, self: pub(phone), registered: [impostor], approved: [pub(tablet)] });
  assert.deepEqual(ids(plan.devices), ["phone"]);
  const ok = D.planOwnDeviceList({ trusted, self: pub(phone), registered: [pub(tablet)], approved: [pub(tablet)] });
  assert.deepEqual(ids(ok.devices), ["phone", "tablet"]);
});

test("removal by the server is applied, and a trusted device stays trusted", () => {
  const trusted = D.signDeviceList({ signer: phone, userId: "u-1", version: 1, devices: [pub(phone), pub(tablet)] });
  assert.deepEqual(ids(D.planOwnDeviceList({ trusted, self: pub(phone), registered: [pub(tablet)] }).devices), ["phone", "tablet"]);
  assert.deepEqual(D.planOwnDeviceList({ trusted, self: pub(phone), registered: [] }).removed, ["tablet"]);
});

test("approval code is stable, 30 digits, and differs per identity", () => {
  assert.match(D.deviceApprovalCode(pub(tablet)), /^(\d{5} ){5}\d{5}$/);
  assert.equal(D.deviceApprovalCode(pub(tablet)), D.deviceApprovalCode(pub(tablet)));
  assert.notEqual(D.deviceApprovalCode(pub(tablet)), D.deviceApprovalCode(pub(rogue)));
});

// --- business conversation keys ---------------------------------------------

function world({ ageMs, createFails = false, inAudience = true }) {
  const seeds = B.newDeviceSeeds();
  const kem = B.kemKeysFromSeeds(seeds);
  const signingKeys = B.signingKeysFromSeeds(seeds);
  const scope = { interactionId: "i-1", organizationId: "o-1", epoch: 1 };
  const key = B.newConversationKey();
  const recipient = { kind: "terminal_device", keyId: "t-1", x25519PublicKey: B.toB64(kem.x25519PublicKey), mlKemPublicKey: B.toB64(kem.mlKemPublicKey) };
  const createdAt = new Date(Date.now() - ageMs).toISOString();
  const wrap = B.wrapConversationKey({ conversationKey: key, ...scope, recipient, wrapper: { kind: "terminal_device", keyId: "t-1", signingKeys }, createdAt });
  const state = {
    interaction_id: "i-1", organization_id: "o-1", current_epoch: 1, rotation_required: false,
    epochs: [{ epoch: 1, key_commitment: B.conversationKeyCommitment(key, scope), created_at: createdAt }],
    wrap_index: [{ epoch: 1, recipient_kind: "terminal_device", recipient_key_id: "t-1" }],
    my_wraps: [{ epoch: 1, wrap }],
    required_recipients: [{ kind: "terminal_device", key_id: "t-1", x25519_public_key: recipient.x25519PublicKey, ml_kem_public_key: recipient.mlKemPublicKey }],
    signing_keys: [{ kind: "terminal_device", key_id: "t-1", ed25519_public_key: B.toB64(signingKeys.ed25519PublicKey), ml_dsa_public_key: B.toB64(signingKeys.mlDsaPublicKey) }],
    self: { in_audience: inAudience },
  };
  const created = [];
  const local = { recipientKind: "terminal_device", recipientKeyId: "t-1", recipientPrivate: kem, wrapperKind: "terminal_device", wrapperKeyId: "t-1", signingKeys };
  const api = {
    load: async () => state,
    addWraps: async () => {},
    createEpoch: async (args) => { if (createFails) throw new Error("network"); created.push(args); },
  };
  return { state, local, api, created };
}

const run = (w) => K.syncConversationKeys({ state: w.state, local: w.local, api: w.api, forSend: true });

test("a fresh key is reused", async () => {
  const w = world({ ageMs: 60_000 });
  const out = await run(w);
  assert.equal(out.sendEpoch, 1, JSON.stringify(out.failures));
  assert.equal(w.created.length, 0);
});

test("an old key is replaced before sending", async () => {
  const w = world({ ageMs: K.EPOCH_MAX_AGE_MS + 1000 });
  const out = await run(w);
  assert.equal(out.sendEpoch, 2);
  assert.equal(w.created.length, 1);
});

test("a failed scheduled rotation does not block delivery", async () => {
  const out = await run(world({ ageMs: K.EPOCH_MAX_AGE_MS + 1000, createFails: true }));
  assert.equal(out.sendEpoch, 1);
});

test("someone outside the audience does not attempt a scheduled rotation", async () => {
  const w = world({ ageMs: K.EPOCH_MAX_AGE_MS + 1000, inAudience: false });
  const out = await run(w);
  assert.equal(out.sendEpoch, 1);
  assert.equal(w.created.length, 0);
});
