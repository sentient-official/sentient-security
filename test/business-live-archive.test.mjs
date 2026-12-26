// Live business messaging (ratcheted, per device) and the separately keyed organization archive.
import test from "node:test";
import assert from "node:assert/strict";
import * as X from "../dist/experimental/pqxdh.js";
import { createBusinessLive } from "../dist/business/live.js";
import * as L from "../dist/business/live.js";
import * as A from "../dist/business/archive.js";

// ---- live --------------------------------------------------------------------------------------
function memoryStore() {
  const data = new Map();
  const tails = new Map();
  return {
    data,
    failWrites: false,
    async get(key) { return data.has(key) ? data.get(key) : null; },
    async putMany(entries) {
      if (this.failWrites) throw new Error("disk");
      for (const [k, v] of entries) v === null ? data.delete(k) : data.set(k, v);
    },
    withLock(name, run) {
      const next = (tails.get(name) ?? Promise.resolve()).then(run, run);
      tails.set(name, next.catch(() => {}));
      return next;
    },
  };
}

function world() {
  const published = new Map();
  const trusted = new Map();
  const key = (a) => `${a.userId}:${a.deviceId}`;
  async function device(userId, deviceId, { publish = true } = {}) {
    const self = X.newDeviceIdentity(userId, deviceId);
    const store = memoryStore();
    const session = createBusinessLive({
      self,
      store,
      async claimBundle(address) {
        const p = published.get(key(address));
        if (!p) return null;
        const opk = p.opks.shift();
        const pqopk = p.pqopks.shift();
        return { v: X.PQXDH_PROTOCOL, identity: p.identity, capabilities: p.capabilities, spk: p.spk, pqspk: p.pqspk, ...(opk ? { opk, pqopk } : {}) };
      },
      expectedIdentity: async (address) => trusted.get(key(address)) ?? null,
    });
    if (publish) {
      const keys = await session.maintainPrekeys(0);
      published.set(key(session.address), keys);
      trusted.set(key(session.address), keys.identity);
    }
    return { self, store, session, address: session.address };
  }
  return { device, published, trusted, key };
}

let n = 0;
const context = (senderType = "consumer") => ({ organizationId: "org1", interactionId: "i1", messageId: `m${++n}`, senderType, createdAt: "2026-12-26T12:00:00.000Z" });

test("live: customer to two agents and back, per device, with replay and duplicate handling", async () => {
  const w = world();
  const customer = await w.device("cust", "phone");
  const t1 = await w.device("agent1", "term1");
  const t2 = await w.device("agent2", "term2");

  const c1 = context();
  const sent = await customer.session.encrypt(c1, { text: "hello" }, [t1.address, t2.address]);
  assert.equal(sent.envelopes.length, 2);
  assert.deepEqual(sent.failed, []);
  assert.deepEqual(await t1.session.decrypt(c1, sent.envelopes[0]), { text: "hello" });
  assert.deepEqual(await t2.session.decrypt(c1, sent.envelopes[1]), { text: "hello" });
  assert.deepEqual(await t1.session.decrypt(c1, sent.envelopes[0]), { text: "hello" }, "duplicate delivery returns the kept copy");
  await assert.rejects(t1.session.decrypt(context(), sent.envelopes[0]), "replay under another message id is refused");

  // Envelopes are not interchangeable between devices.
  await assert.rejects(t1.session.decrypt(c1, sent.envelopes[1]), { code: "wrong_recipient" });

  for (let turn = 0; turn < 30; turn++) {
    const c = context("business");
    const reply = await t1.session.encrypt(c, { text: `r${turn}` }, [customer.address]);
    assert.equal(reply.envelopes[0].kind, "ratchet");
    assert.deepEqual(await customer.session.decrypt(c, reply.envelopes[0]), { text: `r${turn}` });
    const d = context();
    const back = await customer.session.encrypt(d, { text: `q${turn}` }, [t1.address]);
    assert.deepEqual(await t1.session.decrypt(d, back.envelopes[0]), { text: `q${turn}` });
  }
});

test("live: forward secrecy and recovery after a state compromise", async () => {
  const w = world();
  const customer = await w.device("cust", "phone");
  const agent = await w.device("agent", "term");
  const exchange = async (from, to) => {
    const c = context(from === customer ? "consumer" : "business");
    const out = await from.session.encrypt(c, { text: c.messageId }, [to.address]);
    await to.session.decrypt(c, out.envelopes[0]);
    return { c, envelope: out.envelopes[0] };
  };
  const first = await exchange(customer, agent);
  await exchange(agent, customer);
  const second = await exchange(customer, agent);

  // An attacker copies everything the agent's device holds except the kept plaintext.
  const stolen = memoryStore();
  for (const [k, v] of agent.store.data) if (!k.startsWith("live-msg:")) stolen.data.set(k, v);
  const thief = createBusinessLive({ self: agent.self, store: stolen, claimBundle: async () => null, expectedIdentity: async (a) => w.trusted.get(w.key(a)) });
  await assert.rejects(thief.decrypt(first.c, first.envelope), "earlier initial message");
  await assert.rejects(thief.decrypt(second.c, second.envelope), "earlier ratchet message");

  // Both ratchets move on; the copied state is useless for later traffic (PCS).
  for (let i = 0; i < 70; i++) await exchange(i % 2 ? customer : agent, i % 2 ? agent : customer);
  const later = await exchange(customer, agent);
  await assert.rejects(thief.decrypt(later.c, later.envelope));
});

test("live: a substituted key, an unlisted device and a changed context are refused", async () => {
  const w = world();
  const customer = await w.device("cust", "phone");
  const agent = await w.device("agent", "term");
  const intruder = await w.device("agent", "term", { publish: false });

  // The server swaps in its own bundle for the agent's address.
  const real = w.published.get("agent:term");
  const fake = await intruder.session.maintainPrekeys(0);
  w.published.set("agent:term", fake);
  await assert.rejects(customer.session.encrypt(context(), { text: "x" }, [agent.address]), { code: "identity_mismatch" });
  w.published.set("agent:term", real);

  // A device the signed lists do not name receives nothing.
  const stranger = await w.device("stranger", "t9");
  w.trusted.delete("stranger:t9");
  const c = context();
  const out = await customer.session.encrypt(c, { text: "y" }, [agent.address, stranger.address]);
  assert.equal(out.envelopes.length, 1);
  assert.deepEqual(out.failed, [{ to: stranger.address, code: "untrusted_device" }]);

  // The server moves the message to another conversation or organization.
  await assert.rejects(agent.session.decrypt({ ...c, interactionId: "i2" }, out.envelopes[0]), { code: "binding" });
  assert.deepEqual(await agent.session.decrypt(c, out.envelopes[0]), { text: "y" }, "the failed attempt consumed nothing");
});

test("live: simultaneous starts converge, out-of-order delivery works, and a failed write loses nothing", async () => {
  const w = world();
  const a = await w.device("cust", "phone");
  const b = await w.device("agent", "term");
  const ca = context();
  const cb = context("business");
  const fromA = await a.session.encrypt(ca, "a", [b.address]);
  const fromB = await b.session.encrypt(cb, "b", [a.address]);
  assert.equal(await b.session.decrypt(ca, fromA.envelopes[0]), "a");
  assert.equal(await a.session.decrypt(cb, fromB.envelopes[0]), "b");
  for (let i = 0; i < 6; i++) {
    const [s, r] = i % 2 ? [a, b] : [b, a];
    const c = context();
    assert.equal(await r.session.decrypt(c, (await s.session.encrypt(c, `t${i}`, [r.address])).envelopes[0]), `t${i}`);
  }
  const queued = [];
  for (let i = 0; i < 5; i++) {
    const c = context();
    queued.push([c, (await a.session.encrypt(c, `o${i}`, [b.address])).envelopes[0], `o${i}`]);
  }
  for (const [c, envelope, text] of queued.reverse()) assert.equal(await b.session.decrypt(c, envelope), text);

  const c = context();
  const out = await a.session.encrypt(c, "kept", [b.address]);
  b.store.failWrites = true;
  await assert.rejects(b.session.decrypt(c, out.envelopes[0]), /disk/);
  b.store.failWrites = false;
  assert.equal(await b.session.decrypt(c, out.envelopes[0]), "kept");
});

// ---- archive -----------------------------------------------------------------------------------
const ORG = "org1";
function terminalSigner(id) {
  const identity = X.newDeviceIdentity(id, id);
  const pub = X.publicIdentity(identity);
  return { keyId: id, signingKeys: X.signingKeysOf(identity), pub: { ed25519_public_key: pub.ed25519_public_key, ml_dsa_public_key: pub.ml_dsa_public_key } };
}

function organization() {
  const admin = terminalSigner("admin-term");
  const agent = terminalSigner("agent-term");
  const listed = new Map([[admin.keyId, admin.pub], [agent.keyId, agent.pub]]);
  const signers = (id) => listed.get(id) ?? null;
  const at = "2026-12-26T12:00:00.000Z";
  const make = (kind, id, seeds = A.newKeySeeds(), generation = 1, signer = admin) => ({
    seeds,
    statement: A.createKeyStatement({ organizationId: ORG, key: { kind, id, generation }, seeds, signer, createdAt: at }),
  });
  const grant = (key, holder, by = admin) => A.sealGrant({ seeds: key.seeds, key: key.statement, holder: holder.statement, granter: by, createdAt: at });
  const open = (g, key, holder) => A.openGrant({ grant: g, key: key.statement, holder: holder.statement.key, holderSeeds: holder.seeds, signers });
  return { admin, agent, signers, make, grant, open, listed };
}

const record = (o, target, sequence, previousDigest, text, sender = o.agent) =>
  A.sealRecord({
    target: target.statement,
    context: { organizationId: ORG, interactionId: "i1", messageId: `m${sequence}`, senderType: "business", senderId: "u", senderKeyId: sender.keyId, createdAt: "2026-12-26T12:00:00.000Z", sequence, previousDigest },
    content: { text },
    signingKeys: sender.signingKeys,
  });

test("archive: a new computer reads history from codes alone, through principal, department and conversation keys", () => {
  const o = organization();
  const code = A.newArchiveCode();
  const ref = { kind: "principal", id: "employee-7", generation: 1 };
  const principal = o.make("principal", "employee-7", A.seedsFromCodes([code], ORG, ref));
  const department = o.make("department", "support");
  const conversation = o.make("conversation", "i1");
  const toEmployee = o.grant(department, principal);
  const toDepartment = o.grant(conversation, department, o.agent);
  const stored = record(o, conversation, 1, "", "history");

  // Everything else is gone: only the typed code and what the server stores.
  const fresh = A.seedsFromCodes([code.toLowerCase().replace(/-/g, " ")], ORG, ref);
  const departmentSeeds = o.open(toEmployee, department, { statement: principal.statement, seeds: fresh });
  const conversationSeeds = o.open(toDepartment, conversation, { statement: department.statement, seeds: departmentSeeds });
  assert.deepEqual(A.openRecord({ record: stored, seeds: conversationSeeds, senderPublicKeys: o.agent.pub, expected: { organizationId: ORG, interactionId: "i1", messageId: "m1" } }), { text: "history" });
});

test("archive: no grant, no access; outsiders and the server cannot substitute keys or grants", () => {
  const o = organization();
  const sales = o.make("principal", "sales-person");
  const support = o.make("department", "support");
  const salesDept = o.make("department", "sales");
  const conversation = o.make("conversation", "i1");
  const grant = o.grant(conversation, support);
  const stored = record(o, conversation, 1, "", "secret");

  assert.throws(() => o.open(grant, conversation, salesDept), { code: "grant_binding" });
  assert.throws(() => o.open(grant, conversation, { statement: support.statement, seeds: sales.seeds }));
  assert.throws(() => A.openRecord({ record: stored, seeds: support.seeds, senderPublicKeys: o.agent.pub, expected: {} }), "a department key is not the conversation key");

  // A key or grant signed by someone the roster does not list is refused.
  const server = terminalSigner("server");
  const forged = o.make("conversation", "i1", A.newKeySeeds(), 2, server);
  assert.throws(() => A.verifyKeyStatement(forged.statement, { organizationId: ORG, signers: o.signers }), { code: "statement_signer" });
  const impersonated = { ...forged.statement, signerKeyId: "admin-term" };
  assert.throws(() => A.verifyKeyStatement(impersonated, { organizationId: ORG, signers: o.signers }), { code: "statement_signature" });
  assert.throws(() => o.open(o.grant(conversation, support, server), conversation, support), { code: "grant_signer" });

  // Rollback and equivocation against the pinned statement.
  const second = o.make("conversation", "i1", A.newKeySeeds(), 2);
  assert.throws(() => A.verifyKeyStatement(conversation.statement, { organizationId: ORG, signers: o.signers, pinned: second.statement }), { code: "statement_rollback" });
  const other = o.make("conversation", "i1", A.newKeySeeds(), 2);
  assert.throws(() => A.verifyKeyStatement(other.statement, { organizationId: ORG, signers: o.signers, pinned: second.statement }), { code: "statement_equivocation" });
  assert.throws(() => A.verifyKeyStatement(second.statement, { organizationId: "org2", signers: o.signers }), { code: "statement_organization" });

  // A grant cannot carry seeds that are not the signed key's.
  assert.throws(() => A.sealGrant({ seeds: A.newKeySeeds(), key: conversation.statement, holder: support.statement, granter: o.admin, createdAt: "x" }), { code: "grant_key_mismatch" });
});

test("archive: rotation bounds exposure, records are isolated, tampering and gaps are detected", () => {
  const o = organization();
  const first = o.make("conversation", "i1");
  const second = o.make("conversation", "i1", A.newKeySeeds(), 2);
  const r1 = record(o, first, 1, "", "one");
  const r2 = record(o, second, 2, A.recordDigest(r1), "two");
  const r3 = record(o, second, 3, A.recordDigest(r2), "three");
  const open = (r, seeds, expected = {}) => A.openRecord({ record: r, seeds, senderPublicKeys: o.agent.pub, expected });

  assert.throws(() => open(r1, second.seeds), "a later key does not open earlier records");
  assert.throws(() => open(r2, first.seeds), "a removed holder of the old key cannot read after rotation");
  assert.throws(() => open({ ...r2, ciphertext: r3.ciphertext }, second.seeds), { code: "record_signature" });
  assert.throws(() => open(r2, second.seeds, { interactionId: "i2" }), { code: "record_binding" });
  assert.throws(() => A.openRecord({ record: r2, seeds: second.seeds, senderPublicKeys: o.admin.pub, expected: {} }), { code: "record_signature" });

  assert.deepEqual(A.checkArchiveChains([r3, r1, r2]), []);
  assert.deepEqual(A.checkArchiveChains([r1, r3]), [{ senderKeyId: "agent-term", sequence: 3, problem: "gap" }]);
  assert.deepEqual(A.checkArchiveChains([r1, r1]).map((p) => p.problem), ["duplicate"]);
  assert.equal(A.needsNewGeneration(first.statement, "2027-01-26T12:00:00.000Z"), true);
  assert.equal(A.needsNewGeneration(first.statement, "2026-12-27T12:00:00.000Z"), false);
});

test("archive: codes detect typing mistakes and dual-control recovery needs every custodian", () => {
  const a = A.newArchiveCode();
  const b = A.newArchiveCode();
  assert.match(a, /^([0-9A-HJKMNP-TV-Z]{4}-){8}[0-9A-HJKMNP-TV-Z]{4}$/);
  const wrong = (a[0] === "7" ? "8" : "7") + a.slice(1);
  assert.throws(() => A.normalizeArchiveCode(wrong), { code: "code" });
  assert.throws(() => A.normalizeArchiveCode(a.slice(0, 20)), { code: "code" });
  const ref = { kind: "recovery", id: ORG, generation: 1 };
  const both = A.seedsFromCodes([a, b], ORG, ref);
  assert.notDeepEqual(A.seedsFromCodes([a], ORG, ref), both);
  assert.notDeepEqual(A.seedsFromCodes([b, a], ORG, ref), both);
  assert.notDeepEqual(A.seedsFromCodes([a, b], "org2", ref), both);
  assert.throws(() => A.seedsFromCodes([a], ORG, { kind: "department", id: "d", generation: 1 }), { code: "code_use" });
});

test("live: only the roster's signing key can vouch for a Terminal's live identity", async () => {
  const { bindTerminalIdentity, verifyTerminalIdentity } = await import("../dist/business/live.js");
  const o = organization();
  const identity = X.publicIdentity(X.newDeviceIdentity("agent", "agent-term"));
  const binding = bindTerminalIdentity({ organizationId: ORG, keyId: "agent-term", identity, signingKeys: o.agent.signingKeys });
  assert.deepEqual(verifyTerminalIdentity(binding, ORG, o.agent.pub), identity);
  assert.equal(verifyTerminalIdentity(binding, ORG, o.admin.pub), null);
  assert.equal(verifyTerminalIdentity(binding, "org2", o.agent.pub), null);
  assert.equal(verifyTerminalIdentity(binding, ORG, null), null);
  const swapped = X.publicIdentity(X.newDeviceIdentity("agent", "agent-term"));
  assert.equal(verifyTerminalIdentity({ ...binding, identity: swapped }, ORG, o.agent.pub), null);
});

test("a customer session identity vouches for the business identity and history can be signed by it", async () => {
  const session = X.newDeviceIdentity("customer", "phone");
  const live = X.newDeviceIdentity("customer", "phone");
  const livePublic = X.publicIdentity(live);
  const binding = await L.bindCustomerIdentity({ identity: livePublic, sessionIdentity: session });
  assert.deepEqual(L.verifyCustomerIdentity(binding, X.publicIdentity(session)), livePublic);
  const other = X.newDeviceIdentity("customer", "phone");
  assert.equal(L.verifyCustomerIdentity(binding, X.publicIdentity(other)), null, "another session identity");
  assert.equal(L.verifyCustomerIdentity({ ...binding, identity: X.publicIdentity(other) }, X.publicIdentity(session)), null, "substituted identity");
  await assert.rejects(L.bindCustomerIdentity({ identity: X.publicIdentity(X.newDeviceIdentity("customer", "tablet")), sessionIdentity: session }), /binding_device/);

  const signer = X.newDeviceIdentity("admin", "bterm:a");
  const signerPublic = X.publicIdentity(signer);
  const seeds = A.newKeySeeds();
  const target = A.createKeyStatement({ organizationId: "org", key: { kind: "department", id: "org", generation: 1 }, seeds, signer: { keyId: "bterm:a", signingKeys: X.signingKeysOf(signer) }, createdAt: new Date().toISOString() });
  assert.ok(A.verifyKeyStatement(target, { organizationId: "org", signers: () => signerPublic }));
  const context = { organizationId: "org", interactionId: "i", messageId: "m", senderType: "consumer", senderId: "customer", senderKeyId: "phone", createdAt: new Date().toISOString(), sequence: 1, previousDigest: "" };
  const record = await A.sealRecordWithIdentity({ target, context, content: { text: "from the phone" }, self: live });
  assert.deepEqual(A.openRecord({ record, seeds, senderPublicKeys: X.publicIdentity(live), expected: { messageId: "m" } }), { text: "from the phone" });
});

test("live: a reinstalled device (same address, new identity) gets a new session, not the old one", async () => {
  const w = world();
  const terminal = await w.device("agent1", "term1");
  const first = await w.device("cust", "phone");
  const a = context("business");
  const one = await terminal.session.encrypt(a, { text: "one" }, [first.address]);
  await first.session.decrypt(a, one.envelopes[0]);
  const b = context();
  await terminal.session.decrypt(b, (await first.session.encrypt(b, { text: "back" }, [terminal.address])).envelopes[0]);

  const again = await w.device("cust", "phone");
  const c = context("business");
  const two = await terminal.session.encrypt(c, { text: "two" }, [again.address]);
  assert.equal(two.envelopes[0].kind, "initial");
  assert.deepEqual(await again.session.decrypt(c, two.envelopes[0]), { text: "two" });
});
