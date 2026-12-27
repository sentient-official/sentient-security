/*
 * Live business messaging (sentient-business-live-v1).
 *
 * Every business message is sent device-to-device over its own PQXDH session and Triple Ratchet
 * (Double Ratchet plus sparse ML-KEM-768), the same protocols as personal chats:
 *   - forward secrecy: message keys are used once and deleted;
 *   - post-compromise security: both the X25519 and the ML-KEM ratchets move on;
 *   - no long-lived key opens an earlier live message.
 * The recipient list (the customer's devices and the organization's authorized Terminal devices) is
 * decided by the caller from signed sources (device list, organization roster). The identity expected
 * for each address also comes from those sources, never from the server's prekey bundle alone.
 *
 * Retained history is a separate matter and a separate key hierarchy: see ./archive.ts. Nothing here
 * can open an archive record and nothing in the archive can open a live message.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import * as X from "../experimental/pqxdh.js";
import * as R from "../experimental/ratchet.js";
import { canonicalize, signHybrid, verifyHybrid } from "./core.js";

export const BUSINESS_LIVE_VERSION = "sentient-business-live-v1" as const;
/** Sessions kept per peer device, newest first (both sides may start one at the same moment). */
export const MAX_SESSIONS_PER_PEER = 3;
export const ONE_TIME_PREKEY_TARGET = 20;
export const ONE_TIME_PREKEY_LOW_WATER = 5;

export class BusinessLiveError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message || code);
    this.name = "BusinessLiveError";
    this.code = code;
  }
}

export type Address = { userId: string; deviceId: string };

export type LiveContext = {
  organizationId: string;
  interactionId: string;
  messageId: string;
  senderType: "consumer" | "business";
  createdAt: string;
};

export type LiveEnvelope = {
  v: typeof BUSINESS_LIVE_VERSION;
  from: Address;
  to: Address;
  kind: "initial" | "ratchet";
  body: unknown;
};

/**
 * Persistence supplied by the application. `putMany` must be atomic (all or nothing) and durable
 * before it resolves. `withLock` must exclude every other holder of the same name, across tabs in a
 * browser. Values hold secrets and message plaintext: the application stores them encrypted.
 */
export type LiveStore = {
  get(key: string): Promise<string | null>;
  putMany(entries: [string, string | null][]): Promise<void>;
  withLock<T>(name: string, run: () => Promise<T>): Promise<T>;
};

export type LiveDependencies = {
  self: X.DeviceIdentitySecrets;
  store: LiveStore;
  /** Claims a prekey bundle for one device (a one-time prekey is consumed server side). */
  claimBundle(address: Address): Promise<X.PrekeyBundle | null>;
  /** The identity this address must have, from the signed device list or organization roster. Null refuses it. */
  expectedIdentity(address: Address): Promise<X.PublicIdentity | null>;
  now?: () => Date;
};

export type PublishablePrekeys = {
  identity: X.PublicIdentity;
  capabilities: X.PrekeyBundle["capabilities"];
  spk: X.SignedPrekey;
  pqspk: X.SignedPrekey;
  opks: X.SignedPrekey[];
  pqopks: X.SignedPrekey[];
};

/*
 * A Terminal's live (PQXDH) identity is vouched for by the signing key the organization roster already
 * lists for that Terminal, so the roster decides which live identities are genuine.
 */
const IDENTITY_BINDING_CONTEXT = `${BUSINESS_LIVE_VERSION}/terminal-identity`;
export type TerminalIdentityBinding = { organizationId: string; keyId: string; identity: X.PublicIdentity; signature: { ed25519: string; mlDsa: string } };

export function bindTerminalIdentity(params: { organizationId: string; keyId: string; identity: X.PublicIdentity; signingKeys: unknown }): TerminalIdentityBinding {
  const fields = { organizationId: params.organizationId, keyId: params.keyId, identity: params.identity };
  return { ...fields, signature: signHybrid(IDENTITY_BINDING_CONTEXT, fields, params.signingKeys) };
}

/** `rosterKeys`: the signing public keys the verified roster lists for `binding.keyId`, or null. */
export function verifyTerminalIdentity(binding: TerminalIdentityBinding, organizationId: string, rosterKeys: { ed25519_public_key: string; ml_dsa_public_key: string } | null): X.PublicIdentity | null {
  if (!binding || !rosterKeys || binding.organizationId !== organizationId || binding.identity?.deviceId !== binding.keyId) return null;
  const { signature, ...fields } = binding;
  if (!signature) return null;
  const keys = [rosterKeys.ed25519_public_key, rosterKeys.ml_dsa_public_key];
  const ok = verifiedOnce([IDENTITY_BINDING_CONTEXT, binding, keys], () => verifyHybrid(IDENTITY_BINDING_CONTEXT, fields, signature, rosterKeys).both && X.verifyPublicIdentity(binding.identity));
  return ok ? binding.identity : null;
}

/*
 * A customer device's live identity is separate from its session identity (its own ratchets and prekeys) and is
 * vouched for by it, so whatever verifies the session identity (signed device list, key log, pins) covers it.
 */
const CUSTOMER_BINDING_CONTEXT = `${BUSINESS_LIVE_VERSION}/customer-identity`;
export type CustomerIdentityBinding = { identity: X.PublicIdentity; signature: { ed25519: string; mlDsa: string } };

export async function bindCustomerIdentity(params: { identity: X.PublicIdentity; sessionIdentity: X.DeviceIdentitySecrets }): Promise<CustomerIdentityBinding> {
  const { identity, sessionIdentity } = params;
  if (identity.userId !== sessionIdentity.userId || identity.deviceId !== sessionIdentity.deviceId) throw new BusinessLiveError("binding_device");
  return { identity, signature: await X.signHybridWithIdentityAsync(CUSTOMER_BINDING_CONTEXT, { identity }, sessionIdentity) };
}

/** `session` must already be verified (signed device list or pin). Returns the vouched live identity, or null. */
export function verifyCustomerIdentity(binding: CustomerIdentityBinding | null | undefined, session: X.PublicIdentity | null): X.PublicIdentity | null {
  if (!binding?.identity || !binding.signature || !session) return null;
  if (binding.identity.userId !== session.userId || binding.identity.deviceId !== session.deviceId) return null;
  const keys = [session.ed25519_public_key, session.ml_dsa_public_key];
  const ok = verifiedOnce([CUSTOMER_BINDING_CONTEXT, binding, keys], () => verifyHybrid(CUSTOMER_BINDING_CONTEXT, { identity: binding.identity }, binding.signature, session).both && X.verifyPublicIdentity(binding.identity));
  return ok ? binding.identity : null;
}

/*
 * A business send verifies the identity of every recipient device, and each identity carries two hybrid
 * signatures. Verification is a pure function of public bytes, so a POSITIVE result is remembered under
 * the hash of exactly those bytes (binding and verifying keys): any change to either is verified afresh,
 * and whether an identity is still listed is decided by the caller from current signed sources as before.
 * Nothing secret is stored and failures are never remembered.
 */
const VERIFIED_LIMIT = 256;
const verified = new Set<string>();
function verifiedOnce(parts: unknown, check: () => boolean): boolean {
  const key = bytesToHex(sha256(utf8ToBytes(canonicalize(parts))));
  if (verified.has(key)) return true;
  if (!check()) return false;
  verified.add(key);
  if (verified.size > VERIFIED_LIMIT) verified.delete(verified.values().next().value as string);
  return true;
}
/** Recipient devices encrypted for at the same time (bounds concurrent key claims against the server). */
const ENCRYPT_CONCURRENCY = 6;

const addressKey = (a: Address) => `${a.userId}:${a.deviceId}`;
const sessionKey = (a: Address) => `live-session:${addressKey(a)}`;
const contentKey = (context: LiveContext, from: Address) => `live-msg:${context.interactionId}:${context.messageId}:${addressKey(from)}`;
const PREKEYS = "live-prekeys";

const isAddress = (a: unknown): a is Address => !!a && typeof (a as Address).userId === "string" && typeof (a as Address).deviceId === "string";

export function createBusinessLive(deps: LiveDependencies) {
  const { self, store } = deps;
  const me: Address = { userId: self.userId, deviceId: self.deviceId };
  const now = () => (deps.now ? deps.now() : new Date());
  const json = async <T>(key: string): Promise<T | null> => {
    const value = await store.get(key);
    return value ? (JSON.parse(value) as T) : null;
  };
  // Sessions belong to the peer identity they were made with: a reinstalled device (new identity) starts afresh,
  // and a session with an identity that is no longer the expected one is never used again.
  const sessionsOf = async (peer: Address, identity: X.PublicIdentity): Promise<R.RatchetState[]> => {
    const saved = await json<{ ik: string; states: R.RatchetState[] }>(sessionKey(peer));
    return saved?.ik === identity.ik ? saved.states : [];
  };
  const saveSessions = (peer: Address, identity: X.PublicIdentity, states: R.RatchetState[]): [string, string] => [sessionKey(peer), JSON.stringify({ ik: identity.ik, states: states.slice(0, MAX_SESSIONS_PER_PEER) })];

  async function expected(address: Address): Promise<X.PublicIdentity> {
    const identity = await deps.expectedIdentity(address);
    if (!identity || identity.userId !== address.userId || identity.deviceId !== address.deviceId) {
      throw new BusinessLiveError("untrusted_device", "This device is not on the signed list for this conversation.");
    }
    return identity;
  }

  /**
   * Creates or maintains this device's prekeys and returns what to publish. Private halves are
   * persisted before this resolves, so publishing can never outrun them.
   */
  async function maintainPrekeys(serverOneTimeCount: number): Promise<PublishablePrekeys> {
    return store.withLock(PREKEYS, async () => {
      let saved = await json<{ store: X.PrekeyStore; spkAt: string }>(PREKEYS);
      const at = now();
      if (!saved) {
        const generated = await X.generatePrekeysAsync(self, { oneTimeCount: 0 });
        saved = { store: generated.store, spkAt: at.toISOString() };
      } else if (at.getTime() - Date.parse(saved.spkAt) >= X.SIGNED_PREKEY_ROTATION_MS) {
        saved = { store: (await X.rotateSignedPrekeysAsync(self, saved.store, { now: at })).store, spkAt: at.toISOString() };
      }
      let opks: X.SignedPrekey[] = [];
      let pqopks: X.SignedPrekey[] = [];
      if (serverOneTimeCount < ONE_TIME_PREKEY_LOW_WATER) {
        const added = await X.addOneTimePrekeysAsync(self, saved.store, ONE_TIME_PREKEY_TARGET - serverOneTimeCount);
        saved = { ...saved, store: added.store };
        opks = added.opks;
        pqopks = added.pqopks;
      }
      await store.putMany([[PREKEYS, JSON.stringify(saved)]]);
      const [identity, capabilities, signed] = await Promise.all([X.publicIdentityAsync(self), X.signCapabilitiesAsync(self), X.publicSignedPrekeysAsync(self, saved.store)]);
      return { identity, capabilities, spk: signed.spk, pqspk: signed.pqspk, opks, pqopks };
    });
  }

  /**
   * One envelope per recipient device. State is persisted before the envelopes are returned. A device
   * that cannot be reached safely is reported in `failed`; it is never sent a weaker format.
   * `plaintextRecord` is stored as this device's own copy of the message (local history).
   */
  async function encrypt(context: LiveContext, content: unknown, recipients: Address[]): Promise<{ envelopes: LiveEnvelope[]; failed: { to: Address; code: string }[] }> {
    const envelopes: LiveEnvelope[] = [];
    const failed: { to: Address; code: string }[] = [];
    const unique = new Map(recipients.filter((r) => addressKey(r) !== addressKey(me)).map((r) => [addressKey(r), r]));
    // Devices are independent (one lock and one session record each), so they are encrypted for
    // concurrently; results are collected by position to keep the order of the recipient list.
    const targets = [...unique.values()];
    const results: ({ envelope: LiveEnvelope } | { code: string })[] = new Array(targets.length);
    let next = 0;
    const one = async (to: Address, index: number) => {
      try {
        await store.withLock(sessionKey(to), async () => {
          const identity = await expected(to);
          const inner = canonicalize({ v: BUSINESS_LIVE_VERSION, context, from: me, to, content });
          const states = await sessionsOf(to, identity);
          const active = states[0];
          if (active) {
            const out = await R.encryptAsync(active, inner);
            await store.putMany([saveSessions(to, identity, [out.state, ...states.slice(1)])]);
            results[index] = { envelope: { v: BUSINESS_LIVE_VERSION, from: me, to, kind: "ratchet", body: out.message } };
            return;
          }
          const bundle = await deps.claimBundle(to);
          if (!bundle) throw new BusinessLiveError("no_prekeys", "This device has not published encryption keys yet.");
          const out = await X.initiateAsync({ self, bundle, expectedResponder: identity, plaintext: inner });
          await store.putMany([saveSessions(to, identity, [out.state])]);
          results[index] = { envelope: { v: BUSINESS_LIVE_VERSION, from: me, to, kind: "initial", body: out.message } };
        });
      } catch (error) {
        results[index] = { code: String((error as { code?: string })?.code || "error") };
      }
    };
    const worker = async () => {
      while (next < targets.length) {
        const index = next++;
        await one(targets[index]!, index);
      }
    };
    await Promise.all(Array.from({ length: Math.min(ENCRYPT_CONCURRENCY, targets.length) }, worker));
    results.forEach((result, index) => {
      if ("envelope" in result) envelopes.push(result.envelope);
      else failed.push({ to: targets[index]!, code: result.code });
    });
    if (unique.size && !envelopes.length) throw new BusinessLiveError(failed[0]?.code || "no_recipients", "The message could not be encrypted for any device.");
    await store.putMany([[contentKey(context, me), JSON.stringify(content)]]);
    return { envelopes, failed };
  }

  function openInner(plaintext: string, context: LiveContext, from: Address): unknown {
    const inner = JSON.parse(plaintext);
    if (
      inner?.v !== BUSINESS_LIVE_VERSION ||
      canonicalize(inner.context) !== canonicalize(context) ||
      canonicalize(inner.from) !== canonicalize(from) ||
      canonicalize(inner.to) !== canonicalize(me)
    ) {
      throw new BusinessLiveError("binding", "The message was encrypted for a different conversation, sender or device.");
    }
    return inner.content;
  }

  /** The locally kept copy of a message this device already sent or opened. */
  async function localContent(context: LiveContext, from: Address): Promise<unknown | null> {
    return json(contentKey(context, from));
  }

  /**
   * Opens one envelope. Ratchet state and the plaintext copy are committed together, so a crash never
   * consumes a key without keeping the message. A duplicate delivery returns the kept copy.
   */
  async function decrypt(context: LiveContext, envelope: LiveEnvelope): Promise<unknown> {
    if (envelope?.v !== BUSINESS_LIVE_VERSION || !isAddress(envelope.from) || !isAddress(envelope.to)) throw new BusinessLiveError("envelope");
    if (addressKey(envelope.to) !== addressKey(me)) throw new BusinessLiveError("wrong_recipient");
    const from = envelope.from;
    return store.withLock(sessionKey(from), async () => {
      const kept = await store.get(contentKey(context, from));
      if (kept !== null) return JSON.parse(kept);
      const identity = await expected(from);
      const states = await sessionsOf(from, identity);
      if (envelope.kind === "initial") {
        return store.withLock(PREKEYS, async () => {
          const saved = await json<{ store: X.PrekeyStore; spkAt: string }>(PREKEYS);
          if (!saved) throw new BusinessLiveError("no_prekeys");
          const out = await X.respondAsync({ self, store: saved.store, message: envelope.body as X.InitialMessage, expectedInitiator: identity, now: now() });
          const content = openInner(out.plaintext, context, from);
          await store.putMany([
            saveSessions(from, identity, [out.state, ...states]),
            [PREKEYS, JSON.stringify({ ...saved, store: out.store })],
            [contentKey(context, from), JSON.stringify(content)],
          ]);
          return content;
        });
      }
      if (envelope.kind !== "ratchet") throw new BusinessLiveError("envelope");
      let failure: unknown = new BusinessLiveError("no_session", "No session with this device.");
      for (let i = 0; i < states.length; i++) {
        let out: { state: R.AnyRatchetState; plaintext: string };
        try {
          out = await R.decryptAsync(states[i]!, envelope.body as R.RatchetMessage);
        } catch (error) {
          failure = error;
          continue;
        }
        const content = openInner(out.plaintext, context, from);
        await store.putMany([
          saveSessions(from, identity, [out.state as R.RatchetState, ...states.filter((_, j) => j !== i)]),
          [contentKey(context, from), JSON.stringify(content)],
        ]);
        return content;
      }
      throw failure;
    });
  }

  /** Deletes every session with a device (revocation, removal from the roster or device list). */
  async function forgetDevice(address: Address): Promise<void> {
    await store.withLock(sessionKey(address), () => store.putMany([[sessionKey(address), null]]));
  }

  return { maintainPrekeys, encrypt, decrypt, localContent, forgetDevice, address: me };
}
