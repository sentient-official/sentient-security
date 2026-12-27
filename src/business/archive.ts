/*
 * Organization history archive (sentient-business-archive-v1).
 *
 * A separately keyed, end-to-end encrypted record of business conversations, so an authorized
 * employee can read history when no colleague's device is online. It is NOT part of the live
 * protocol (./live.ts) and does NOT have its forward secrecy: whoever obtains a private key listed
 * in a record's grant chain can read that record for as long as the record exists.
 *
 * Keys (all X25519 + ML-KEM-768, both needed to break):
 *   principal     one employee, derived from a high-entropy code only that person holds;
 *   recovery      the organization's break-glass key, derived from one or more custodians' codes;
 *   department    one per department and generation; its private seeds are granted to principals;
 *   conversation  one per conversation and generation; granted to departments and/or principals.
 * Each record has its own random key, sealed to one conversation (or department) public key.
 * Public keys are only used when a statement signed by an organization Terminal verifies; the caller
 * decides which signers are authorized (the organization's signed roster), so the server cannot
 * introduce a key. Private seeds travel only inside grants sealed by someone who already holds them.
 *
 * Access control is cryptographic: without a grant there is no key. Revocation means a new
 * generation that the removed person is not granted, plus server-side refusal to serve old records;
 * it cannot erase what an authorized device already read or copied.
 */
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { xchacha20poly1305 } from "@noble/ciphers/chacha.js";
import { bytesToHex, concatBytes, randomBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { base64 } from "@scure/base";
import { signHybridWithIdentityAsync, type DeviceIdentitySecrets } from "../experimental/pqxdh.js";
import { pqProvider } from "../experimental/crypto-provider.js";
import { hybridOpen, hybridSeal, hybridSealAsync, type SealedBox } from "../kem/index.js";
import { canonicalBytes, canonicalize, kemKeysFromSeeds, signHybrid, verifyHybrid } from "./core.js";

export const BUSINESS_ARCHIVE_VERSION = "sentient-business-archive-v1" as const;
const STATEMENT_CONTEXT = `${BUSINESS_ARCHIVE_VERSION}/key-statement`;
const GRANT_CONTEXT = `${BUSINESS_ARCHIVE_VERSION}/grant`;
const RECORD_CONTEXT = `${BUSINESS_ARCHIVE_VERSION}/record`;
/** A conversation key is replaced after this long, so one key covers a bounded span of history. */
export const ARCHIVE_CONVERSATION_KEY_MAX_AGE_MS = 30 * 24 * 60 * 60 * 1000;

export class BusinessArchiveError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message || code);
    this.name = "BusinessArchiveError";
    this.code = code;
  }
}
const fail = (code: string, message?: string) => new BusinessArchiveError(code, message);

export type ArchiveKeyKind = "principal" | "recovery" | "department" | "conversation";
export type KeyRef = { kind: ArchiveKeyKind; id: string; generation: number };
export type KeySeeds = { x25519Seed: Uint8Array; mlKemSeed: Uint8Array };
export type HybridSignature = { ed25519: string; mlDsa: string };
export type SigningKeys = { ed25519PrivateKey: Uint8Array | string; mlDsaSecretKey: Uint8Array | string };
export type SignerPublicKeys = { ed25519_public_key: string; ml_dsa_public_key: string };
/** Public keys of the Terminal signing key id, or null when it is not authorized by the organization. */
export type SignerLookup = (signerKeyId: string) => SignerPublicKeys | null;

export type KeyStatement = {
  v: typeof BUSINESS_ARCHIVE_VERSION;
  organizationId: string;
  key: KeyRef;
  x25519PublicKey: string;
  mlKemPublicKey: string;
  createdAt: string;
  signerKeyId: string;
  signature: HybridSignature;
};

export type Grant = {
  box: SealedBox;
  signature: HybridSignature;
};

export type RecordContext = {
  organizationId: string;
  interactionId: string;
  messageId: string;
  senderType: "consumer" | "business";
  senderId: string;
  senderKeyId: string;
  createdAt: string;
  /** Position in this sender's chain for this conversation, from 1. */
  sequence: number;
  /** recordDigest of this sender's previous record in this conversation ("" for the first). */
  previousDigest: string;
};

export type ArchiveRecord = {
  header: RecordContext & { v: typeof BUSINESS_ARCHIVE_VERSION; key: KeyRef };
  nonce: string;
  ciphertext: string;
  keyBox: SealedBox;
  signature: HybridSignature;
};

const b64 = (bytes: Uint8Array) => base64.encode(bytes);
const sameRef = (a: KeyRef, b: KeyRef) => a?.kind === b?.kind && a.id === b.id && a.generation === b.generation;

export function newKeySeeds(): KeySeeds {
  return { x25519Seed: randomBytes(32), mlKemSeed: randomBytes(64) };
}

export function keysFromSeeds(seeds: KeySeeds) {
  return kemKeysFromSeeds(seeds) as { x25519PrivateKey: Uint8Array; x25519PublicKey: Uint8Array; mlKemSecretKey: Uint8Array; mlKemPublicKey: Uint8Array };
}

// ---- Codes: how a person holds a principal or recovery key with no other device involved ------
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_BYTES = 20; // 160 bits: far beyond offline guessing, so no password-stretching is relied on.

function toBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}
const checksum = (body: string) => toBase32(sha256(utf8ToBytes(`${BUSINESS_ARCHIVE_VERSION}/code:${body}`)).slice(0, 5)).slice(0, 4);

/** A new code to show once to its holder: 32 characters of secret plus 4 of checksum, in groups of four. */
export function newArchiveCode(): string {
  const body = toBase32(randomBytes(CODE_BYTES));
  return (body + checksum(body)).match(/.{4}/g)!.join("-");
}

export function normalizeArchiveCode(code: string): string {
  const clean = String(code || "").toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  const body = clean.slice(0, 32);
  if (clean.length !== 36 || [...clean].some((c) => !ALPHABET.includes(c)) || checksum(body) !== clean.slice(32)) {
    throw fail("code", "That code is not complete or has a typing mistake.");
  }
  return body;
}

/**
 * The key seeds behind a code (or several custodians' codes, all of which are then required, in the
 * same order). Bound to the organization and key id, so one code never opens two organizations.
 */
export function seedsFromCodes(codes: string[], organizationId: string, key: KeyRef): KeySeeds {
  if (!codes.length || (key.kind !== "principal" && key.kind !== "recovery")) throw fail("code_use");
  const ikm = utf8ToBytes(codes.map(normalizeArchiveCode).join("|"));
  const out = hkdf(sha256, ikm, utf8ToBytes(`${BUSINESS_ARCHIVE_VERSION}/principal`), canonicalBytes({ organizationId, key }), 96);
  return { x25519Seed: out.slice(0, 32), mlKemSeed: out.slice(32) };
}

// ---- Signed public keys ------------------------------------------------------------------------
export function createKeyStatement(params: { organizationId: string; key: KeyRef; seeds: KeySeeds; signer: { keyId: string; signingKeys: SigningKeys }; createdAt: string }): KeyStatement {
  const keys = keysFromSeeds(params.seeds);
  const unsigned = {
    v: BUSINESS_ARCHIVE_VERSION,
    organizationId: params.organizationId,
    key: params.key,
    x25519PublicKey: b64(keys.x25519PublicKey),
    mlKemPublicKey: b64(keys.mlKemPublicKey),
    createdAt: params.createdAt,
    signerKeyId: params.signer.keyId,
  };
  return { ...unsigned, signature: signHybrid(STATEMENT_CONTEXT, unsigned, params.signer.signingKeys) };
}

/**
 * Verifies a public key before anything is sealed to it. `pinned` is the newest statement this device
 * accepted for the same key id: an older generation, or a different key for the same generation, is
 * refused (server rollback or substitution).
 */
export function verifyKeyStatement(statement: KeyStatement, options: { organizationId: string; signers: SignerLookup; expected?: Partial<KeyRef>; pinned?: KeyStatement | null }): KeyStatement {
  if (!statement || statement.v !== BUSINESS_ARCHIVE_VERSION || !statement.key) throw fail("statement_version");
  if (statement.organizationId !== options.organizationId) throw fail("statement_organization");
  for (const [field, value] of Object.entries(options.expected ?? {})) {
    if ((statement.key as Record<string, unknown>)[field] !== value) throw fail("statement_key");
  }
  const signer = options.signers(statement.signerKeyId);
  if (!signer) throw fail("statement_signer", "This archive key was not signed by an authorized Terminal.");
  const { signature, ...unsigned } = statement;
  if (!signature || !verifyHybrid(STATEMENT_CONTEXT, unsigned, signature, signer).both) throw fail("statement_signature");
  const pinned = options.pinned;
  if (pinned && pinned.key.kind === statement.key.kind && pinned.key.id === statement.key.id) {
    if (statement.key.generation < pinned.key.generation) throw fail("statement_rollback", "An older archive key was offered.");
    if (statement.key.generation === pinned.key.generation && (statement.x25519PublicKey !== pinned.x25519PublicKey || statement.mlKemPublicKey !== pinned.mlKemPublicKey)) {
      throw fail("statement_equivocation", "A different archive key was offered for the same version.");
    }
  }
  return statement;
}

export function needsNewGeneration(statement: KeyStatement, nowIso: string, maxAgeMs = ARCHIVE_CONVERSATION_KEY_MAX_AGE_MS): boolean {
  return Date.parse(nowIso) - Date.parse(statement.createdAt) >= maxAgeMs;
}

// ---- Grants: handing a private key to another key ------------------------------------------------
/** Seals `seeds` (the private half of `key`) to `holder`. Both statements must already be verified. */
export function sealGrant(params: { seeds: KeySeeds; key: KeyStatement; holder: KeyStatement; granter: { keyId: string; signingKeys: SigningKeys }; createdAt: string }): Grant {
  if (params.key.organizationId !== params.holder.organizationId) throw fail("grant_organization");
  const derived = keysFromSeeds(params.seeds);
  if (b64(derived.x25519PublicKey) !== params.key.x25519PublicKey || b64(derived.mlKemPublicKey) !== params.key.mlKemPublicKey) throw fail("grant_key_mismatch");
  const header = {
    v: BUSINESS_ARCHIVE_VERSION,
    organizationId: params.key.organizationId,
    key: params.key.key,
    holder: params.holder.key,
    createdAt: params.createdAt,
    granterKeyId: params.granter.keyId,
  };
  const plaintext = concatBytes(params.seeds.x25519Seed, params.seeds.mlKemSeed);
  const box = hybridSeal({ plaintext, recipient: params.holder, header, kdfInfo: GRANT_CONTEXT, rand: randomBytes });
  plaintext.fill(0);
  return { box, signature: signHybrid(GRANT_CONTEXT, box, params.granter.signingKeys) };
}

/** Opens a grant addressed to `holder` and checks the seeds really are the signed key's private half. */
export function openGrant(params: { grant: Grant; key: KeyStatement; holder: KeyRef; holderSeeds: KeySeeds; signers: SignerLookup }): KeySeeds {
  const box = params.grant?.box;
  if (!box || box.v !== BUSINESS_ARCHIVE_VERSION) throw fail("grant_version");
  if (box.organizationId !== params.key.organizationId || !sameRef(box.key as KeyRef, params.key.key) || !sameRef(box.holder as KeyRef, params.holder)) throw fail("grant_binding");
  const signer = params.signers(String(box.granterKeyId));
  if (!signer) throw fail("grant_signer", "This access grant was not made by an authorized Terminal.");
  if (!verifyHybrid(GRANT_CONTEXT, box, params.grant.signature, signer).both) throw fail("grant_signature");
  const plaintext = hybridOpen({ box, recipientPrivate: keysFromSeeds(params.holderSeeds), kdfInfo: GRANT_CONTEXT, fail });
  if (plaintext.length !== 96) throw fail("grant_length");
  const seeds = { x25519Seed: plaintext.slice(0, 32), mlKemSeed: plaintext.slice(32) };
  plaintext.fill(0);
  const derived = keysFromSeeds(seeds);
  if (b64(derived.x25519PublicKey) !== params.key.x25519PublicKey || b64(derived.mlKemPublicKey) !== params.key.mlKemPublicKey) throw fail("grant_key_mismatch");
  return seeds;
}

// ---- Records -------------------------------------------------------------------------------------
/** Writing needs only public keys and the sender's signing key, so it never waits for another device. */
export function sealRecord(params: { target: KeyStatement; context: RecordContext; content: unknown; signingKeys: SigningKeys }): ArchiveRecord {
  const unsigned = buildRecord(params);
  return { ...unsigned, signature: signHybrid(RECORD_CONTEXT, unsigned, params.signingKeys) };
}

/** The same record, signed by a device identity whose signing keys may be held in the hardware key vault. */
export async function sealRecordWithIdentity(params: { target: KeyStatement; context: RecordContext; content: unknown; self: DeviceIdentitySecrets }): Promise<ArchiveRecord> {
  const unsigned = await buildRecordAsync(params);
  return { ...unsigned, signature: await signHybridWithIdentityAsync(RECORD_CONTEXT, unsigned, params.self) };
}

function buildRecord(params: { target: KeyStatement; context: RecordContext; content: unknown }): Omit<ArchiveRecord, "signature"> {
  const draft = draftRecord(params);
  const keyBox = hybridSeal(draft.seal);
  draft.seal.plaintext.fill(0);
  return { ...draft.record, keyBox };
}

/** buildRecord with the public-key work on the registered native provider when it offers all of it. */
async function buildRecordAsync(params: { target: KeyStatement; context: RecordContext; content: unknown }): Promise<Omit<ArchiveRecord, "signature">> {
  const p = pqProvider();
  if (!p.x25519Generate || !p.x25519 || !p.mlKem768Encapsulate) return buildRecord(params);
  const draft = draftRecord(params);
  try {
    const keyBox = await hybridSealAsync({ ...draft.seal, generate: () => p.x25519Generate!(), x25519: (priv, pub) => p.x25519!(priv, pub), encapsulate: (ek) => p.mlKem768Encapsulate!(ek) });
    return { ...draft.record, keyBox };
  } finally {
    draft.seal.plaintext.fill(0);
  }
}

function draftRecord(params: { target: KeyStatement; context: RecordContext; content: unknown }) {
  const { target, context } = params;
  if (target.key.kind !== "conversation" && target.key.kind !== "department") throw fail("record_target");
  if (target.organizationId !== context.organizationId) throw fail("record_organization");
  if (target.key.kind === "conversation" && target.key.id !== context.interactionId) throw fail("record_conversation");
  if (!Number.isSafeInteger(context.sequence) || context.sequence < 1) throw fail("record_sequence");
  const header: ArchiveRecord["header"] = {
    v: BUSINESS_ARCHIVE_VERSION,
    organizationId: context.organizationId,
    interactionId: context.interactionId,
    messageId: context.messageId,
    senderType: context.senderType,
    senderId: context.senderId,
    senderKeyId: context.senderKeyId,
    createdAt: context.createdAt,
    sequence: context.sequence,
    previousDigest: context.previousDigest,
    key: target.key,
  };
  const recordKey = randomBytes(32);
  const nonce = randomBytes(24);
  const aad = canonicalBytes(header);
  const ciphertext = b64(xchacha20poly1305(recordKey, nonce, aad).encrypt(utf8ToBytes(canonicalize(params.content))));
  return {
    record: { header, nonce: b64(nonce), ciphertext },
    seal: { plaintext: recordKey, recipient: target, header: { v: BUSINESS_ARCHIVE_VERSION, record: bytesToHex(sha256(aad)) }, kdfInfo: RECORD_CONTEXT, rand: randomBytes },
  };
}

export function recordDigest(record: ArchiveRecord): string {
  return bytesToHex(sha256(canonicalBytes(record)));
}

/**
 * `senderPublicKeys` must come from a signed source for `header.senderKeyId` (roster for staff, device
 * list for customers). `expected` should carry every field the caller is about to display it under.
 */
export function openRecord(params: { record: ArchiveRecord; seeds: KeySeeds; senderPublicKeys: SignerPublicKeys | null; expected: Partial<RecordContext> }): unknown {
  const { record } = params;
  if (record?.header?.v !== BUSINESS_ARCHIVE_VERSION) throw fail("record_version");
  for (const [field, value] of Object.entries(params.expected)) {
    if ((record.header as Record<string, unknown>)[field] !== value) throw fail("record_binding", `Field ${field} does not match.`);
  }
  if (!params.senderPublicKeys) throw fail("record_sender");
  const { signature, ...unsigned } = record;
  if (!signature || !verifyHybrid(RECORD_CONTEXT, unsigned, signature, params.senderPublicKeys).both) throw fail("record_signature");
  const aad = canonicalBytes(record.header);
  if (record.keyBox.record !== bytesToHex(sha256(aad))) throw fail("record_key_binding");
  const recordKey = hybridOpen({ box: record.keyBox, recipientPrivate: keysFromSeeds(params.seeds), kdfInfo: RECORD_CONTEXT, fail });
  try {
    return JSON.parse(new TextDecoder().decode(xchacha20poly1305(recordKey, base64.decode(record.nonce), aad).decrypt(base64.decode(record.ciphertext))));
  } catch {
    throw fail("record_decrypt");
  } finally {
    recordKey.fill(0);
  }
}

/**
 * Finds records a server withheld, replayed or reordered within each sender's chain. `records` is one
 * conversation's records. A missing newest record cannot be detected from the archive alone.
 */
export function checkArchiveChains(records: ArchiveRecord[]): { senderKeyId: string; sequence: number; problem: "gap" | "duplicate" | "broken" }[] {
  const chains = new Map<string, ArchiveRecord[]>();
  for (const record of records) chains.set(record.header.senderKeyId, [...(chains.get(record.header.senderKeyId) ?? []), record]);
  const problems: { senderKeyId: string; sequence: number; problem: "gap" | "duplicate" | "broken" }[] = [];
  for (const [senderKeyId, chain] of chains) {
    chain.sort((a, b) => a.header.sequence - b.header.sequence);
    let previous: ArchiveRecord | null = null;
    for (const record of chain) {
      const { sequence, previousDigest } = record.header;
      const last = previous ? previous.header.sequence : 0;
      if (previous && sequence === last) problems.push({ senderKeyId, sequence, problem: "duplicate" });
      else if (sequence !== last + 1) problems.push({ senderKeyId, sequence, problem: "gap" });
      else if (previousDigest !== (previous ? recordDigest(previous) : "")) problems.push({ senderKeyId, sequence, problem: "broken" });
      previous = record;
    }
  }
  return problems;
}
