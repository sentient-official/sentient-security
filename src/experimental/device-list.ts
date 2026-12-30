/*
 * Used by Sentient 4.2.0. Published as @sentient-official/security/session/device-list.
 * Protocol id: "sentient-device-list-v0-experimental".
 *
 * Authenticated multi-device membership for one Sentient account.
 *
 * Today every client trusts the device keys the server lists for an account,
 * so the server can silently add a device and read new messages. Here the
 * device list is a signed, versioned statement:
 *   - version n+1 must be signed (hybrid Ed25519 + ML-DSA-65) by a device that
 *     was listed in version n: an existing device approves every change;
 *   - versions only increase (no rollback to an older list);
 *   - every list carries a signed expiry and is re-signed periodically, so a
 *     server that keeps serving an old list is detected (freeze, audit E-4);
 *   - peers exchange (version, digest) of the lists they pinned inside
 *     authenticated sessions, so a server that shows different lists to
 *     different people is detected (fork / equivocation, audit E-4);
 *   - peers pin the last accepted list per account and classify every new one
 *     as unchanged / devices added / devices removed / identity reset;
 *   - an "identity reset" (no listed device can sign, e.g. every device was
 *     lost and the account was recovered) is never accepted silently: the app
 *     must show it and should require re-verification.
 *
 * This is NOT key transparency: a server that equivocates towards two people
 * who never talk to each other is not detected. A public append-only log with
 * client auditing would close that gap (see THREAT_MODEL.md).
 *
 * Sentient specifics: account recovery (recovery phrase + PIN, or passkey)
 * makes a NEW device without any old one. That is exactly the identity-reset
 * case, and it is surfaced, not hidden. Business Terminal devices are not
 * consumer devices; a business's devices belong in a separate,
 * organization-scoped list and must never appear in a consumer's list.
 */
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";

import { canonicalBytes } from "../encoding/index.js";
import { signHybrid, verifyHybrid } from "../business/core.js";
import type { PublicIdentity } from "./pqxdh.js";
import { newDeviceIdentity, signHybridWithIdentityAsync, signingKeysOf, verifyPublicIdentity, type DeviceIdentitySecrets } from "./pqxdh.js";

export const DEVICE_LIST_PROTOCOL = "sentient-device-list-v0-experimental" as const;
const CONTEXT = `${DEVICE_LIST_PROTOCOL}/statement`;
export const MAX_DEVICES = 32;
/** Every list expires this long after it was issued. */
export const DEVICE_LIST_LIFETIME_MS = 30 * 24 * 60 * 60 * 1000;
/** Devices re-sign their account's list this often (refreshDeviceList / needsRefresh). */
export const DEVICE_LIST_REFRESH_MS = 7 * 24 * 60 * 60 * 1000;

export type DeviceListStatement = {
  v: typeof DEVICE_LIST_PROTOCOL;
  userId: string;
  version: number;
  devices: PublicIdentity[];
  issuedAt: string;
  /** Signed expiry. A list without one is treated as expired. */
  expiresAt?: string;
  signerDeviceId: string;
  signature: { ed25519: string; mlDsa: string };
};

export class DeviceListError extends Error {
  code: string;
  constructor(code: string, message?: string) {
    super(message ? `${code}: ${message}` : code);
    this.name = "DeviceListError";
    this.code = code;
  }
}

function body(s: Omit<DeviceListStatement, "signature">) {
  return { v: s.v, userId: s.userId, version: s.version, devices: s.devices, issuedAt: s.issuedAt, ...(s.expiresAt !== undefined ? { expiresAt: s.expiresAt } : {}), signerDeviceId: s.signerDeviceId };
}

/** Commitment to one exact signed list. Peers exchange (version, digest) inside authenticated sessions to detect forks. */
export function deviceListDigest(s: DeviceListStatement): string {
  // Only the two signatures: unsigned extras must not change the fingerprint (a server could fake a split view).
  return bytesToHex(sha256(canonicalBytes({ ...body(s), signature: { ed25519: s.signature.ed25519, mlDsa: s.signature.mlDsa } })));
}

/** Signs a new list. The signer must be in `devices` (it approves the result). */
export function signDeviceList(params: { signer: DeviceIdentitySecrets; userId: string; version: number; devices: PublicIdentity[]; issuedAt?: string; expiresAt?: string }): DeviceListStatement {
  if (!Number.isSafeInteger(params.version) || params.version < 1) throw new DeviceListError("version");
  if (params.devices.length === 0 || params.devices.length > MAX_DEVICES) throw new DeviceListError("device_count");
  const ids = new Set(params.devices.map((d) => d.deviceId));
  if (ids.size !== params.devices.length) throw new DeviceListError("duplicate_device");
  if (!ids.has(params.signer.deviceId)) throw new DeviceListError("signer_not_listed");
  const issuedAt = params.issuedAt ?? new Date().toISOString();
  const expiresAt = params.expiresAt ?? new Date(Date.parse(issuedAt) + DEVICE_LIST_LIFETIME_MS).toISOString();
  if (!(Date.parse(expiresAt) > Date.parse(issuedAt))) throw new DeviceListError("expiry");
  const unsigned = { v: DEVICE_LIST_PROTOCOL, userId: params.userId, version: params.version, devices: params.devices, issuedAt, expiresAt, signerDeviceId: params.signer.deviceId } as const;
  return { ...unsigned, signature: signHybrid(CONTEXT, body(unsigned), signingKeysOf(params.signer)) };
}

/** signDeviceList for vault-held signers (key-vault handles; 0.9.0). Same statement format. */
export async function signDeviceListAsync(params: Parameters<typeof signDeviceList>[0]): Promise<DeviceListStatement> {
  if (!Number.isSafeInteger(params.version) || params.version < 1) throw new DeviceListError("version");
  if (params.devices.length === 0 || params.devices.length > MAX_DEVICES) throw new DeviceListError("device_count");
  const ids = new Set(params.devices.map((d) => d.deviceId));
  if (ids.size !== params.devices.length) throw new DeviceListError("duplicate_device");
  if (!ids.has(params.signer.deviceId)) throw new DeviceListError("signer_not_listed");
  const issuedAt = params.issuedAt ?? new Date().toISOString();
  const expiresAt = params.expiresAt ?? new Date(Date.parse(issuedAt) + DEVICE_LIST_LIFETIME_MS).toISOString();
  if (!(Date.parse(expiresAt) > Date.parse(issuedAt))) throw new DeviceListError("expiry");
  const unsigned = { v: DEVICE_LIST_PROTOCOL, userId: params.userId, version: params.version, devices: params.devices, issuedAt, expiresAt, signerDeviceId: params.signer.deviceId } as const;
  return { ...unsigned, signature: (await signHybridWithIdentityAsync(CONTEXT, body(unsigned) as Record<string, unknown>, params.signer)) as DeviceListStatement["signature"] };
}

/** Structural and self-signature checks; does not decide trust (see evaluateDeviceList). */
function verifyStatement(s: DeviceListStatement, signerKeys: PublicIdentity): boolean {
  if (!s || s.v !== DEVICE_LIST_PROTOCOL || !Array.isArray(s.devices)) return false;
  for (const d of s.devices) if (d.userId !== s.userId || !verifyPublicIdentity(d)) return false;
  return verifyHybrid(CONTEXT, body(s), s.signature, signerKeys).both;
}

export type DeviceListVerdict =
  | { status: "first_seen"; accepted: DeviceListStatement }
  | { status: "unchanged"; accepted: DeviceListStatement }
  | { status: "changed"; accepted: DeviceListStatement; added: string[]; removed: string[]; approvedBy: string }
  | { status: "identity_reset"; candidate: DeviceListStatement; reason: string }
  | { status: "stale"; pinned: DeviceListStatement; reason: "expired" }
  | { status: "rejected"; reason: string };

/**
 * Compare a newly fetched list with the pinned one.
 *   first_seen     - nothing pinned: accepted on trust-on-first-use (the app should
 *                    offer verification, see identity-verification.ts)
 *   unchanged      - same version and contents, not expired
 *   stale          - same version and contents, but EXPIRED: newer lists are being
 *                    withheld (or every device of that account has been offline
 *                    for weeks). The app warns and must not add new sessions.
 *   changed        - newer version signed by a device in the pinned list
 *   identity_reset - newer version NOT signed by any pinned device: do not
 *                    accept silently; require the user to re-verify
 *   rejected       - invalid, expired on arrival, rolled back, or the same
 *                    version with other contents (equivocation)
 */
export function evaluateDeviceList(pinned: DeviceListStatement | null, candidate: DeviceListStatement, opts: { now?: Date } = {}): DeviceListVerdict {
  if (!candidate || candidate.v !== DEVICE_LIST_PROTOCOL) return { status: "rejected", reason: "version" };
  const now = (opts.now ?? new Date()).getTime();
  const expired = (s: DeviceListStatement) => !s.expiresAt || !(Date.parse(s.expiresAt) > now);
  const signer = candidate.devices.find((d) => d.deviceId === candidate.signerDeviceId);
  if (!signer) return { status: "rejected", reason: "signer_not_listed" };
  if (!pinned) {
    if (!verifyStatement(candidate, signer)) return { status: "rejected", reason: "signature" };
    return expired(candidate) ? { status: "rejected", reason: "expired" } : { status: "first_seen", accepted: candidate };
  }
  if (candidate.userId !== pinned.userId) return { status: "rejected", reason: "wrong_account" };
  if (candidate.version < pinned.version) return { status: "rejected", reason: "rollback" };
  if (candidate.version === pinned.version) {
    if (!(JSON.stringify(body(candidate)) === JSON.stringify(body(pinned)) && candidate.signature.ed25519 === pinned.signature.ed25519)) return { status: "rejected", reason: "equivocation" };
    return expired(pinned) ? { status: "stale", pinned, reason: "expired" } : { status: "unchanged", accepted: pinned };
  }
  // The change must be approved by a device the peer already trusts.
  const approver = pinned.devices.find((d) => d.deviceId === candidate.signerDeviceId);
  const keysMatch = approver && approver.ed25519_public_key === signer.ed25519_public_key && approver.ml_dsa_public_key === signer.ml_dsa_public_key;
  if (!keysMatch) {
    return verifyStatement(candidate, signer)
      ? { status: "identity_reset", candidate, reason: "not_signed_by_a_trusted_device" }
      : { status: "rejected", reason: "signature" };
  }
  if (!verifyStatement(candidate, approver!)) return { status: "rejected", reason: "signature" };
  if (expired(candidate)) return { status: "rejected", reason: "expired" };
  // A device id may not silently change its keys under the same id.
  for (const d of candidate.devices) {
    const old = pinned.devices.find((p) => p.deviceId === d.deviceId);
    if (old && (old.ik !== d.ik || old.ed25519_public_key !== d.ed25519_public_key || old.ml_dsa_public_key !== d.ml_dsa_public_key)) {
      return { status: "rejected", reason: "device_key_changed" };
    }
  }
  const before = new Set(pinned.devices.map((d) => d.deviceId));
  const after = new Set(candidate.devices.map((d) => d.deviceId));
  return {
    status: "changed",
    accepted: candidate,
    added: [...after].filter((id) => !before.has(id)),
    removed: [...before].filter((id) => !after.has(id)),
    approvedBy: candidate.signerDeviceId,
  };
}

/** The devices a sender may encrypt to: exactly the pinned list (never the server's raw rows). */
export function encryptionTargets(pinned: DeviceListStatement): PublicIdentity[] {
  return pinned.devices.slice();
}

/** Receiver side: is this sending device part of the sender's pinned list? */
export function isListedDevice(pinned: DeviceListStatement | null, identity: PublicIdentity): boolean {
  return !!pinned && pinned.devices.some((d) => d.deviceId === identity.deviceId && d.ik === identity.ik && d.ed25519_public_key === identity.ed25519_public_key && d.ml_dsa_public_key === identity.ml_dsa_public_key);
}

/** Re-signs the SAME devices as a new version with a fresh expiry. */
export function refreshDeviceList(current: DeviceListStatement, signer: DeviceIdentitySecrets, now = new Date()): DeviceListStatement {
  return signDeviceList({ signer, userId: current.userId, version: current.version + 1, devices: current.devices, issuedAt: now.toISOString() });
}

/** True once DEVICE_LIST_REFRESH_MS has passed since the list was issued (or it has no expiry). */
export function needsRefresh(current: DeviceListStatement, now = new Date()): boolean {
  return !current.expiresAt || now.getTime() - Date.parse(current.issuedAt) >= DEVICE_LIST_REFRESH_MS;
}

export type GossipVerdict = { status: "consistent" } | { status: "peer_ahead"; version: number } | { status: "peer_behind" } | { status: "equivocation"; version: number };

/**
 * Fork detection (audit E-4). Each party sends, inside its authenticated
 * session, the (version, digest) it has pinned for an account. A different
 * digest for the same version means the server showed different lists to
 * different people: stop and warn. "peer_ahead" means fetch the newer list.
 */
export function compareGossip(pinned: DeviceListStatement, seenByPeer: { version: number; digest: string }): GossipVerdict {
  if (seenByPeer.version === pinned.version) return seenByPeer.digest === deviceListDigest(pinned) ? { status: "consistent" } : { status: "equivocation", version: pinned.version };
  return seenByPeer.version > pinned.version ? { status: "peer_ahead", version: seenByPeer.version } : { status: "peer_behind" };
}

/** An identity the account owner approved on this device (compared out of band by its approval code). */
export type DeviceApproval = { deviceId: string; ik: string; ed25519_public_key: string; ml_dsa_public_key: string };

const sameDevice = (a: DeviceApproval, b: DeviceApproval) =>
  a.deviceId === b.deviceId && a.ik === b.ik && a.ed25519_public_key === b.ed25519_public_key && a.ml_dsa_public_key === b.ml_dsa_public_key;

/**
 * Which devices this account may sign next (0.16.0). The server's device rows can only REMOVE members: a row
 * is signed in only if it is already on the trusted list this device holds, or the owner approved exactly that
 * identity on this device. Everything else is returned as `pending` and must be confirmed by the user.
 *
 * `trusted` must be a list this device has verified against a key it already trusts, never the server's copy
 * taken at face value.
 */
export function planOwnDeviceList(params: {
  trusted: DeviceListStatement | null;
  self: PublicIdentity;
  registered: PublicIdentity[];
  approved?: DeviceApproval[];
}): { devices: PublicIdentity[]; pending: PublicIdentity[]; removed: string[] } {
  const { trusted, self } = params;
  const approved = params.approved ?? [];
  const devices: PublicIdentity[] = [self];
  const pending: PublicIdentity[] = [];
  const seen = new Set([self.deviceId]);
  for (const d of params.registered) {
    if (d.userId !== self.userId || seen.has(d.deviceId) || !verifyPublicIdentity(d)) continue;
    seen.add(d.deviceId);
    const known = !!trusted && trusted.devices.some((t) => sameDevice(t, d));
    if ((known || approved.some((a) => sameDevice(a, d))) && devices.length < MAX_DEVICES) devices.push(d);
    else pending.push(d);
  }
  const kept = new Set(devices.map((d) => d.deviceId));
  return { devices, pending, removed: (trusted?.devices ?? []).map((d) => d.deviceId).filter((id) => !kept.has(id)) };
}

/**
 * 30-digit code of one device identity, shown on the new device and on the approving device. The two must
 * match, because every device identity yields a different code.
 */
export function deviceApprovalCode(d: PublicIdentity): string {
  const digest = sha256(canonicalBytes({ context: "sentient-device-approval-code-v1", userId: d.userId, deviceId: d.deviceId, ik: d.ik, ed25519: d.ed25519_public_key, mlDsa: d.ml_dsa_public_key }));
  const groups: string[] = [];
  for (let i = 0; i < 6; i++) {
    let value = 0;
    for (let j = 0; j < 5; j++) value = (value * 256 + digest[i * 5 + j]!) % 100000;
    groups.push(String(value).padStart(5, "0"));
  }
  return groups.join(" ");
}

// --- Account authority (0.16.1) --------------------------------------------
/*
 * A signing identity derived from the two account keys, listed as a member of
 * the account's device list. A device that holds the keys can sign itself into
 * the list, and peers accept that by the ordinary rule (signed by a member of
 * the list they trust). It is not a device: nothing is encrypted to it. The
 * server never sees its private half. Anyone who holds both account keys can
 * derive it; rotating the keys (a higher generation) replaces it.
 */
export const ACCOUNT_AUTHORITY_PREFIX = "account-authority:";

export function isAccountAuthority(d: { deviceId?: string } | null | undefined): boolean {
  return !!d?.deviceId?.startsWith(ACCOUNT_AUTHORITY_PREFIX);
}

export function authorityGeneration(d: { deviceId: string }): number {
  const n = Number(d.deviceId.slice(ACCOUNT_AUTHORITY_PREFIX.length));
  return Number.isSafeInteger(n) && n > 0 ? n : 0;
}

/** Deterministic: the same keys and account give the same signing keys everywhere. The generation only labels the entry. */
export function accountAuthorityIdentity(params: { keys: readonly [string, string]; userId: string; generation: number }): DeviceIdentitySecrets {
  const { keys, userId, generation } = params;
  if (!keys.every((k) => /^\d{20}$/.test(k))) throw new DeviceListError("account_keys");
  if (!Number.isSafeInteger(generation) || generation < 1) throw new DeviceListError("generation");
  const material = hkdf(sha256, utf8ToBytes([...keys].sort().join("")), utf8ToBytes(userId), utf8ToBytes("sentient-account-authority-v1"), 96);
  let used = 0;
  const identity = newDeviceIdentity(userId, `${ACCOUNT_AUTHORITY_PREFIX}${generation}`, (n: number) => material.slice(used, (used += n)));
  material.fill(0);
  return identity;
}

/** True when `list` is validly signed by a member it names (checked as of its own issue date, so age does not matter). */
export function verifyListSignature(list: DeviceListStatement): boolean {
  const signer = list?.devices?.find((d) => d.deviceId === list.signerDeviceId);
  return !!signer && verifyStatement(list, signer);
}

/**
 * Follows the signed history from a trusted list to the newest one. Every step must be signed by a member of the step
 * before it, exactly as if the peer had seen each list when it was published. Returns the newest list, or null when
 * any link fails. Only the newest list has to be unexpired.
 */
export function verifyDeviceListChain(trusted: DeviceListStatement, history: DeviceListStatement[], opts: { now?: Date } = {}): DeviceListStatement | null {
  const steps = history.filter((s) => s && s.version > trusted.version).sort((a, b) => a.version - b.version);
  let current = trusted;
  for (let i = 0; i < steps.length; i++) {
    const next = steps[i]!;
    const at = i === steps.length - 1 ? (opts.now ?? new Date()) : new Date(Date.parse(next.issuedAt));
    const verdict = evaluateDeviceList(current, next, { now: at });
    if (verdict.status !== "changed") return null;
    current = verdict.accepted;
  }
  return steps.length ? current : null;
}
