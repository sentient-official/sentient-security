/*
 * Round 36: the provider's known-answer proof (checkProviderKat) and the provider-routed sender certificate check.
 * Run: npm test (builds dist first).
 */
import test from "node:test";
import assert from "node:assert/strict";
import { randomBytes } from "node:crypto";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";

import * as P from "../dist/experimental/crypto-provider.js";
import * as S from "../dist/experimental/sealed-sender.js";
import * as X from "../dist/experimental/pqxdh.js";
import { KAT } from "../dist/experimental/provider-kat.js";
import { signingKeysFromSeeds } from "../dist/business/core.js";

const hex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
const b64 = (s) => Uint8Array.from(Buffer.from(s, "base64"));
const rnd = (n) => new Uint8Array(randomBytes(n));

test("every embedded vector is re-derived from Noble (no drift, no hand edits)", () => {
  const kem = ml_kem768.keygen(hex(KAT.mlKemSeedHex));
  assert.equal(bytesToHex(sha256(kem.publicKey)), KAT.mlKemPublicKeySha256);
  assert.deepEqual(b64(KAT.mlKemPublicKeyB64), kem.publicKey);
  assert.equal(bytesToHex(ml_kem768.decapsulate(b64(KAT.mlKemCipherTextB64), kem.secretKey)), KAT.mlKemSharedSecretHex);
  const dsa = ml_dsa65.keygen(hex(KAT.mlDsaSeedHex));
  assert.equal(bytesToHex(sha256(dsa.publicKey)), KAT.mlDsaPublicKeySha256);
  assert.deepEqual(b64(KAT.mlDsaPublicKeyB64), dsa.publicKey);
  assert.equal(ml_dsa65.verify(b64(KAT.mlDsaSignatureB64), new TextEncoder().encode(KAT.messageUtf8), dsa.publicKey), true);
});

test("Noble passes the known-answer proof", async () => {
  assert.equal(await P.checkProviderKat(P.noblePqProvider), null);
});

const nativeMlDsa = await globalThis.crypto.subtle.importKey("raw-seed", new Uint8Array(32), { name: "ML-DSA-65" }, false, ["sign"]).then(() => true, () => false);

test("the platform's native WebCrypto (OpenSSL in Node 24, the same library family as quick-crypto) passes the known-answer proof and registers", { skip: nativeMlDsa ? false : "this Node has no WebCrypto ML-DSA/ML-KEM (needs Node 24)" }, async () => {
  const provider = P.webCryptoPqProvider(globalThis.crypto.subtle, "node-openssl");
  assert.equal(await P.checkProviderKat(provider), null);
  const r = await P.registerPqProvider(provider, { proof: "kat" });
  assert.equal(r.rejected, undefined);
  assert.equal(r.active, "node-openssl");
  P.resetPqProvider();
});

test("a non-conforming provider is refused by the known-answer proof, each defect by its own code", async () => {
  const noble = P.noblePqProvider;
  const cases = {
    ml_kem_public_key_mismatch: { ...noble, mlKem768Keygen: async (s) => ({ ...(await noble.mlKem768Keygen(s)), publicKey: new Uint8Array(1184) }) },
    ml_dsa_public_key_mismatch: { ...noble, mlDsa65PublicKey: async () => new Uint8Array(1952) },
    ml_dsa_cannot_verify_noble: { ...noble, mlDsa65Verify: async () => false },
    ml_dsa_accepts_wrong_message: { ...noble, mlDsa65Verify: async () => true },
    ml_dsa_accepts_tampered_signature: { ...noble, mlDsa65Verify: async (pk, m, s) => (m.length === 36 ? true : noble.mlDsa65Verify(pk, m, s)) },
    ml_dsa_signature_not_verifiable: { ...noble, mlDsa65Sign: async () => new Uint8Array(3309), mlDsa65Verify: async (pk, m, s) => s.every((v) => v === 0) ? false : noble.mlDsa65Verify(pk, m, s) },
    ml_kem_decapsulation_mismatch: { ...noble, mlKem768DecapsulateSeed: async () => new Uint8Array(32) },
    ml_kem_encapsulation_mismatch: { ...noble, mlKem768Encapsulate: async (pk) => { const e = await noble.mlKem768Encapsulate(pk); return { ...e, sharedSecret: new Uint8Array(32) }; } },
    x25519_shared_secret_mismatch: { ...noble, x25519: async () => new Uint8Array(32).fill(1) },
  };
  for (const [code, candidate] of Object.entries(cases)) {
    assert.equal(await P.checkProviderKat({ ...candidate, name: code }), code, code);
  }
  assert.equal((await P.registerPqProvider({ ...cases.ml_kem_public_key_mismatch, name: "x" }, { proof: "kat" })).rejected, "ml_kem_public_key_mismatch");
  assert.equal(P.pqProviderStatus().active, "noble");
});

// ---- sender certificate verification through the provider ------------------------------------------------------------------------
const issuer = signingKeysFromSeeds({ ed25519Seed: rnd(32), mlDsaSeed: rnd(32) });
const rogue = signingKeysFromSeeds({ ed25519Seed: rnd(32), mlDsaSeed: rnd(32) });
const root = (k, keyId) => ({ keyId, ed25519_public_key: Buffer.from(k.ed25519PublicKey).toString("base64"), ml_dsa_public_key: Buffer.from(k.mlDsaPublicKey).toString("base64") });
const device = X.newDeviceIdentity("alice", "a1");
const cert = (keys, now) => S.issueSenderCertificate({ userId: "alice", deviceId: "a1", identity: X.publicIdentity(device), issuerKeyId: "cert-1", issuerKeys: keys, now });

test("verifySenderCertificateAsync gives the verdict of verifySenderCertificate for valid, expired, forged, unknown-issuer and malformed certificates", async () => {
  const roots = [{ keyId: "cert-1", ...root(issuer, "cert-1") }];
  const good = cert(issuer, new Date());
  const forged = cert(rogue, new Date());
  const old = cert(issuer, new Date(Date.now() - 3 * 24 * 3600_000));
  const tampered = { ...good, userId: "mallory" };
  const flipped = { ...good, signature: { ...good.signature, mlDsa: Buffer.from(Uint8Array.from(Buffer.from(good.signature.mlDsa, "base64"), (v, i) => (i === 7 ? v ^ 1 : v))).toString("base64") } };
  for (const [name, c, expected] of [["valid", good, true], ["forged", forged, false], ["expired", old, false], ["tampered", tampered, false], ["flipped ML-DSA bit", flipped, false], ["junk", { v: 1 }, false], ["null", null, false]]) {
    assert.equal(S.verifySenderCertificate(c, roots), expected, `sync ${name}`);
    assert.equal(await S.verifySenderCertificateAsync(c, roots), expected, `async ${name}`);
  }
  assert.equal(await S.verifySenderCertificateAsync(good, [{ ...roots[0], keyId: "other" }]), false, "unknown issuer");
});

test("the ML-DSA check of a certificate runs on the REGISTERED provider; a refusing or throwing provider rejects the certificate", async () => {
  const roots = [{ keyId: "cert-1", ...root(issuer, "cert-1") }];
  const good = cert(issuer, new Date());
  let calls = 0, mode = "pass";
  const provider = { ...P.noblePqProvider, name: "counting", mlDsa65Verify: async (...a) => {
    calls++;
    if (mode === "throw") throw new Error("native failure");
    return mode === "refuse" ? false : P.noblePqProvider.mlDsa65Verify(...a);
  } };
  assert.equal((await P.registerPqProvider(provider)).active, "counting"); // conformance passes while mode === "pass"
  calls = 0;
  assert.equal(await S.verifySenderCertificateAsync(good, roots), true);
  assert.equal(calls, 1, "exactly one provider verification per certificate");
  mode = "refuse";
  assert.equal(await S.verifySenderCertificateAsync(good, roots), false);
  mode = "throw";
  assert.equal(await S.verifySenderCertificateAsync(good, roots), false, "a provider failure is a failed verification, never an accepted one");
  P.resetPqProvider();
});

test("openSealedMessageProvider returns exactly what openSealedMessageAsync returns and refuses the same bad certificates", async () => {
  const roots = [{ keyId: "cert-1", ...root(issuer, "cert-1") }];
  const mk = (id, dev) => { const i = X.newDeviceIdentity(id, dev); const { store, bundle } = X.generatePrekeys(i, { oneTimeCount: 0 }); const b = bundle(); return { id: i, store, pub: X.publicIdentity(i), pq: { id: b.pqspk.id, pub: b.pqspk.pub } }; };
  const alice = mk("alice", "a1"), bob = mk("bob", "b1");
  const openKeys = { deviceId: "b1", ikPriv: bob.id.ikPriv, pqSecretById: (id) => (id === bob.store.pqspk.id ? bob.store.pqspk.dk : null) };
  const send = (c) => S.sealMessage({ certificate: c, content: { kind: "ratchet", body: "x" }, recipient: { userId: "bob", deviceId: "b1", ik: bob.pub.ik, pq: bob.pq } });
  const good = S.issueSenderCertificate({ userId: "alice", deviceId: "a1", identity: alice.pub, issuerKeyId: "cert-1", issuerKeys: issuer, now: new Date() });
  const a = await S.openSealedMessageAsync({ envelope: send(good), keys: openKeys, roots });
  const b = await S.openSealedMessageProvider({ envelope: send(good), keys: openKeys, roots });
  assert.deepEqual(b.content, a.content);
  assert.equal(b.certificate.userId, "alice");
  const forged = S.issueSenderCertificate({ userId: "alice", deviceId: "a1", identity: alice.pub, issuerKeyId: "cert-1", issuerKeys: rogue, now: new Date() });
  await assert.rejects(() => S.openSealedMessageAsync({ envelope: send(forged), keys: openKeys, roots }), { code: "certificate" });
  await assert.rejects(() => S.openSealedMessageProvider({ envelope: send(forged), keys: openKeys, roots }), { code: "certificate" });
});
