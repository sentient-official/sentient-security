// 0.16.1: the account signing identity derived from the account keys, and signed-history verification.
import test from "node:test";
import assert from "node:assert/strict";
import * as D from "@sentient-official/security/session/device-list";
import * as X from "@sentient-official/security/session/pqxdh";

const keys = ["12345678901234567890", "09876543210987654321"];
const authority = (generation = 1, k = keys) => D.accountAuthorityIdentity({ keys: k, userId: "u", generation });
const pub = (s) => X.publicIdentity(s);
const sign = (signer, version, devices, issuedAt) => D.signDeviceList({ signer, userId: "u", version, devices, issuedAt });

test("the same keys give the same identity in either order; other keys or accounts do not", () => {
  const a = pub(authority());
  assert.equal(pub(authority(1, [keys[1], keys[0]])).ed25519_public_key, a.ed25519_public_key);
  assert.equal(pub(authority(2)).ed25519_public_key, a.ed25519_public_key, "a device with a stale generation label still signs as the account");
  assert.notEqual(pub(authority(1, [keys[0], "11111111111111111111"])).ed25519_public_key, a.ed25519_public_key);
  assert.ok(D.isAccountAuthority(a) && D.authorityGeneration(a) === 1);
  assert.throws(() => authority(1, ["1", "2"]), /account_keys/);
});

test("a device holding the keys adds itself and a peer accepts it as an ordinary change", () => {
  const phone = X.newDeviceIdentity("u", "phone"), tablet = X.newDeviceIdentity("u", "tablet"), auth = authority();
  const v1 = sign(phone, 1, [pub(phone), pub(auth)]);
  const v2 = sign(authority(), 2, [pub(phone), pub(tablet), pub(authority())]);
  assert.equal(D.evaluateDeviceList(v1, v2).status, "changed");
  const forged = authority(1, [keys[0], "11111111111111111111"]);
  const bad = sign(forged, 2, [pub(phone), pub(tablet), pub(forged)]);
  assert.notEqual(D.evaluateDeviceList(v1, bad).status, "changed");
});

test("a peer with an old pin verifies the signed history step by step, and a broken link fails", () => {
  const phone = X.newDeviceIdentity("u", "phone"), tablet = X.newDeviceIdentity("u", "tablet"), auth = authority();
  const old = new Date(Date.now() - 90 * 86400000).toISOString();
  const v1 = sign(phone, 1, [pub(phone)], old);
  const v2 = sign(phone, 2, [pub(phone), pub(auth)], old);
  const v3 = sign(auth, 3, [pub(tablet), pub(auth)]);
  assert.equal(D.evaluateDeviceList(v1, v3).status, "identity_reset");
  assert.equal(D.verifyDeviceListChain(v1, [v3, v2]).version, 3);
  assert.equal(D.verifyDeviceListChain(v1, [v3]), null, "the step that introduced the signer is missing");
  const stranger = X.newDeviceIdentity("u", "stranger");
  assert.equal(D.verifyDeviceListChain(v1, [sign(stranger, 2, [pub(stranger)]), v3]), null);
  assert.ok(D.verifyListSignature(v2), "an expired list still verifies as signed");
});
