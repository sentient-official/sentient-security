// Round 36: provider benchmark (desktop). Noble (pure JavaScript) vs the platform's native WebCrypto (OpenSSL in Node 24 - the same
// library family react-native-quick-crypto ships on phones), through the provider interface the app uses, plus the cost of the two
// proofs. node tools/bench-provider.mjs      node --jitless tools/bench-provider.mjs   (jitless = closest desktop proxy for Hermes)
import { performance } from "node:perf_hooks";
import * as P from "../dist/experimental/crypto-provider.js";
import { KAT } from "../dist/experimental/provider-kat.js";

const hex = (h) => Uint8Array.from(h.match(/../g), (x) => parseInt(x, 16));
const b64 = (s) => Uint8Array.from(Buffer.from(s, "base64"));
const kemSeed = hex(KAT.mlKemSeedHex), dsaSeed = hex(KAT.mlDsaSeedHex);
const msg = new Uint8Array(1024).fill(7);
const pub = b64(KAT.mlDsaPublicKeyB64), ct = b64(KAT.mlKemCipherTextB64);
const runs = Number(process.env.RUNS || 21);
const pct = (s, q) => s[Math.min(s.length - 1, Math.ceil(s.length * q) - 1)];
async function time(fn) { await fn(); const s = []; for (let i = 0; i < runs; i++) { const t = performance.now(); await fn(); s.push(performance.now() - t); } s.sort((a, b) => a - b); return { median: pct(s, 0.5), p95: pct(s, 0.95) }; }
const out = {};
const providers = { noble: P.noblePqProvider, native: P.webCryptoPqProvider(globalThis.crypto.subtle, "node-openssl") };
for (const [name, p] of Object.entries(providers)) {
  const sig = await p.mlDsa65Sign(dsaSeed, msg);
  out[name] = {
    "ML-DSA-65 verify": await time(() => p.mlDsa65Verify(pub, msg, sig)),
    "ML-DSA-65 sign": await time(() => p.mlDsa65Sign(dsaSeed, msg)),
    "ML-KEM-768 decapsulate": await time(() => p.mlKem768DecapsulateSeed(kemSeed, ct)),
    "ML-KEM-768 encapsulate": await time(() => p.mlKem768Encapsulate(b64(KAT.mlKemPublicKeyB64))),
  };
}
const t0 = performance.now(); await P.checkProvider(providers.native); const refMs = performance.now() - t0;
const t1 = performance.now(); await P.checkProviderKat(providers.native); const katMs = performance.now() - t1;
out.proof = { "reference proof (recomputes Noble), cold": refMs, "known-answer proof, cold": katMs };
console.log(JSON.stringify({ jitless: process.execArgv.includes("--jitless"), node: process.version, runs, ...out }, null, 1));
