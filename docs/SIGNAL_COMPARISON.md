# Sentient and Signal: comparison evidence and known gaps

Date: December 26, 2026; corrected December 29, 2026. This is Sentient's own assessment. It is **not** an independent audit, and no independent audit
has been carried out. Signal is a trademark of the Signal Technology Foundation; Sentient is not affiliated with it.

## Objective and current position

The objective is to match or exceed Signal's applicable protections. That has **not** been reached in every area.
Do not read this repository as showing that Sentient is as secure as Signal overall.

## What this repository can show

| Area | Sentient construction | Where to look |
|---|---|---|
| Session setup | PQXDH-style hybrid, X25519 and ML-KEM-768 | `PROTOCOLS.md`, `src/`, `test/` |
| Ongoing messages | Double Ratchet with a sparse ML-KEM-768 ratchet (`sentient-tr-v1`). Not Signal's SPQR or ML-KEM Braid | `docs/triple-ratchet-v1.md`, `formal/` |
| Signatures | Ed25519 and ML-DSA-65, both required | `src/`, `test/` |
| Groups | Sender keys. Anonymous membership is staged and disabled | `docs/anon-membership.md` |
| Keys and state | Key transparency log with a witness Sentient operates itself | `docs/`, `THREAT_MODEL.md` |

The formal models and tests cover the parts they name, not the whole system.

## Known gaps and differences

- Sentient's ratchet and protocols have had no formal external review. Signal's have had far more public analysis.
- Signal uses a larger ML-KEM parameter set for session setup.
- Signal's key transparency uses outside auditors. Sentient's witness is self-operated.
- Sealed sender and metadata protection cover less than Signal's.
- A new device is linked with both account keys, without approval from an existing device. This is deliberate.
- Publicly released apps lag this repository (app 5.1.0 on the Apple App Store uses library 0.15.0). Protections present here may not be in the app you have installed,
  including parts of device-list protection, database encryption and periodic renewal of group sending keys.
- The applications and servers are not open source, so the library alone cannot establish how they use it.
- Business messages are ratcheted per device (`sentient-business-live-v1`) on the production service and Terminal. App
  releases older than that change cannot send business messages. Older business conversations used keys shared among
  authorized staff, without forward secrecy.
- Website chat is encrypted in the visitor's browser only once the organization's Terminal has published keys; before
  that the server can read it. The browser code is delivered by Sentient's server on each visit.
- Calls have not been re-verified on physical devices for this comparison.
- Disappearing messages and group calls are not offered.

## Checking it yourself

Run the tests as described in `TESTING.md`, read `THREAT_MODEL.md` and `RESEARCHERS.md`, and compare with Signal's
specifications at https://signal.org/docs/. Report problems as described in `SECURITY.md`.
