# Covenant firmware change record

## 2026-11-30 — Scope 1, approved 10 KAS ceiling

Only `bootloader/src/wallet/vault_signing.rs` changes in this batch. Exact
recognition adds the 10-KAS corrected template (time-lock V3, protected V4),
records its cap, rejects inconsistent root/pending caps and enforces that cap.
Existing low-level key derivation, seed selection, storage, signature routines,
wire formats and device screen layouts are unchanged. Previous templates remain
recognized. No funding fee is automatically raised to the ceiling.

Verification: CoreS3 release-target compile check, six host regressions,
28 cross-network SDK/firmware-host signing rounds and 38 rejection checks,
plus 27 production Rusty Kaspa consensus tests including six exact/excess-cap
branches. Isolated firmware build/source manifests live in
`/private/tmp/kassigner-cores3-ten-kas-20261130`; flashing requires separate
approval. See sibling iOS `Runtime/kassee/MAINNET_SCOPE1.md` for full scope.

## 2026-11-30 — Confirmed recovery-key mismatch message

Only `bootloader/src/app/signing.rs` and `bootloader/src/ui/screens.rs` change
in this batch. The multisig/P2SH wrapper now preserves signing/serialization
errors through the existing seed-zeroization step instead of returning zero.
The existing error UI shows “Recovery key mismatch” only for input-0 derivation
mismatch on a single-input v5 root/pending recovery action (4/6). Its detail
explains that the active seed does not control the recovery address and asks
for the recovery seed. Existing error-screen fonts, positions and colors stay
in place; explicit newline support fits the detail above the tap hint.
Other failures retain the existing diagnostic mappings. No covenant, seed
selection, derivation, signature, transaction, iOS or release-setting changes.
Build and flash status are recorded separately for the exact generated image.

## 2026-11-29 — Testnet ordinary sends and funding paths

Added KSPT v7 only in `wallet/transaction.rs`, `wallet/pskt.rs` and
`handlers/camera_loop.rs`, plus the offline `tests/host-wallet/main.rs` driver.
v7 retains v6's network-aware standard-input transaction and adds one fixed
chain/u32-index record for every input/output after outputs and before trailers.
Every input and hinted change is derived and matched against the active seed
before any signature. Raw-key APIs reject it; no slot search or legacy scan
fallback. Existing v4 mainnet and v5 vault formats, crypto/derivation primitives,
seed storage, device UI and build/release settings are unchanged in this batch.

Validation: 6 host tests, CoreS3 release-target cargo check, 33 new cross-runtime
signing rounds and 116 rejection checks, existing covenant/v4/v6 regressions,
and 26 pinned production Rusty Kaspa consensus tests. Detailed format and QA:
`KasSigner-iOS/Runtime/kassee/TESTNET_M5_SIGNING.md` in the sibling checkout.
No flash, broadcast, commit or push in this batch. The spare CoreS3 has the
previous development firmware and requires a separate authorized v7 update.
The original sections below are historical checkpoints, not the current device
installation status.

## Isolation

Branch: `covenants-mainnet-migration`.
Baseline: published main `f725c95902b16e73afa54a4e7deeaacdef5fa340`, package 2.0.0.
Local main and origin/main remain there. No commits, pushes, signed releases,
flashing, real-seed access, or broadcasts. The installed device is unchanged;
the user reports main is installed, but its binary hash is not independently
verified. The original cloud-only checkout is not used for implementation.

## Complete production file list

| File | Scope and reason |
| --- | --- |
| `bootloader/src/wallet/kspt_trailer.rs` (new, prior batch) | Bounded encoder preserving existing stealth and covenant-binding trailers, all authorizer bits and covenant-ID bytes. Three portable tests. |
| `bootloader/src/wallet/vault_signing.rs` (new) | Exact known-template reader for time-lock V1/V2 and Protected Vault V2/V3 root/pending scripts; validates keys, complete rules, funded P2SH, branch, approved/fixed destinations, pending reconstruction, sequence/locktime, fee cap, legacy floors and integer domains. Signs through existing derivation/Schnorr/sighash primitives with the active seed and exact path. Produces validated review facts. Also validates legacy P2SH redeems and requires context for recognized vaults. |
| `bootloader/src/wallet/mod.rs` | Register trailer module and crate-visible vault module for UI review. |
| `bootloader/src/wallet/transaction.rs` | Add primitive action, chain, u32 index, display-network byte and fixed 36-byte pending destination fields. All-zero remains no context; no heap/Drop fields or zero-initialization/clear semantics changed. |
| `bootloader/src/wallet/pskt.rs` | Parse/serialize unreleased v5 and its context; preserve stealth/covenant trailers. Route explicit vault actions to the new signer. Four existing signing APIs gain only the policy precheck; existing derivation/signing bodies remain unchanged. Legacy P2SH redeems must hash to their funded script; recognized vaults require v5, as selected by the user. v2/v3 parsing applies the legacy guard before review. |
| `bootloader/src/handlers/camera_loop.rs` | Dispatch v5 to the existing v2/v3 parser. Show existing-style errors for invalid scripts, invalid v5 requests, and vault format/companion upgrades. |
| `bootloader/src/wallet/address.rs` | Add a separate vault-review encoder for mainnet/Testnet prefixes, reusing existing conversion/checksum helpers. Existing ordinary address functions unchanged. |
| `bootloader/src/ui/screens.rs` | Add a gated known-vault review using existing fonts/colors/address highlighting and two-page flow. Show action, amount/fee, applicable DAA or Immediate, network/version, role/path and destination. Delay creation displays the verified committed eventual destination. Confirmation can show the validated action; generic covenant labeling remains the fallback. |
| `bootloader/src/ui/redraw.rs` | Supply validated vault action to confirmation and TKAS denomination for explicit Testnet vaults. Other transaction confirmation behavior unchanged. |

Seed manager/storage, BIP39, BIP32 primitives, Schnorr, sighash, ordinary address
functions, production dependencies, build/release configuration, and all other
production files are unchanged. No broad formatting/refactoring was performed.
The new validator/host files were formatted with recursive module formatting
disabled to preserve existing included source files.

## Required format: explicit user decision

The user selected **Require the new vault format**. Existing funded contracts
are not altered. Updated firmware will reject older requests for recognized
vaults; clients must use v5. There is no automatic downgrade.

The legacy hash check is required for this policy: without it, a requester could
supply a fake unrecognized redeem while asking for a signature over a real
vault P2SH. All four legacy signing entry points apply the check before signing.
This does not block genuine matching P2SH multisig or other covenant scripts.

## Wire and review invariants

v5 retains the v3 core layout. After the input's u16-length redeem:
action u8, chain u8, index u32 LE, network u8, then exactly 36 versioned P2PK
bytes only for action 3 (delay creation). Actions 1..6 are time claim, approved,
begin delay, root recovery, mature and pending recovery. Chain 0/1 is
receive/change; hardened indices and network values outside 0/1 are rejected.
Network 0/1 controls mainnet/Testnet review. It is separately bound to request/
return identity, not a consensus field or proof of network membership.

Single input/output, native tx version 1, fresh unsigned state, SIGHASH_ALL,
positive fee <=10,000,000 sompi, and no gas/payload/stealth are supported. The
pending output hash is reconstructed with the script's own prefix/suffix and
the supplied eventual destination. Every instruction of the recognized script
must match a canonical template. This is not a general VM or a live-node
maturity/policy check. Distinct public keys do not prove independent seeds.

The existing two-page review/confirmation navigation is retained. The new page
model is derived from recognized script rules and the checked output. No
untrusted action/delay/destination label is used without those checks.

## Host-only files

`tests/host-wallet/Cargo.toml`, `Cargo.lock`, `lib.rs`, `wallet.rs`, `main.rs` are
a separate native package and do not change production dependencies. They
include actual firmware wallet source by relative paths, replacing only the
hardware logger. The driver contains two published BIP39 test phrases, accepts
public fixtures on stdin, and exposes actual review facts and encoded addresses.
Host-only test options exercise all legacy signing APIs without context.
It cannot access the device or user seed storage.

## Verification: November 11, 2026

- Production ESP32-S3/M5Stack compile check passed with existing offline tools.
- Five host test functions passed: three trailer tests, 14 unchanged KSPT
  self-tests and 24 unchanged BIP32/BIP39/Schnorr/sighash self-tests (41 checks).
- 123 actual-firmware signing rounds passed, including separate recovery seed,
  receive/change recovery, indices 0/19/20/511/65,536/2,147,483,647, both contract
  generations, legacy cancellation-only policy, up to five approved addresses
  and DAA encoding boundaries. Every review model matched expected facts.
- All 123 finalized transactions passed pinned production Rusty Kaspa v2.1.0
  script execution at 01b532e8b553523216471682649693af92f0fd16.
- 382 invalid requests rejected, including opcode mutations with matching
  recomputed P2SH hashes, substituted redeems, fixed-destination changes,
  legacy floor violations, invalid curve keys, missing context through all
  four legacy signing APIs, and malformed contexts/paths/networks.
- 123 changed returned paths and 123 changed returned networks rejected.
- Actual legacy funding, genuine P2SH multisig and another covenant each passed;
  eight old-format known-vault requests rejected as required.
- Companion app: 65 runtime tests, all 22 consensus tests (fixture test enabled),
  35 selected iOS simulator tests, and installed-WASM policy/version regressions.

Reproduction commands and fuller limits are in the companion app's
`Runtime/kassee/COVENANT_HARDWARE_SIGNING.md`. Physical screen layout, camera/QR,
seed-manager interaction, memory conditions, live-node relay/contextual
maturity, and complete Testnet lifecycles remain unverified. App QR integration was pending at this firmware checkpoint; see the later
companion update below. Mainnet stays disabled; its delayed finalizer retains the
existing Testnet-only guard until the mainnet integration scope.


## Companion app QR integration (same branch, later batch)

No production firmware source changed in this batch. The iOS app now exposes
Testnet hardware funding and vault spending/recovery through the existing QR
screens, binds signed returns to the prepared PSKB, and returns to authenticated
broadcast/recording. Public account/path selection is checked before QR creation;
recovery needs no phone seed. App tests: 36 selected simulator tests, 65 native
runtime tests, 22 production-consensus tests with all 123 firmware fixture cases,
and 246 SVG/reassembly checks using modeled transport envelopes.

Physical camera/device testing and firmware build/upgrade are still pending.
Funding shows address/amount rather than full output-contract policy. The user
explicitly chose to keep app descriptor/address verification, so no additional
funding-policy firmware logic is required. This is the accepted trust boundary.
See the companion COVENANT_HARDWARE_SIGNING.md for current details and QA steps.

Confirmed next device prerequisite: generic funding review still encodes addresses
with the mainnet `kaspa` prefix/checksum, so full Testnet address comparison does
not match the app. Correct funding network display/context before physical
funding QA. The v5 spending renderer already handles the selected network. This
is not additional funding-policy review; that remains app-side by user choice.
No firmware source change for this display issue has been made yet.

## Funding network display/context — November 12, 2026

This batch resolves the prerequisite recorded above; it does not add the
funding-policy review the user declined. Both branches remain isolated from main.

Changes within the existing production-file set:
- `wallet/transaction.rs`: primitive `funding_network` review field, zero for
  legacy; existing zero initialization/clear also clears it.
- `wallet/pskt.rs`: KSPT v6 = v3 plus network byte after flags (0 mainnet,
  1 Testnet 10). Restrict to standard P2PK inputs, P2PK/P2SH outputs, native
  version 0/1, no payload/gas/stealth/redeem/vault context, strict trailer end
  and binding indexes/duplicates. Preserve context in v6 responses; existing
  generic signed serializer delegates only when explicit context is present.
- `handlers/camera_loop.rs`: route v6 through the partial-transaction parser
  and show request rejection rather than treating it as a legacy transaction.
- `wallet/address.rs`: additive typed network encoder for P2PK/P2SH; v5 P2PK
  helper delegates to it. Old encoders and their callers remain unchanged.
- `ui/screens.rs`: explicit-context funding outputs use network address encoding;
  Testnet funding review amounts/fees use TKAS.
- `ui/redraw.rs`: explicit Testnet funding confirmation uses TKAS.

Host-only changes: main accepts v6 and exposes production-encoded funding output
addresses. A new address regression test covers unchanged address vectors and
old/new mainnet P2PK/P2SH equality. The companion's funding-network suite runs
actual active-seed standard-input signing and canonical return verification.
No seed manager/storage, key derivation, Schnorr, sighash, ordinary signing
algorithm, production dependency or release configuration changed in this batch.

Verification: 6 host test functions pass; production ESP32-S3 compile passes;
8 actual-firmware funding rounds (both networks; time V1/V2, protected V2/V3)
match runtime destination/change addresses and verify returned signatures.
25 malformed/unsupported requests or changed/downgraded returns are rejected.
Invalid metadata values and v4/context conflict are also rejected. All previous
123 vault signing rounds, 382 invalid requests, 246 returned path/network
mutations, legacy transport and policy/version suites pass. Companion: 65 native,
22 pinned-consensus (all 123 fixtures), 36 selected iOS tests pass.

Network context is request/return review metadata, not consensus-signed data or
proof of network membership. Companion mainnet remains disabled. No physical
M5 test, release signing, flashing, broadcast, commit or push occurred. Device
QA remains deferred until implementation is complete. Build/upgrade preparation,
physical camera/screens, live node acceptance and complete lifecycles remain gates.
