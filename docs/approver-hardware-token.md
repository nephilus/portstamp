# Approver hardware token (YubiKey): question for the owner

**Status:** question for review, not a decision and not authorization. No YubiKey is attached to
this host, so nothing below is tested against hardware; no token, PIV, PKCS#11 or FIDO2 code
exists in the repository today. The firmware check is the operator's step (`ykman info`).

## What the code binds today, and what it does not

Three separate Ed25519 signing authorities exist, each with its own provisioned key; they are not
one identity.

- **Approver decisions** — waiver, release and the device allowlist — are pinned by
  `waiver_trust`, `release_trust` and `device_trust` in jobd, and by the broker's own allowlist
  trust. Those files name `policy_id`, a free-text `approver` label and `public_key_pem`; waiver
  also lists file classes, release also lists destinations, and the device trust also lists ports.
  The digests are split across two records: the request holds the SHA-256 of the trust bytes as
  `policy_sha256` and the pinned key digest as `approver_key_sha256`; the decision holds the
  `policy_id` and the DER SubjectPublicKeyInfo digest as `key_sha256`, which the import requires to
  be the same key; waiver and release keep the same split. The device receipt carries the
  request's `policy_sha256` and `approver_key_sha256` beside the decision's digest, label and
  importing uid.
- **ST audit clearances** use `audit_trust`, which pins only the `st` account name and
  `public_key_pem` — no policy id and no approver label. The role matrix reserves
  `AuditClearanceImport` for the configured ST account, which must differ from the operator,
  approver, uploader and daemon accounts.
- **Signed definitions bundles** are verified in `src/definitions.rs` against a verification key
  provisioned in the definitions store, not an approver trust file.

All three assert an Ed25519 SubjectPublicKeyInfo (OID 1.3.101.112, 32 key bytes) exactly and run
`/usr/bin/openssl pkeyutl -verify -rawin -pubin -keyform DER` over the exact UTF-8 body; the shared
primitive is not a shared role. Signature encodings differ by channel: the signature files the CLIs
read are exactly 64 raw bytes (`portstamp-waiver`, `portstamp-device-allowlist`,
`portstamp-audit`), while the RPC fields (`WaiverImport`, `ReleaseImport`,
`DeviceAllowlistImport`, `AuditClearanceImport`) carry 128 lowercase hex digits, and the ledger
stores hex.

Approver admission is by `SO_PEERCRED`: only the approver account may import an approver decision,
and the ledger records `imported_by_uid` beside the signer label, key digest and signature. Waiver
and release decisions are signed inside the approver console with `openssl pkeyutl -sign -rawin`
from an unencrypted Ed25519 PEM key owned by the approver account, mode 0400 or 0600, passed over
fd 0; the console expects exactly 64 bytes. Device-allowlist decisions and audit clearances are
signed off this host and imported as the exact body plus a 64-byte signature file — the first under
the approver authority, the second under the ST authority.

So for approver decisions the model binds: those exact bytes to that pinned key, and the import to
the approver account.
It does not bind anything to a human being. It cannot tell a human with the key from a script or
malware in the same account, cannot prove the approver read what was signed, and cannot prove
presence at a time or place. The approver label is free text. Today's signing key is protected only
by file ownership and mode, and is used unencrypted because OpenSSL is invoked non-interactively.
The ST clearance and definitions keys are different authorities, held by different roles.

## PIV reality

YubiKey PIV keeps the private key on the token and signs after a PIN (and, if set, a touch). PIV
Ed25519 exists only on firmware 5.7 and later; older YubiKey 5 devices expose P-256 and RSA in PIV
and support Ed25519 only through OpenPGP, which the current code does not use.

P-256 **approver** keys would need ECDSA verification in the approver verifiers only:
`waiver_trust.rs`, `release_trust.rs`, `device_trust.rs` and `mediad/allowlist.rs` (the broker's
copy of the device body). Each must accept a P-256 SPKI (OID 1.2.840.10045.2.1 with curve
1.2.840.10045.3.1.7), handle a DER ECDSA signature (variable, typically 70–72 bytes) instead of a
fixed 64-byte one, pin the digest `pkeyutl -rawin` uses for EC (SHA-256), and relax the 128-hex
checks on the protocol fields and in the ledger. The two console signers and the two approver CLI
readers (`portstamp-waiver`, `portstamp-device-allowlist`) change with them, as do the test
fixtures that mint Ed25519 keys with OpenSSL. Signing moves from a PEM file to PKCS#11 (`ykcs11`)
or an OpenSSL provider, so the console's fd-0 `-inkey` path no longer applies. **Estimate
[INFERENCE]:** roughly 200–350 changed lines across about ten files, mostly mechanical, plus
fixture work. No signed-body format tag changes, because the body is unchanged; the trust file
would either declare the key type or the module would detect it from the SPKI OID.

`audit_trust.rs` and `src/definitions.rs` are separate authorities: same Ed25519 primitive, but
they verify the ST clearance and the definitions bundle. Moving the approver key to P-256 does not
require changing them; migrating them is a separate decision if those keys also move.

## Placement options

1. **Token holds the approver signing key** (PIV slot, PIN and touch policy), operator needs
   nothing extra. Defends key exfiltration from the appliance or its backups, and signing without
   the physical token and its PIN. Does not defend: malware in the approver account asking the
   attached token to sign, a captured PIN typed on a compromised host, a substituted trust file by
   root, token-plus-PIN theft, or what the human actually read. With firmware 5.7+ Ed25519 only the
   signing path changes; with older firmware it needs the P-256 work above.
2. **Token as login 2FA on the approver account only, key still on disk.** Defends remote and
   password-only credential theft to that account. Does not defend local root/malware in the
   account, an offline copy of the PEM key, or signing by anything running as that account. No code
   change.
3. **Token-based 2FA on every account** (operator, approver, uploader, ST). Defends credential
   theft across all roles, including the operator who captures device requests. Does not defend a
   compromised host or account, key-file exfiltration, or the approver's judgement. Cost is tokens
   and a recovery ceremony for every role; this is deployment policy (`portstamp-bootc`), not a
   change here.

## Recommendation and deferrals

Recommend **option 1 for the approver key**, after `ykman info` confirms PIV Ed25519 firmware. On
older firmware, either keep the approver key off the appliance as today (option 2 as a login
control only), or fund the P-256 work in the PIV section before moving the key. The ST clearance
and definitions authorities are unaffected unless they are migrated separately. Option 3 is a
deployment-wide account policy; it does not move the signing key, so it changes what a stolen
credential can do, not what a receipt proves.

Deferred: no hardware is attached or tested; no PC/SC, PKCS#11, provider or FIDO2 integration; no
attestation that a named human approved; no key rotation, backup or recovery ceremony; no change to
trust formats or modules. This note records no decision.
