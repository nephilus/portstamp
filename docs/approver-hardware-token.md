# Approver hardware token (YubiKey): question for the owner

**Status:** question for review, not a decision and not authorization. No YubiKey is attached to
this host, so nothing below is tested against hardware; no token, PIV, PKCS#11 or FIDO2 code
exists in the repository today. The firmware check is the operator's step (`ykman info`).

## What the code binds today, and what it does not

Each approver capability is pinned by a trust file: `waiver_trust`, `release_trust`,
`audit_trust` and `device_trust` in jobd, and the broker's own allowlist trust. A trust file names
`policy_id`, a free-text `approver` label and a `public_key_pem`; jobd records the SHA-256 of the
trust bytes and of the DER SubjectPublicKeyInfo as `policy_sha256` and `key_sha256` on every
imported decision.

Every verifier asserts an Ed25519 SubjectPublicKeyInfo (OID 1.3.101.112, 32 key bytes) exactly,
requires a raw 64-byte detached signature (128 lowercase hex), and runs
`/usr/bin/openssl pkeyutl -verify -rawin -pubin -keyform DER` over the exact UTF-8 body:
`src/bin/jobd/{waiver,release,audit,device}_trust.rs` and `src/bin/mediad/allowlist.rs`; the signed
definitions bundle in `src/definitions.rs` makes the same three assumptions. Import admission is by
`SO_PEERCRED`: only the configured approver account may import, and the ledger records
`imported_by_uid` beside the signer label, key digest and signature bytes.

Waiver and release decisions are signed inside the approver console with
`openssl pkeyutl -sign -rawin` from an unencrypted Ed25519 PEM key owned by the approver account,
mode 0400 or 0600, passed over fd 0; the console expects exactly 64 bytes. Device-allowlist and
audit-clearance decisions are signed off this host and imported as the exact body plus a 64-byte
signature file.

So the model binds: those exact bytes to that pinned key, and the import to the approver account.
It does not bind anything to a human being. It cannot tell a human with the key from a script or
malware in the same account, cannot prove the approver read what was signed, and cannot prove
presence at a time or place. The approver label is free text. Today's signing key is protected only
by file ownership and mode, and is used unencrypted because OpenSSL is invoked non-interactively.

## PIV reality

YubiKey PIV keeps the private key on the token and signs after a PIN (and, if set, a touch). PIV
Ed25519 exists only on firmware 5.7 and later; older YubiKey 5 devices expose P-256 and RSA in PIV
and support Ed25519 only through OpenPGP, which the current code does not use.

P-256 approver keys would therefore need ECDSA verification in every verifier: accept a P-256 SPKI
(OID 1.2.840.10045.2.1 with curve 1.2.840.10045.3.1.7), replace the fixed 64-byte check with DER
ECDSA signature handling (variable, typically 70–72 bytes), pin the digest `pkeyutl -rawin` uses
for EC (SHA-256), and relax the 128-hex length checks in the ledger and the three CLI signature
readers. Signing moves from a PEM file to PKCS#11 (`ykcs11`) or an OpenSSL provider, so the
console's fd-0 `-inkey` path no longer applies. **Estimate [INFERENCE]:** six verification sites,
two console signers, three CLI readers, ledger length checks and test fixtures that generate keys
with OpenSSL — roughly 300–500 changed lines across about a dozen files, mostly mechanical, plus
fixture work. No signed-body format tag needs to change, because the body is unchanged; the trust
file would either declare the key type or the module would detect it from the SPKI OID.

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
control only), or fund the P-256 work in the PIV section before moving the key. Option 3 is a
deployment-wide account policy; it does not move the signing key, so it changes what a stolen
credential can do, not what a receipt proves.

Deferred: no hardware is attached or tested; no PC/SC, PKCS#11, provider or FIDO2 integration; no
attestation that a named human approved; no key rotation, backup or recovery ceremony; no change to
trust formats or modules. This note records no decision.
