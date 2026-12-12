# vmd1 certification authority: design

**Identity:** vmd1 (Vivaan Modi). As built, 2026-12-12; not yet deployed.

## Trust model

GPG and X.509 cannot share a root, so there are separate roots under one name:

| Root | Kept | Covers |
|---|---|---|
| X.509 root CA (20 years) | offline, on your machine | HTTPS, mTLS, application and OS image signing, OCSP |
| SSH host CA, SSH user CA | step-ca (ciphertext in ca-vault) | SSH certificates |
| GPG master key (certify only) | offline | app identities, git and release signing (subkeys, ideally on a YubiKey) |

X.509 chain: root → intermediate (5 years, used by step-ca) → leaves. The root signs the intermediate once, during
`ca init`, and goes back offline. `ca trust fingerprint` prints all the roots' fingerprints together.

## Components (namespace `pki`)

- **ca-vault** (`vmd1-ca vault`): stores the server keys and the revocation ledger on a Longhorn volume
  (`longhorn-single-replica`), AES-256-GCM envelope encrypted, under a key kept in the `ca-vault-keys` Secret. It generates
  that key and two read tokens into the empty Secret on first boot, and refuses to generate a new key over existing data.
  Tailnet-only HTTPS.
- **step-ca** (upstream 0.30.2): issues everything. Provisioners: `vmd1` (JWK; TLS and SSH), `vmd1-codesign` (JWK; code
  signing) and `acme` (cert-manager). An init container (`vmd1-ca fetch`) writes its keys into a memory-backed volume;
  plaintext keys never touch disk. Tailnet and in-cluster only.
- **OCSP responder** (`vmd1-ca ocsp`): public, plain HTTP, read-only. Signs with its own certificate (OCSPSigning, nocheck),
  never with the intermediate key. Refreshes the ledger every 30s and answers "try later" rather than "good" once its copy
  is 15 minutes old.

| Caller | ca-vault access |
|---|---|
| admin token (in `~/.vmd1/ca/admin.token`) | replace the keys, read and add revocations |
| step-ca token | read step-ca's keys |
| OCSP token | read the OCSP key and the ledger |

The first `POST /v1/init` needs no token, so run `ca init` right after deploying; after that only the admin token can
replace the keys.

## `vmd1 ca init`

One command: create the root (or reuse `root.key`), the intermediate, both SSH CA keys, the provisioner key and the OCSP
certificate on your machine, build step-ca's configuration, and upload only the server's keys to ca-vault over HTTPS. It
writes `config.json`, `clusterissuer.yaml` and the SSH CA public keys. The root key, GPG key and provisioner password are
never uploaded. Rerunning after a failure reuses the files already made.

`ca init --replace` rotates everything under the root. Restart step-ca and ocsp afterwards.

## Revocation

`ca revoke` adds the serial to the ledger (which OCSP serves) and tells step-ca to refuse renewal. step-ca's free edition
has no OCSP and only passive revocation, hence the separate responder.

## Known limits

- A certificate revoked through **ACME** (by cert-manager, say) is not added to the ledger; revoke with `ca revoke` too.
- OCSP answers "good" for any serial that is not revoked, including ones never issued.
- **SSH certificate revocation is not enforced** by sshd; keep user certificates short (16h by default).
- No CRL.
- The OCSP certificate expires with the intermediate; rotate with `ca init --replace` before then.
- The Secret-held key protects against a leaked volume, snapshot or backup, not against anyone who can read Secrets in `pki`.
- `verify-image` checks the certificate chain and signature, not revocation.
- ACME HTTP-01 needs step-ca to resolve and reach the names being requested (for example `*.vmd1.lab` in cluster DNS).
- `deploy/` is applied by hand, outside Flux: it does not self-heal.

## Not tested

The container image, the manifests (rendered only) and everything that depends on the cluster: the Secret bootstrap against
the real API, Tailscale exposure, the Traefik priority that keeps OCSP on plain HTTP, network policies and cert-manager.

## Later

- Move GPG subkeys to a YubiKey (`gpg --edit-key`, `keytocard`).
- Publish the root fingerprints in one public place.
