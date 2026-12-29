# vmd1-ca

vmd1's personal certification authority (Vivaan Modi): HTTPS and mTLS certificates, SSH certificates, application and OS
image signing, and a GPG identity.

- `caclient/`: the commands behind `vmd1 ca`, imported by [vmd1-cli](https://github.com/vmd1-lab/cli).
- `cmd/vmd1-ca/`: the server binary (`vault`, `fetch`, `ocsp`), with `internal/vault` and `internal/ocspd`.
- `deploy/`: Kubernetes manifests for the `pki` namespace (ca-vault, step-ca, OCSP).
- `wiki:docs/design.md`: how it works, what protects what, and known limits.

State: built and tested locally end to end. **Not deployed, no image published, no real keys generated.**

## Set up

1. Build and push `registry.kmnet.uk/vmd1-ca:v0.1.0` (`docker buildx build --platform linux/amd64,linux/arm64 --push`).
2. `kubectl apply -k deploy/`, then add the DNS record for `ocsp.vmd1.dev`. step-ca waits in its init container until step 3.
3. On your own machine (needs `step`, `openssl`, `gpg`):

   ```bash
   vmd1 ca init --vault https://ca-vault.<tailnet>.ts.net --ca-url https://step-ca.<tailnet>.ts.net:9000 --ocsp-url http://ocsp.vmd1.dev
   ```

   Add `--name "Vivaan Modi" --email you@example.com` to create the GPG master key too. You choose two passwords: the root
   key's and the provisioner's.
4. `kubectl apply -f ~/.vmd1/ca/clusterissuer.yaml` for cert-manager, then `vmd1 ca trust install`.
5. Move `~/.vmd1/ca/root.key` and `server/` offline. Back up the `ca-vault-keys` Secret: without it the vault is unreadable.

## Use

```bash
vmd1 ca issue tls app.vmd1.lab --san app.vmd1.lab   # 30 days; HTTPS or mTLS
vmd1 ca issue code-signing edge-node-image          # 1 year
vmd1 ca issue ssh-host zeus-01                      # 1 year
vmd1 ca issue ssh-user vivaan --principal root      # 16 hours
vmd1 ca sign-image image.raw --key ~/.vmd1/ca/certs/edge-node-image.key
vmd1 ca verify-image image.raw image.raw.sig --crt ~/.vmd1/ca/certs/edge-node-image.crt
vmd1 ca revoke ~/.vmd1/ca/certs/app.vmd1.lab.crt --reason 1
vmd1 ca help
```

Files live under `--dir` / `VMD1_CA_DIR` (default `~/.vmd1/ca`).

## Test

```bash
go test ./...
STEPCA_BIN=/path/to/step-ca go test -tags e2e ./e2e
```

The end-to-end test runs the real `step`, `step-ca`, vault and OCSP responder with throwaway keys in a temporary directory.
It needs `openssl`, `ssh-keygen` and `gpg`, and a free port 80 for the ACME check (skipped otherwise).
