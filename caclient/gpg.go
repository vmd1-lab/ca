package caclient

import (
	"context"
	"fmt"
	"os"
)

// gpgInit generates the offline GPG master key (certify-only, Ed25519) via `gpg --batch --generate-key`, then
// exports its public key and a revocation cert into dir. Run this offline, same as `ca root create`; afterward use
// `ca gpg subkey-add` for the signing/encryption subkeys that actually get used day to day (then move those to a
// YubiKey — this tool doesn't do that part, `gpg --edit-key` / `keytocard` does).
func (c *ca) gpgInit(ctx context.Context, env *Env, args []string) error {
	d, args := dir(env, args)
	if len(args) != 2 {
		return UsageError{Msg: "need two arguments: the key's real name and email"}
	}
	name, email := args[0], args[1]
	if err := mkdir(d); err != nil {
		return err
	}
	params := path(d, ".gpg-gen-params")
	batch := fmt.Sprintf(`%%echo generating vmd1 GPG master key for %s
Key-Type: eddsa
Key-Curve: ed25519
Key-Usage: cert
Name-Real: %s
Name-Email: %s
Expire-Date: 2y
%%ask-passphrase
%%commit
%%echo done
`, name, name, email)
	if err := os.WriteFile(params, []byte(batch), 0o600); err != nil {
		return err
	}
	defer os.Remove(params)
	if err := c.run(ctx, env.Out, env.Err, "gpg", "--batch", "--generate-key", params); err != nil {
		return err
	}
	if err := c.run(ctx, env.Out, env.Err, "gpg", "--armor", "--output", path(d, "gpg-master.pub.asc"), "--export", email); err != nil {
		return err
	}
	return c.run(ctx, env.Out, env.Err, "gpg", "--armor", "--output", path(d, "gpg-master.revocation.asc"),
		"--gen-revoke", email)
}

// gpgSubkeyAdd adds a signing or encryption subkey to an existing master key with `gpg --quick-add-key`. Move the
// result to a hardware token afterward (`gpg --edit-key <keyid>` then `key N` / `keytocard`) for daily use.
func (c *ca) gpgSubkeyAdd(ctx context.Context, env *Env, args []string) error {
	_, args = dir(env, args)
	if len(args) != 2 {
		return UsageError{Msg: "need two arguments: the master key's fingerprint/id, and sign or encrypt"}
	}
	keyid, role := args[0], args[1]
	// ed25519 (EdDSA) signs; it can't encrypt, so an encryption subkey needs the matching ECDH curve, cv25519.
	algoUsage := map[string]struct{ algo, usage string }{
		"sign":    {"ed25519", "sign"},
		"encrypt": {"cv25519", "encr"},
	}
	au, ok := algoUsage[role]
	if !ok {
		return UsageError{Msg: "second argument must be sign or encrypt"}
	}
	return c.run(ctx, env.Out, env.Err, "gpg", "--quick-add-key", keyid, au.algo, au.usage, "1y")
}
