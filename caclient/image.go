package caclient

import (
	"context"
	"os"
)

// signImage writes a detached SHA-256 signature (<file>.sig) over file using a code-signing key (see `ca issue
// code-signing`), with `openssl dgst -sign`. This is the step for "sign the edge-node image" in the design doc.
func (c *ca) signImage(ctx context.Context, env *Env, args []string) error {
	_, args = dir(env, args)
	key, args := flagValue(args, "--key")
	if len(args) != 1 {
		return UsageError{Msg: "need exactly one argument: the file to sign"}
	}
	if key == "" {
		return UsageError{Msg: "--key <code-signing key> is required (see `ca issue code-signing`)"}
	}
	file := args[0]
	return c.run(ctx, env.Out, env.Err, "openssl", "dgst", "-sha256", "-sign", key, "-out", file+".sig", file)
}

// verifyImage checks a detached signature against the public key embedded in a code-signing cert. openssl can't
// verify straight against a cert, so this pulls the cert's public key into a temp file first.
func (c *ca) verifyImage(ctx context.Context, env *Env, args []string) error {
	d, args := dir(env, args)
	crt, args := flagValue(args, "--crt")
	if len(args) != 2 {
		return UsageError{Msg: "need two arguments: the file and its .sig"}
	}
	if crt == "" {
		return UsageError{Msg: "--crt <code-signing cert> is required"}
	}
	file, sig := args[0], args[1]
	if err := mkdir(d); err != nil {
		return err
	}
	// The signer must chain to our root; openssl verify reads extra certs (leaf + intermediate) from the same file.
	if err := c.run(ctx, env.Out, env.Err, "openssl", "verify", "-CAfile", path(d, "root.crt"), "-untrusted", crt, "-purpose", "any", crt); err != nil {
		return err
	}
	pub := path(d, ".tmp-verify-pubkey.pem")
	defer os.Remove(pub)
	if err := c.run(ctx, env.Out, env.Err, "openssl", "x509", "-in", crt, "-pubkey", "-noout", "-out", pub); err != nil {
		return err
	}
	return c.run(ctx, env.Out, env.Err, "openssl", "dgst", "-sha256", "-verify", pub, "-signature", sig, file)
}

// flagValue extracts a single "--flag value" pair from args.
func flagValue(args []string, flag string) (string, []string) {
	var v string
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		if args[i] == flag && i+1 < len(args) {
			v = args[i+1]
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	return v, rest
}
