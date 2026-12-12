package caclient

import (
	"context"
	"fmt"
	"runtime"
)

// trustFingerprint prints the fingerprints of all three vmd1 roots (X.509 root CA, SSH CA, GPG master) in one
// shot — this is the output meant for the "one page" (design doc section 3) that cross-references them so anyone
// verifying "is this vmd1's CA" has one place to check against.
func (c *ca) trustFingerprint(ctx context.Context, env *Env, args []string) error {
	d, args := dir(env, args)
	gpgKey, _ := flagValue(args, "--gpg-key")
	fmt.Fprintln(env.Out, "== vmd1 X.509 root CA ==")
	if err := c.run(ctx, env.Out, env.Err, "openssl", "x509", "-in", path(d, "root.crt"), "-noout", "-fingerprint", "-sha256", "-subject"); err != nil {
		return err
	}
	for _, kind := range []string{"host", "user"} {
		fmt.Fprintf(env.Out, "\n== vmd1 SSH %s CA ==\n", kind)
		if err := c.run(ctx, env.Out, env.Err, "ssh-keygen", "-lf", path(d, "ssh_"+kind+"_ca.pub")); err != nil {
			return err
		}
	}
	fmt.Fprintln(env.Out, "\n== vmd1 GPG master key ==")
	argv := []string{"--fingerprint"}
	if gpgKey != "" {
		argv = append(argv, gpgKey)
	}
	return c.run(ctx, env.Out, env.Err, "gpg", argv...)
}

// trustInstall installs the root CA cert into this machine's trust store, so TLS clients here trust *.vmd1.lab
// (or whatever domains you issue under it) without a warning. SSH and GPG trust are distributed separately
// (ssh_ca_key.pub into TrustedUserCAKeys/@cert-authority lines, the GPG pubkey into whatever app needs it) since
// neither has a single OS-wide trust store to install into.
func (c *ca) trustInstall(ctx context.Context, env *Env, args []string) error {
	d, _ := dir(env, args)
	crt := path(d, "root.crt")
	switch runtime.GOOS {
	case "darwin":
		return c.run(ctx, env.Out, env.Err, "security", "add-trusted-cert", "-d", "-r", "trustRoot",
			"-k", "/Library/Keychains/System.keychain", crt)
	case "linux":
		dest := "/usr/local/share/ca-certificates/vmd1-root.crt"
		if err := c.run(ctx, env.Out, env.Err, "cp", crt, dest); err != nil {
			return err
		}
		return c.run(ctx, env.Out, env.Err, "update-ca-certificates")
	default:
		return UsageError{Msg: fmt.Sprintf("don't know how to install a trusted cert on %s; install %s manually", runtime.GOOS, crt)}
	}
}
