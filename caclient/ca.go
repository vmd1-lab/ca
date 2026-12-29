// Package caclient is the client side of the vmd1 personal trust root: the offline ceremonies and the commands behind
// `vmd1 ca`. It has no dependency on the vmd1 CLI; vmd1-cli maps Commands() onto its own command framework. It shells out
// to `step`, `ssh-keygen`, `openssl` and `gpg` rather than reimplementing any cryptography; see wiki:docs/design.md.
package caclient

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

const defaultDir = "~/.vmd1/ca"

// Runner runs an external command with its stdio connected through: stdout/stderr go to out/errw, and stdin is the
// process's own (step and gpg prompt for passphrases interactively). Tests replace it to assert on argv without
// touching a real key.
type Runner func(ctx context.Context, out, errw io.Writer, name string, args ...string) error

func execRunner(ctx context.Context, out, errw io.Writer, name string, args ...string) error {
	c := exec.CommandContext(ctx, name, args...)
	c.Stdin, c.Stdout, c.Stderr = os.Stdin, out, errw
	return c.Run()
}

type ca struct {
	run Runner
}

// Env is what a command gets from its host CLI.
type Env struct {
	Out, Err io.Writer
	Getenv   func(string) string
}

// Command is a leaf (Run set) or a group (Commands set).
type Command struct {
	Name, Summary, Usage string
	Run                  func(ctx context.Context, env *Env, args []string) error
	Commands             []Command
}

// UsageError is a usage mistake; the host CLI should show help for the command.
type UsageError struct{ Msg string }

func (e UsageError) Error() string { return e.Msg }

// Summary describes the command group as a whole.
const Summary = "vmd1's personal trust root: X.509 CA, SSH CA, GPG identity, image signing"

// Commands builds the command tree. run is injectable for tests; nil shells out for real.
func Commands(run Runner) []Command {
	if run == nil {
		run = execRunner
	}
	c := &ca{run: run}
	return []Command{
		{Name: "init", Summary: "create the CA and upload the server keys (rerun to retry; --replace rotates them)", Usage: "--vault URL --ca-url URL --ocsp-url URL [--dns NAME...] [--name N --email E] [--replace] [--password-file F] [--root-password-file F] [--dir D]", Run: c.init},
		{Name: "root", Summary: "the offline X.509 root CA", Commands: []Command{
			{Name: "create", Summary: "generate only the root (e.g. on an air-gapped machine, before init)", Usage: "<name> [--password-file F] [--dir D]", Run: c.rootCreate},
		}},
		{Name: "issue", Summary: "issue a certificate through step-ca", Commands: []Command{
			{Name: "tls", Summary: "TLS certificate for HTTPS or mTLS", Usage: "<domain> [--san host...] [--not-after 720h] [--password-file F] [--dir D]", Run: c.issueTLS},
			{Name: "code-signing", Summary: "certificate for application or OS image signing", Usage: "<name> [--not-after 8760h] [--password-file F] [--dir D]", Run: c.issueCodeSigning},
			{Name: "ssh-host", Summary: "SSH host certificate", Usage: "<host> [--principal P...] [--not-after 8760h] [--password-file F] [--dir D]", Run: c.issueSSHHost},
			{Name: "ssh-user", Summary: "SSH user certificate", Usage: "<user> [--principal P...] [--not-after 16h] [--no-password] [--password-file F] [--dir D]", Run: c.issueSSHUser},
		}},
		{Name: "revoke", Summary: "revoke a certificate: ledger (OCSP) and step-ca (no renewal)", Usage: "<cert.crt|serial> [--reason N] [--password-file F] [--dir D]", Run: c.revoke},
		{Name: "sign-image", Summary: "detached signature over any file (app binary, release artifact, OS image)", Usage: "<file> --key K", Run: c.signImage},
		{Name: "verify-image", Summary: "verify the signing cert chains to the root, then the signature", Usage: "<file> <sig> --crt C [--dir D]", Run: c.verifyImage},
		{Name: "gpg", Summary: "the vmd1 GPG master key and subkeys", Commands: []Command{
			{Name: "init", Summary: "generate the offline GPG master key and a revocation cert", Usage: "<name> <email> [--dir D]", Run: c.gpgInit},
			{Name: "subkey-add", Summary: "add a signing or encryption subkey (move it to a YubiKey afterward)", Usage: "<keyid> sign|encrypt", Run: c.gpgSubkeyAdd},
		}},
		{Name: "trust", Summary: "fingerprints of the roots, and local trust", Commands: []Command{
			{Name: "fingerprint", Summary: "print root CA, SSH CA and GPG fingerprints", Usage: "[--gpg-key K] [--dir D]", Run: c.trustFingerprint},
			{Name: "install", Summary: "install the root CA cert into this machine's trust store", Usage: "[--dir D]", Run: c.trustInstall},
		}},
	}
}

// dir resolves the CA working directory: --dir, else $VMD1_CA_DIR, else ~/.vmd1/ca.
func dir(env *Env, args []string) (string, []string) {
	d := env.Getenv("VMD1_CA_DIR")
	if d == "" {
		d = defaultDir
	}
	v, rest := flagValue(args, "--dir")
	if v != "" {
		d = v
	}
	if d == defaultDir {
		if home, err := os.UserHomeDir(); err == nil {
			d = filepath.Join(home, ".vmd1", "ca")
		}
	}
	return d, rest
}

func path(d string, parts ...string) string { return filepath.Join(append([]string{d}, parts...)...) }

func mkdir(d string) error { return os.MkdirAll(d, 0o700) }
