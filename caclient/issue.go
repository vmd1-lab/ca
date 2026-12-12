package caclient

import (
	"context"
	"slices"
)

// issue runs step against step-ca with the provisioner password (prompted unless --password-file is given).
func (c *ca) issue(ctx context.Context, env *Env, d, password, provisionerName, sub string, argv []string) error {
	_, remote, err := load(d)
	if err != nil {
		return err
	}
	if err := mkdir(path(d, sub)); err != nil {
		return err
	}
	argv = append(argv, "--provisioner", provisionerName)
	argv = append(argv, remote...)
	if password != "" {
		argv = append(argv, "--provisioner-password-file", password)
	}
	return c.run(ctx, env.Out, env.Err, "step", argv...)
}

func (c *ca) x509(ctx context.Context, env *Env, args []string, provisionerName, life string) error {
	d, args := dir(env, args)
	password, args := flagValue(args, "--password-file")
	dd, args := lifetime(args, life)
	sans, args := repeated(args, "--san")
	if len(args) != 1 || !safeName(args[0]) {
		return UsageError{Msg: "need exactly one argument: the name (no slashes)"}
	}
	name := args[0]
	argv := []string{"ca", "certificate", name, path(d, "certs", name+".crt"), path(d, "certs", name+".key"), "--not-after", dd}
	for _, s := range sans {
		argv = append(argv, "--san", s)
	}
	return c.issue(ctx, env, d, password, provisionerName, "certs", argv)
}

func (c *ca) issueTLS(ctx context.Context, env *Env, args []string) error {
	return c.x509(ctx, env, args, provisioner, "720h")
}

func (c *ca) issueCodeSigning(ctx context.Context, env *Env, args []string) error {
	return c.x509(ctx, env, args, codeSignProvisoner, "8760h")
}

func (c *ca) ssh(ctx context.Context, env *Env, args []string, host bool, life string) error {
	d, args := dir(env, args)
	password, args := flagValue(args, "--password-file")
	dd, args := lifetime(args, life)
	principals, args := repeated(args, "--principal")
	noPassword := slices.Contains(args, "--no-password")
	args = slices.DeleteFunc(args, func(a string) bool { return a == "--no-password" })
	if len(args) != 1 || !safeName(args[0]) {
		return UsageError{Msg: "need exactly one argument: the name (no slashes)"}
	}
	name := args[0]
	argv := []string{"ssh", "certificate", name, path(d, "ssh", name), "--not-after", dd, "--no-agent"}
	if host {
		argv = append(argv, "--host")
	}
	if host || noPassword { // sshd cannot type a passphrase
		argv = append(argv, "--no-password", "--insecure")
	}
	for _, p := range principals {
		argv = append(argv, "--principal", p)
	}
	return c.issue(ctx, env, d, password, provisioner, "ssh", argv)
}

func (c *ca) issueSSHHost(ctx context.Context, env *Env, args []string) error {
	return c.ssh(ctx, env, args, true, "8760h")
}

func (c *ca) issueSSHUser(ctx context.Context, env *Env, args []string) error {
	return c.ssh(ctx, env, args, false, "16h")
}

func safeName(s string) bool {
	return s != "" && s[0] != '-' && s != "." && s != ".." && !slices.Contains([]rune(s), '/')
}

// repeated extracts every occurrence of flag and its value from args, preserving order.
func repeated(args []string, flag string) (vals, rest []string) {
	for i := 0; i < len(args); i++ {
		if args[i] == flag && i+1 < len(args) {
			vals = append(vals, args[i+1])
			i++
			continue
		}
		rest = append(rest, args[i])
	}
	return vals, rest
}
