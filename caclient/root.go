package caclient

import (
	"context"
	"errors"
	"io/fs"
	"os"
)

const rootName = "vmd1 Root CA"

// rootCreate generates the root CA. Its key never leaves this machine.
func (c *ca) rootCreate(ctx context.Context, env *Env, args []string) error {
	d, args := dir(env, args)
	pw, args := flagValue(args, "--password-file")
	if len(args) != 1 {
		return UsageError{Msg: "need exactly one argument: the root CA's subject name"}
	}
	return c.createRoot(ctx, env, d, args[0], pw)
}

func (c *ca) createRoot(ctx context.Context, env *Env, d, name, passwordFile string) error {
	if exists(path(d, "root.key")) {
		return errors.New(path(d, "root.key") + " already exists; refusing to overwrite the root")
	}
	if err := mkdir(d); err != nil {
		return err
	}
	argv := []string{"certificate", "create", name, path(d, "root.crt"), path(d, "root.key"),
		"--profile", "root-ca", "--kty", "EC", "--not-after", "175200h"} // 20 years
	if passwordFile != "" {
		argv = append(argv, "--password-file", passwordFile)
	}
	return c.run(ctx, env.Out, env.Err, "step", argv...)
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return !errors.Is(err, fs.ErrNotExist)
}

// days extracts --days D (a duration such as "720h") from args, defaulting to def.
func lifetime(args []string, def string) (string, []string) {
	v, rest := flagValue(args, "--not-after")
	if v == "" {
		v = def
	}
	return v, rest
}
