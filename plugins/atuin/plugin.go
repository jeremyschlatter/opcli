// Package atuin is a shell plugin for Atuin (shell history sync), which has
// none upstream. It is laid out like the upstream ones.
//
// The plugin only does anything for `atuin login` and `atuin register`: those
// are the only commands that take secrets from outside. Afterwards atuin keeps
// what it needs itself (the encryption key in a file, the session token in a
// database), and its long-running daemon reads both. So unlike most plugins,
// this one doesn't get the secrets off the disk. What it does is log a new
// machine in without typing a password or pasting a key.
package atuin

import (
	"context"
	"slices"
	"strings"

	"github.com/1Password/shell-plugins/sdk"
	"github.com/1Password/shell-plugins/sdk/importer"
	"github.com/1Password/shell-plugins/sdk/needsauth"
	"github.com/1Password/shell-plugins/sdk/schema"
	"github.com/1Password/shell-plugins/sdk/schema/credname"
	"github.com/1Password/shell-plugins/sdk/schema/fieldname"
)

const encryptionKey = sdk.FieldName("Encryption Key")

func New() schema.Plugin {
	return schema.Plugin{
		Name: "atuin",
		Platform: schema.PlatformInfo{
			Name:     "Atuin",
			Homepage: sdk.URL("https://atuin.sh"),
		},
		Credentials: []schema.CredentialType{{
			Name:    credname.LoginDetails,
			DocsURL: sdk.URL("https://docs.atuin.sh/cli/reference/account/"),
			Fields: []schema.CredentialField{
				{
					Name:                fieldname.Username,
					MarkdownDescription: "Username of the Atuin sync account. Passed to `atuin login` as `--username`.",
					AlternativeNames:    []string{"username"},
					Optional:            true,
				},
				{
					Name:                fieldname.Password,
					MarkdownDescription: "Password of the Atuin sync account.",
					AlternativeNames:    []string{"password"},
					Secret:              true,
				},
				{
					Name:                encryptionKey,
					MarkdownDescription: "Key that encrypts the synced history: the output of `atuin key`, or the contents of the key file.",
					AlternativeNames:    []string{"encryption key", "Key", "key"},
					Secret:              true,
				},
			},
			DefaultProvisioner: provisioner{},
			// The key file holds the key in one of the two forms `atuin login`
			// accepts (the other is the words `atuin key` prints). It is in
			// ~/.atuin/data, or for installs older than that, ~/.local/share/atuin.
			Importer: importer.TryAll(importKeyFile("~/.atuin/data/key"), importKeyFile("~/.local/share/atuin/key")),
		}},
		Executables: []schema.Executable{{
			Name:    "Atuin CLI",
			Runs:    []string{"atuin"},
			DocsURL: sdk.URL("https://docs.atuin.sh"),
			// Everything else must run untouched, and fast: the shell runs
			// atuin before and after every command.
			NeedsAuth: needsauth.IfAll(
				needsauth.NotForHelp(),
				needsauth.IfAny(
					needsauth.ForCommand("login"),
					needsauth.ForCommand("register"),
					needsauth.ForCommand("account", "login"),
					needsauth.ForCommand("account", "register"),
				),
			),
			Uses: []schema.CredentialUsage{{Name: credname.LoginDetails}},
		}},
	}
}

func importKeyFile(path string) sdk.Importer {
	return importer.TryFile(path, func(ctx context.Context, contents importer.FileContents, in sdk.ImportInput, out *sdk.ImportAttempt) {
		out.AddCandidate(sdk.ImportCandidate{Fields: map[sdk.FieldName]string{encryptionKey: strings.TrimSpace(string(contents))}})
	})
}

type provisioner struct{}

func (provisioner) Provision(ctx context.Context, in sdk.ProvisionInput, out *sdk.ProvisionOutput) {
	args := out.CommandLine[1:]
	if args[0] == "account" {
		args = args[1:]
	}
	// These are the variables atuin documents for unattended logins. (They are
	// also ones it never copies into its daemon's launchd plist, unlike the
	// rest of ATUIN_*.) `atuin register` makes a new key and ignores ours.
	out.AddEnvVar("ATUIN_PASSWORD", in.ItemFields[fieldname.Password])
	out.AddEnvVar("ATUIN_ENCRYPTION_KEY", in.ItemFields[encryptionKey])
	// There is no variable for the username. Only `login` gets it: `register`
	// is for an account that doesn't exist yet, under a name still to choose.
	if username := in.ItemFields[fieldname.Username]; username != "" && args[0] == "login" &&
		!slices.ContainsFunc(args, func(arg string) bool { return strings.HasPrefix(arg, "-u") || strings.HasPrefix(arg, "--username") }) {
		out.AddArgs("--username", username)
	}
}

func (provisioner) Deprovision(ctx context.Context, in sdk.DeprovisionInput, out *sdk.DeprovisionOutput) {
}

func (provisioner) Description() string {
	return "Provision environment variables: ATUIN_PASSWORD, ATUIN_ENCRYPTION_KEY"
}
