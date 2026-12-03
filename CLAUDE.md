@README.md

NOTE: The release signing key is not kept on my Mac, and an unsigned local build of opcli can't reach its keychain items. `make test` runs unsigned, against the test fixtures, with credentials kept in files. To try a build against my real vaults, run `make sign`: it pipes the key from 1Password into the signer (I approve that with Touch ID; it needs an installed opcli that can read files, so one after v0.23) and leaves `opcli.app`, to run as `opcli.app/Contents/MacOS/opcli`. Never import the key into a keychain or write it to disk.

NOTE: Always use `make test` to run tests (not `go test ./...`).
