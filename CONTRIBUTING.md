# Contributing

French or English, as you prefer. For a new feature, open an issue first.

1. Fork or branch from `main`, which only changes through pull requests.
2. Check your work:

   ```sh
   nix fmt
   nix develop -c cargo fmt --all
   nix develop -c cargo clippy --workspace --all-targets -- -D warnings
   nix develop -c cargo test --workspace
   nix build -L .#checks.x86_64-linux.openings   # the VM tests your change touches
   ```

   For the packages of the other distributions, `nix run .#test-linux-packages -- debian-13` installs them in a real one. It needs KVM and the Internet.

3. Open the pull request. The `ok` check must pass: it covers the code, and every VM test unless only documents, the site or the Android app change.

A change in behavior comes with a VM test in [nix/tests](nix/tests). The terms to use are in [GLOSSARY.md](GLOSSARY.md), and the design decisions in [docs/adr](docs/adr).

Your commits will show their e-mail address: GitHub can give you a [private one](https://docs.github.com/en/account-and-profile/how-tos/email-preferences/setting-your-commit-email-address).

## Publishing a version

Open a pull request that changes `version` in `Cargo.toml` and `Cargo.lock`. Its description becomes the release notes, followed by the list of pull requests since the previous version. Once it is merged and the tests pass on `main`, the tag and the release are created, with the Linux packages attached.

The image of the relay is published at each change on `main`. The Android app works the same way, with `versionName` in `android/app/build.gradle.kts`: raise `versionCode` too, or phones refuse the update.
