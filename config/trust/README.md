# JFX trust anchor

`jfx-production-public-key.hex` holds the **public** half of the official JFX
package-signing key: exactly 64 lowercase hex characters, nothing else in the
file. Builds compile it in as the key that official fix packages must be signed
by (`packages/local-agent/crates/justfixit-jfx/build.rs`). It is a public key;
committing it is safe and intended. The private half is held only by the
JustFixIt maintainers and is never part of this repository.

Forks and local builds can trust their own key instead: set
`JUSTFIXIT_BUILD_TRUSTED_KEY_FILE` (or `JUSTFIXIT_BUILD_TRUSTED_KEY`) as described
in section 5 of [`docs/public/SETUP.md`](../../docs/public/SETUP.md). Packages
signed with your own key are not official JustFixIt packages.

(This public version replaces the maintainers' internal note in the curated
export.)
