# Contributing to zecnero-wallet

Thanks for helping. This page covers what a change needs before it can be merged.

## Where things go

Issues and merge requests go to <https://gitlab.com/zecnero/zecnero-wallet>. For anything larger than a small fix, open an issue first so the approach can be agreed before you write code. Keep each merge request to one logical change.

## Signed commits

Every commit must be signed with a GPG or SSH key that is linked to your GitLab account. Unsigned commits are not merged.

```bash
git commit -S
```

To sign by default, set `git config commit.gpgsign true` (for SSH signing, also `git config gpg.format ssh` and `git config user.signingkey <path-to-public-key>`).

## Commit messages

History here uses a short sentence-case summary, optionally prefixed with the area it touches, for example `CLI: shield --from and sweep --from for one address` or `STATUS: live Testnet proof passed`. Keep the summary under about 72 characters and explain the why in the body.

## Building and testing

The crate builds against zecnerod's vendored `zcash_protocol` by path, so check out [zecnerod](https://gitlab.com/zecnero/zecnerod) next to this repository (`../zecnerod`).

```bash
cargo build --release
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
```

The end-to-end tests need a local Regtest `zecnerod` and are `#[ignore]`d by default; run them explicitly, for example:

```bash
cargo test --release --test regtest_e2e -- --ignored --nocapture
cargo test --release --test regtest_shielded -- --ignored --nocapture
cargo test --release --test regtest_reorg -- --ignored --nocapture
```

`STATUS.md` records how each was last run.

## Security issues

Do not open a public issue or merge request for a vulnerability. Email **security@zecnero.org** instead, with enough detail to reproduce it. You can encrypt the report with the project's PGP key, which is published on zecnero.org.

## License

Licensed under either the Apache License 2.0 or the MIT license, at your option (`license = "MIT OR Apache-2.0"` in `Cargo.toml`; there is no separate LICENSE file in this repository yet), matching zecnerod. Contributions are accepted under the same terms.
