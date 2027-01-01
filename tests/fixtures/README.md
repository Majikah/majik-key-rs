# Test fixtures — security and compatibility notice

> **Testing only. Never use these fixtures as production identities or credentials.**

Files in this directory are public deterministic test inputs and cross-language compatibility artifacts. They exist for local development and automated tests only. They are not sample production accounts, production recovery files, or examples of secure credential storage.

Important fixture categories include:

- ts-account.json and ts-account.mjkkey: TypeScript-generated account-format fixtures used to test Rust import and cross-language account compatibility. Their contents are test artifacts, not user accounts.
- ts-v1.6.0-derived-keypairs.sha256.json: digest and length expectations for known-answer tests; it does not contain the private key bytes.
- ts-mjkc-v1.json, ts-mjkc-public.bin, and ts-mjkc-private.sha256: synthetic MJKC framing and interoperability vectors. The synthetic component bytes are not valid production key material.
- classical-ecdsa-c2sp.vectors.json and classical-rsa-c2sp.vectors.json: deterministic algorithm test vectors.

Treat every fixture as fully public and unsuitable for real users, production services, wallets, mainnet assets, or any system that depends on secret identity material. Do not copy a fixture account into production or rely on it as a real recovery mechanism.

If any fixture-derived identity or key is ever used outside a test environment, treat it as compromised and replace the affected identity and credentials.
