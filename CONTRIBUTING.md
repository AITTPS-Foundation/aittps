# Contributing

Thank you for looking at aittps.

## Before you write code

- For a change to the protocol, open an issue first and describe the problem it solves. A change to the specification needs agreement before code.
- For a bug in the reference implementation, an issue with steps to reproduce is enough.
- For a security problem, see [SECURITY.md](SECURITY.md). Do not open a public issue.

## Rules for changes

- The specification is the source of truth. If the code and the specification disagree, that is a bug in one of them: say which.
- Never edit the test vectors to make a test pass.
- Fail closed. An unknown algorithm, version, key, constraint or claim means reject.
- No new cryptography. Use the platform's Ed25519 and SHA-256.
- Never log private keys, full grants, message bodies or session tokens.
- Every change comes with tests.

## Running the checks

```sh
npm install
npm run typecheck
npm test
```

## Other implementations

Implementations in other languages are welcome and do not need to live here. If yours passes the vectors, open an issue and tell us.

## License

By contributing, you agree that your contribution is licensed under the Apache License 2.0.
