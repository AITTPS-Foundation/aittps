# Security

aittps is a draft and has not had an independent security review yet.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub's private reporting instead: open the **Security** tab of this repository and choose **Report a vulnerability**. Say what you found, how to reproduce it, and which part it affects (the specification, the vectors, or a package).

We will confirm that we received it, tell you what we plan to do, and credit you when the fix is published unless you ask us not to.

## What counts

- A way to act without a valid grant, or beyond a grant's scope
- A way to forge or replay a signed request, a grant or a receipt
- A way to make a host fetch something it should not
- A flaw in the specification itself, even where this code is not affected

## Test keys

The keys in `test/vectors/` are public on purpose. They are for tests only.
