# Security policy

GLINT protects things that would hurt to lose or leak, so security reports
are welcome and taken seriously.

## Reporting a vulnerability

Please report privately, not in a public issue:

- Use **GitHub's private vulnerability reporting**: the **Security** tab of
  this repository → **Report a vulnerability**.

Include what you found, how to reproduce it, and what it lets an attacker do.
You can expect an acknowledgement within a week. Please allow time for a fix
before disclosing publicly.

## In scope

- The `.glintbox` format and its implementation (`container.js`, `crypto.js`,
  `shamir.js`, `webauthn.js`, `passphrase.js`)
- Image mode (`glint.js`, `conceal.html`)
- The macOS app (`mac/`), including the security-key bridge
- Anything that lets data be read, altered undetected, or recovered with
  fewer factors than intended

## Known limits

Read [What this does not protect against](README.md#what-this-does-not-protect-against)
first. Issues listed there are known and documented, though better ideas for
them are welcome.
