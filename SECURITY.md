# Security policy

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's **Report a vulnerability** button on the Security tab, or email the maintainers.
Include what you found, how to reproduce it and the impact. We aim to acknowledge reports within 3 working days.

## Supported versions

Only the latest release receives security fixes.

## How this project protects itself

Every change is scanned (SAST, secrets, dependencies, container image, live application test) and gated by `security-policy.json`.
Agent-made changes are only ever proposed as pull requests and need a named human approval. See `docs/DISTRIBUTION.md`.
