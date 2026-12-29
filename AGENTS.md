# AGENTS.md — `openclaw-termux-tls-proxy`

This is a **public, no-secrets** repository.

## Sanitization & Commit Gate

1. Never commit secrets, tokens, private keys, certificates, passwords, or `openclaw.json` credentials.
2. Never put real hostnames, Tailscale MagicDNS names, LAN/tailnet device IPs, real Android `u0_a*` UIDs, personal emails, or phone numbers in code, tests, docs, or commit messages. Use placeholders (`YOUR-HOST.YOUR-TAILNET.ts.net`, `100.x.y.z`).
3. Stage files explicitly by name (`git add <file>` — never `git add .` or `git add -A`).
4. Run `npm test` before committing.
5. Zero agent attribution (`Co-Authored-By`, "Generated with", etc.).
