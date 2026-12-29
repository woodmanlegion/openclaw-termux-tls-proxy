# openclaw-termux-tls-proxy

Minimal, zero-dependency HTTPS/WSS TLS reverse proxy for running OpenClaw on non-root Termux.

Keeps the local OpenClaw Gateway on plain HTTP (`http://127.0.0.1:18789`) so Termux SMS handlers and runit healthchecks stay untouched, while exposing a `wss://` listener on a high port (default `0.0.0.0:18797`) for mobile pairing over Tailscale when `tailscale serve` is unavailable.

Intended to stay tiny until merged into `openclaw-termux-integration`.

## Features

- Zero npm dependencies (Node `>=20` stdlib + `openssl` for cert generation)
- Full HTTP/HTTPS request proxying and raw WebSocket `Upgrade` tunneling
- Auto-generates a 3072-bit self-signed TLS cert with SANs (`0600` key permissions) on first start
- Strips spoofable `Tailscale-User-*`, `Forwarded`, and `X-Real-IP` headers; overwrites `X-Forwarded-For`, `X-Forwarded-Proto: https`, and `X-Forwarded-Host`
- Prints the certificate SHA-256 fingerprint on startup (`--fingerprint` to query later)
- Includes `runit/` service templates and `install.sh` for unattended Termux startup

## Quick start

```sh
node ./bin/openclaw-termux-tls-proxy \
  --san YOUR-HOST.YOUR-TAILNET.ts.net,100.x.y.z \
  --port 18797 \
  --upstream-port 18789
```

Install as a Termux runit service:

```sh
./install.sh --san YOUR-HOST.YOUR-TAILNET.ts.net,100.x.y.z --port 18797
sv up openclaw-termux-tls-proxy
```

Uninstall:

```sh
./install.sh --uninstall
```

## Pairing with OpenClaw

Once the proxy is running, generate a mobile setup code pointing at the TLS port:

```sh
openclaw qr --url wss://YOUR-HOST.YOUR-TAILNET.ts.net:18797
```

Notes:

- Non-root Termux cannot bind port `443`; use a high port such as `18797`.
- Self-signed certificates work for mobile apps that support certificate pinning (use the printed SHA-256 fingerprint). Trusted CA certs are still required for clients such as watchOS.
- If you want OpenClaw to trust forwarded client IPs from this local proxy, add `127.0.0.1` to `gateway.trustedProxies`.

## Tests

```sh
npm test
```

## License

MIT
