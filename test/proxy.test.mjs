import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import tls from "node:tls";
import {
  buildForwardedHeaders,
  buildSanList,
  createTlsProxyServer,
  ensureCert,
  getCertFingerprint,
  parseArgs,
} from "../src/proxy.mjs";

function listen(server) {
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => resolve(server.address()));
  });
}

function close(server) {
  return new Promise((resolve) => {
    server.closeAllConnections?.();
    server.close(() => resolve());
  });
}

function httpsRequest(port, reqPath, options = {}) {
  return new Promise((resolve, reject) => {
    const req = https.request(
      {
        hostname: "127.0.0.1",
        port,
        path: reqPath,
        method: options.method || "GET",
        headers: options.headers || {},
        agent: false,
        rejectUnauthorized: false,
      },
      (res) => {
        const chunks = [];
        res.on("data", (c) => chunks.push(c));
        res.on("end", () =>
          resolve({
            statusCode: res.statusCode,
            headers: res.headers,
            body: Buffer.concat(chunks).toString("utf8"),
          })
        );
      }
    );
    req.on("error", reject);
    if (options.body) req.write(options.body);
    req.end();
  });
}

describe("buildSanList", () => {
  it("normalizes DNS/IP entries and always includes localhost and 127.0.0.1", () => {
    const san = buildSanList("YOUR-HOST.YOUR-TAILNET.ts.net, 100.64.0.1, DNS:YOUR-HOST.YOUR-TAILNET.ts.net");
    assert.equal(
      san,
      "DNS:YOUR-HOST.YOUR-TAILNET.ts.net,IP:100.64.0.1,DNS:localhost,IP:127.0.0.1"
    );
  });

  it("handles IPv6 addresses", () => {
    assert.equal(buildSanList("::1"), "IP:::1,DNS:localhost,IP:127.0.0.1");
  });
});

describe("buildForwardedHeaders", () => {
  it("strips spoofable headers and sets trusted forwarded headers", () => {
    const out = buildForwardedHeaders(
      {
        host: "YOUR-HOST.YOUR-TAILNET.ts.net:18797",
        "x-forwarded-for": "1.2.3.4",
        "x-forwarded-proto": "http",
        "x-real-ip": "5.6.7.8",
        "tailscale-user-login": "attacker@example.com",
        forwarded: "for=9.9.9.9",
        "x-custom": "keep-me",
        connection: "keep-alive, x-hop",
        "x-hop": "drop-me",
      },
      "::ffff:100.64.0.9"
    );
    assert.equal(out["x-forwarded-for"], "100.64.0.9");
    assert.equal(out["x-forwarded-proto"], "https");
    assert.equal(out["x-forwarded-host"], "YOUR-HOST.YOUR-TAILNET.ts.net:18797");
    assert.equal(out["x-custom"], "keep-me");
    assert.equal(out["tailscale-user-login"], undefined);
    assert.equal(out["x-real-ip"], undefined);
    assert.equal(out.forwarded, undefined);
    assert.equal(out["x-hop"], undefined);
  });
});

describe("parseArgs", () => {
  it("applies defaults and overrides cleanly", () => {
    const defaults = parseArgs([], {});
    assert.equal(defaults.bind, "0.0.0.0");
    assert.equal(defaults.port, 18797);
    assert.equal(defaults.upstreamPort, 18789);

    const parsed = parseArgs(["--bind", "127.0.0.1", "--port", "19443", "--san", "example.test"], {});
    assert.equal(parsed.bind, "127.0.0.1");
    assert.equal(parsed.port, 19443);
    assert.equal(parsed.san, "example.test");
  });
});

describe("ensureCert and proxy end-to-end", () => {
  it("generates cert with SANs, proxies HTTPS and WebSocket upgrade, and returns 502 when upstream is down", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "tls-proxy-test-"));
    const certPath = path.join(tmp, "cert.pem");
    const keyPath = path.join(tmp, "key.pem");
    try {
      const created = ensureCert({
        certPath,
        keyPath,
        san: "YOUR-HOST.YOUR-TAILNET.ts.net,100.64.0.1",
      });
      assert.equal(created.generated, true);
      const mode = fs.statSync(keyPath).mode & 0o777;
      assert.equal(mode, 0o600);

      const second = ensureCert({ certPath, keyPath, san: "other.test" });
      assert.equal(second.generated, false);

      const fp = getCertFingerprint(certPath);
      assert.match(fp.sha256, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
      assert.match(fp.subjectAltName, /YOUR-HOST\.YOUR-TAILNET\.ts\.net/);

      // Mock upstream HTTP + raw upgrade echo server
      const upstream = http.createServer((req, res) => {
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(
            JSON.stringify({
              method: req.method,
              url: req.url,
              proto: req.headers["x-forwarded-proto"],
              xff: req.headers["x-forwarded-for"],
              spoofedTs: req.headers["tailscale-user-login"] || null,
              body: Buffer.concat(chunks).toString("utf8"),
            })
          );
        });
      });
      const upgradedSockets = new Set();
      upstream.on("upgrade", (req, socket) => {
        upgradedSockets.add(socket);
        socket.on("close", () => upgradedSockets.delete(socket));
        const key = req.headers["sec-websocket-key"];
        const accept = crypto
          .createHash("sha1")
          .update(`${key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`)
          .digest("base64");
        socket.write(
          "HTTP/1.1 101 Switching Protocols\r\n" +
            "Upgrade: websocket\r\n" +
            "Connection: Upgrade\r\n" +
            `Sec-WebSocket-Accept: ${accept}\r\n\r\n`
        );
        socket.on("data", (buf) => {
          socket.write(buf);
        });
      });
      const upAddr = await listen(upstream);

      const proxy = createTlsProxyServer({
        certPath,
        keyPath,
        upstreamHost: "127.0.0.1",
        upstreamPort: upAddr.port,
      });
      const proxyAddr = await listen(proxy);

      // HTTPS POST round-trip + header sanitization check
      const res = await httpsRequest(proxyAddr.port, "/hello?a=1", {
        method: "POST",
        headers: {
          "content-type": "text/plain",
          "tailscale-user-login": "spoofed@example.com",
        },
        body: "ping-body",
      });
      assert.equal(res.statusCode, 200);
      const parsed = JSON.parse(res.body);
      assert.equal(parsed.method, "POST");
      assert.equal(parsed.url, "/hello?a=1");
      assert.equal(parsed.proto, "https");
      assert.equal(parsed.xff, "127.0.0.1");
      assert.equal(parsed.spoofedTs, null);
      assert.equal(parsed.body, "ping-body");

      // WSS upgrade + bidirectional tunnel check
      const wsResult = await new Promise((resolve, reject) => {
        const sock = tls.connect(
          { host: "127.0.0.1", port: proxyAddr.port, rejectUnauthorized: false },
          () => {
            const wsKey = crypto.randomBytes(16).toString("base64");
            sock.write(
              "GET /ws HTTP/1.1\r\n" +
                `Host: 127.0.0.1:${proxyAddr.port}\r\n` +
                "Upgrade: websocket\r\n" +
                "Connection: Upgrade\r\n" +
                `Sec-WebSocket-Key: ${wsKey}\r\n` +
                "Sec-WebSocket-Version: 13\r\n\r\n"
            );
          }
        );
        let stage = "handshake";
        let buf = "";
        sock.on("data", (chunk) => {
          const text = chunk.toString("utf8");
          if (stage === "handshake") {
            buf += text;
            if (buf.includes("\r\n\r\n")) {
              stage = "echo";
              sock.write("tunnel-payload");
            }
          } else {
            sock.destroy();
            resolve({ headers: buf, echoed: text });
          }
        });
        sock.on("error", reject);
      });
      assert.match(wsResult.headers, /^HTTP\/1\.1 101 Switching Protocols/);
      assert.equal(wsResult.echoed, "tunnel-payload");

      // Upstream down -> 502 Bad Gateway
      for (const s of upgradedSockets) s.destroy();
      await close(upstream);
      const bad = await httpsRequest(proxyAddr.port, "/down");
      assert.equal(bad.statusCode, 502);

      await close(proxy);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});
