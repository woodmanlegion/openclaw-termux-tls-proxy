import { execFileSync } from "node:child_process";
import { X509Certificate } from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import https from "node:https";
import net from "node:net";
import os from "node:os";
import path from "node:path";

const DEFAULT_CONFIG_DIR = path.join(os.homedir(), ".config", "openclaw-termux-tls-proxy");

const HOP_BY_HOP_HEADERS = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

function normalizeIp(address) {
  if (!address) return "";
  return address.startsWith("::ffff:") ? address.slice(7) : address;
}

export function isIpAddress(value) {
  return net.isIP(value) !== 0;
}

export function buildSanList(raw = "") {
  const entries = String(raw)
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  const seen = new Set();
  const out = [];
  for (const item of entries) {
    const clean = item.replace(/^(DNS|IP):/i, "").trim();
    if (!clean) continue;
    const prefix = isIpAddress(clean) ? "IP" : "DNS";
    const formatted = `${prefix}:${clean}`;
    const key = formatted.toLowerCase();
    if (!seen.has(key)) {
      seen.add(key);
      out.push(formatted);
    }
  }
  if (!out.some((s) => s.toLowerCase() === "dns:localhost")) out.push("DNS:localhost");
  if (!out.some((s) => s === "IP:127.0.0.1")) out.push("IP:127.0.0.1");
  return out.join(",");
}

export function parsePositivePort(value, flagName) {
  const n = Number(value);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error(`Invalid ${flagName}: ${value} (expected integer 1-65535)`);
  }
  return n;
}

export function parseArgs(argv = [], env = process.env) {
  const cfg = {
    bind: env.TLS_PROXY_BIND || "0.0.0.0",
    port: Number(env.TLS_PROXY_PORT || 18797),
    upstreamHost: env.TLS_PROXY_UPSTREAM_HOST || "127.0.0.1",
    upstreamPort: Number(env.TLS_PROXY_UPSTREAM_PORT || 18789),
    certPath: env.TLS_PROXY_CERT || path.join(DEFAULT_CONFIG_DIR, "cert.pem"),
    keyPath: env.TLS_PROXY_KEY || path.join(DEFAULT_CONFIG_DIR, "key.pem"),
    san: env.TLS_PROXY_SAN || "localhost,127.0.0.1",
    commonName: env.TLS_PROXY_CN || "",
    days: Number(env.TLS_PROXY_DAYS || 825),
    genCertOnly: false,
    forceCert: false,
    fingerprintOnly: false,
    help: false,
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = () => {
      if (i + 1 >= argv.length) throw new Error(`Missing value for ${arg}`);
      return argv[++i];
    };
    switch (arg) {
      case "--bind":
        cfg.bind = next();
        break;
      case "--port":
        cfg.port = parsePositivePort(next(), "--port");
        break;
      case "--upstream-host":
        cfg.upstreamHost = next();
        break;
      case "--upstream-port":
        cfg.upstreamPort = parsePositivePort(next(), "--upstream-port");
        break;
      case "--cert":
        cfg.certPath = next();
        break;
      case "--key":
        cfg.keyPath = next();
        break;
      case "--san":
        cfg.san = next();
        break;
      case "--cn":
        cfg.commonName = next();
        break;
      case "--days": {
        const d = Number(next());
        if (!Number.isInteger(d) || d < 1 || d > 3650) {
          throw new Error(`Invalid --days: ${d}`);
        }
        cfg.days = d;
        break;
      }
      case "--gen-cert":
        cfg.genCertOnly = true;
        break;
      case "--force-cert":
        cfg.forceCert = true;
        break;
      case "--fingerprint":
        cfg.fingerprintOnly = true;
        break;
      case "-h":
      case "--help":
        cfg.help = true;
        break;
      default:
        throw new Error(`Unknown argument: ${arg}`);
    }
  }

  cfg.port = parsePositivePort(cfg.port, "port");
  cfg.upstreamPort = parsePositivePort(cfg.upstreamPort, "upstream-port");
  return cfg;
}

export function getCertFingerprint(certPath) {
  const pem = fs.readFileSync(certPath);
  const cert = new X509Certificate(pem);
  return {
    sha256: cert.fingerprint256,
    sha256Hex: cert.fingerprint256.replace(/:/g, "").toLowerCase(),
    subject: cert.subject,
    subjectAltName: cert.subjectAltName || "",
    validTo: cert.validTo,
  };
}

export function ensureCert({
  certPath,
  keyPath,
  san = "localhost,127.0.0.1",
  commonName = "",
  days = 825,
  force = false,
}) {
  const certExists = fs.existsSync(certPath);
  const keyExists = fs.existsSync(keyPath);
  if (certExists && keyExists && !force) {
    return { generated: false, certPath, keyPath };
  }
  if ((certExists || keyExists) && !force) {
    throw new Error(
      `Only one of cert/key exists (${certPath}, ${keyPath}); pass --force-cert or supply both`
    );
  }

  const sanList = buildSanList(san);
  const firstSan = sanList.split(",")[0].replace(/^(DNS|IP):/, "");
  const cn = commonName || firstSan || "localhost";
  if (/[\r\n/]/.test(cn)) {
    throw new Error(`Invalid common name: ${cn}`);
  }

  const dir = path.dirname(certPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (path.dirname(keyPath) !== dir) {
    fs.mkdirSync(path.dirname(keyPath), { recursive: true, mode: 0o700 });
  }

  execFileSync(
    "openssl",
    [
      "req",
      "-x509",
      "-newkey",
      "rsa:3072",
      "-nodes",
      "-sha256",
      "-days",
      String(days),
      "-subj",
      `/CN=${cn}`,
      "-addext",
      `subjectAltName=${sanList}`,
      "-keyout",
      keyPath,
      "-out",
      certPath,
    ],
    { stdio: ["ignore", "pipe", "pipe"] }
  );

  fs.chmodSync(keyPath, 0o600);
  fs.chmodSync(certPath, 0o644);
  return { generated: true, certPath, keyPath, sanList, commonName: cn };
}

export function buildForwardedHeaders(rawHeaders, remoteAddress, { upgrade = false } = {}) {
  const headers = {};
  const connectionTokens = new Set();
  const rawConnection = rawHeaders.connection;
  if (typeof rawConnection === "string") {
    for (const part of rawConnection.split(",")) {
      const token = part.trim().toLowerCase();
      if (token) connectionTokens.add(token);
    }
  }

  for (const [k, v] of Object.entries(rawHeaders)) {
    if (v === undefined) continue;
    const lower = k.toLowerCase();
    // Never forward spoofable identity or proxy headers from untrusted callers.
    if (
      lower.startsWith("tailscale-user-") ||
      lower === "forwarded" ||
      lower === "x-real-ip" ||
      lower === "x-forwarded-for" ||
      lower === "x-forwarded-proto" ||
      lower === "x-forwarded-host"
    ) {
      continue;
    }
    if (!upgrade && (HOP_BY_HOP_HEADERS.has(lower) || connectionTokens.has(lower))) {
      continue;
    }
    headers[k] = v;
  }

  const clientIp = normalizeIp(remoteAddress);
  if (clientIp) {
    headers["x-forwarded-for"] = clientIp;
  }
  headers["x-forwarded-proto"] = "https";
  if (typeof rawHeaders.host === "string" && rawHeaders.host) {
    headers["x-forwarded-host"] = rawHeaders.host;
  }
  return headers;
}

function writeRawHeaders(socket, method, url, httpVersion, headers) {
  let raw = `${method} ${url} HTTP/${httpVersion}\r\n`;
  for (const [key, value] of Object.entries(headers)) {
    if (Array.isArray(value)) {
      for (const item of value) {
        raw += `${key}: ${item}\r\n`;
      }
    } else if (value !== undefined) {
      raw += `${key}: ${value}\r\n`;
    }
  }
  raw += "\r\n";
  socket.write(raw);
}

export function createTlsProxyServer({
  certPath,
  keyPath,
  upstreamHost = "127.0.0.1",
  upstreamPort = 18789,
  onError = () => {},
}) {
  const server = https.createServer({
    cert: fs.readFileSync(certPath),
    key: fs.readFileSync(keyPath),
  });

  server.on("request", (req, res) => {
    const fwdHeaders = buildForwardedHeaders(req.headers, req.socket.remoteAddress, {
      upgrade: false,
    });

    const proxyReq = http.request(
      {
        hostname: upstreamHost,
        port: upstreamPort,
        method: req.method,
        path: req.url,
        headers: fwdHeaders,
      },
      (proxyRes) => {
        const resHeaders = { ...proxyRes.headers };
        res.writeHead(proxyRes.statusCode || 502, proxyRes.statusMessage, resHeaders);
        proxyRes.pipe(res);
      }
    );

    proxyReq.on("error", (err) => {
      onError("http", err);
      if (!res.headersSent) {
        res.writeHead(502, { "content-type": "text/plain; charset=utf-8" });
        res.end("Bad Gateway\n");
      } else {
        res.destroy(err);
      }
    });

    req.on("aborted", () => {
      proxyReq.destroy();
    });

    req.pipe(proxyReq);
  });

  server.on("upgrade", (req, clientSocket, head) => {
    const fwdHeaders = buildForwardedHeaders(req.headers, req.socket.remoteAddress, {
      upgrade: true,
    });

    const upstreamSocket = net.connect(upstreamPort, upstreamHost);
    let closed = false;
    const cleanup = () => {
      if (closed) return;
      closed = true;
      clientSocket.destroy();
      upstreamSocket.destroy();
    };

    upstreamSocket.once("connect", () => {
      writeRawHeaders(upstreamSocket, req.method || "GET", req.url || "/", req.httpVersion || "1.1", fwdHeaders);
      if (head && head.length > 0) {
        upstreamSocket.write(head);
      }
      clientSocket.pipe(upstreamSocket);
      upstreamSocket.pipe(clientSocket);
    });

    upstreamSocket.on("error", (err) => {
      onError("ws", err);
      if (!closed && clientSocket.writable) {
        clientSocket.write("HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\n\r\n");
      }
      cleanup();
    });

    clientSocket.on("error", cleanup);
    clientSocket.on("close", cleanup);
    upstreamSocket.on("close", cleanup);
  });

  return server;
}
