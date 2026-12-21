import http from "node:http";
import net from "node:net";
import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import ssh2 from "ssh2";
import { WebSocketServer } from "ws";

const { Client: SSHClient } = ssh2;
const ROOT = fileURLToPath(new URL(".", import.meta.url));
const PUBLIC_DIR = join(ROOT, "public");
const PORT = Number(process.env.PORT || 8080);
const HOST = process.env.HOST || "0.0.0.0";
const APP_AUTH_USER = process.env.APP_AUTH_USER || "";
const APP_AUTH_PASSWORD = process.env.APP_AUTH_PASSWORD || "";
const SESSION_SECRET = process.env.SESSION_SECRET || `${APP_AUTH_USER}\0${APP_AUTH_PASSWORD}`;
const SESSION_TTL_SECONDS = clampInt(process.env.SESSION_TTL_SECONDS, 12 * 60 * 60, 300, 7 * 24 * 60 * 60);
const TRUSTED_DEVICE_TTL_SECONDS = clampInt(process.env.TRUSTED_DEVICE_TTL_SECONDS, 30 * 24 * 60 * 60, 3600, 180 * 24 * 60 * 60);
const TRUST_PROXY = process.env.TRUST_PROXY !== "false";
const COOKIE_SECURE_MODE = (process.env.COOKIE_SECURE || "auto").toLowerCase();
const ALLOWED_SSH_HOSTS = (process.env.ALLOWED_SSH_HOSTS || "").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
const OUTBOUND_PROXY_URL = process.env.OUTBOUND_PROXY_URL || "";
const JUMP_HOST = process.env.JUMP_HOST || "";
const JUMP_PORT = Number(process.env.JUMP_PORT || 22);
const JUMP_USERNAME = process.env.JUMP_USERNAME || "";
const JUMP_PASSWORD = process.env.JUMP_PASSWORD || "";
const JUMP_PRIVATE_KEY = (process.env.JUMP_PRIVATE_KEY || "").replace(/\\n/g, "\n");
const JUMP_PASSPHRASE = process.env.JUMP_PASSPHRASE || "";
const JUMP_HOST_FINGERPRINT = process.env.JUMP_HOST_FINGERPRINT || "";
const SESSION_COOKIE = "pax_session";
const TRUSTED_COOKIE = "pax_trusted_device";

if (!APP_AUTH_USER || !APP_AUTH_PASSWORD) {
  console.error("Missing APP_AUTH_USER or APP_AUTH_PASSWORD. Refusing to start.");
  process.exit(1);
}
if (APP_AUTH_PASSWORD.length < 12) {
  console.error("APP_AUTH_PASSWORD must be at least 12 characters. Refusing to start.");
  process.exit(1);
}
if (!Number.isInteger(PORT) || PORT < 1 || PORT > 65535) {
  console.error("Invalid PORT. Refusing to start.");
  process.exit(1);
}

function clampInt(value, fallback, min, max) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? Math.min(max, Math.max(min, Math.trunc(parsed))) : fallback;
}
function constantTimeEqual(a, b) {
  const left = Buffer.from(String(a));
  const right = Buffer.from(String(b));
  return left.length === right.length && timingSafeEqual(left, right);
}
function signToken(payload) {
  const body = Buffer.from(JSON.stringify(payload)).toString("base64url");
  const signature = createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  return `${body}.${signature}`;
}
function verifyToken(token, purpose) {
  if (!token || typeof token !== "string") return null;
  const parts = token.split(".");
  if (parts.length !== 2) return null;
  const [body, signature] = parts;
  const expected = createHmac("sha256", SESSION_SECRET).update(body).digest("base64url");
  if (!constantTimeEqual(signature, expected)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, "base64url").toString("utf8"));
    if (payload.v !== 1 || payload.purpose !== purpose || payload.sub !== APP_AUTH_USER) return null;
    if (!Number.isFinite(payload.exp) || payload.exp <= Math.floor(Date.now() / 1000)) return null;
    return payload;
  } catch { return null; }
}
function issueToken(purpose, ttlSeconds, deviceId = randomUUID()) {
  const now = Math.floor(Date.now() / 1000);
  return {
    token: signToken({ v: 1, purpose, sub: APP_AUTH_USER, device: deviceId, jti: randomUUID(), iat: now, exp: now + ttlSeconds }),
    expiresAt: (now + ttlSeconds) * 1000,
    deviceId
  };
}
function parseCookies(req) {
  const result = {};
  for (const part of String(req.headers.cookie || "").split(";")) {
    const index = part.indexOf("=");
    if (index < 1) continue;
    const name = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    try { result[name] = decodeURIComponent(value); } catch { result[name] = value; }
  }
  return result;
}
function isHttps(req) {
  if (req.socket.encrypted) return true;
  return TRUST_PROXY && String(req.headers["x-forwarded-proto"] || "").split(",")[0].trim() === "https";
}
function cookieHeader(req, name, value, maxAgeSeconds) {
  const secure = COOKIE_SECURE_MODE === "true" || (COOKIE_SECURE_MODE === "auto" && isHttps(req));
  const parts = [`${name}=${encodeURIComponent(value)}`, "Path=/", `Max-Age=${maxAgeSeconds}`, "HttpOnly", "SameSite=Strict"];
  if (secure) parts.push("Secure");
  return parts.join("; ");
}
const revokedTrustedDevices = new Set();
function authState(req) {
  const cookies = parseCookies(req);
  const session = verifyToken(cookies[SESSION_COOKIE], "session");
  let trusted = verifyToken(cookies[TRUSTED_COOKIE], "trusted-device");
  if (trusted && revokedTrustedDevices.has(trusted.device)) trusted = null;
  return {
    authenticated: Boolean(session || trusted),
    session: Boolean(session),
    trusted: Boolean(trusted),
    trustedExpiresAt: trusted ? trusted.exp * 1000 : null,
    deviceId: trusted?.device || session?.device || null
  };
}
function clientIp(req) {
  if (TRUST_PROXY) {
    const forwarded = String(req.headers["x-forwarded-for"] || "").split(",")[0].trim();
    if (forwarded) return forwarded;
  }
  return req.socket.remoteAddress || "unknown";
}
const loginFailures = new Map();
function loginBlocked(ip) {
  const record = loginFailures.get(ip);
  if (!record) return false;
  if (Date.now() > record.resetAt) { loginFailures.delete(ip); return false; }
  return record.count >= 8;
}
function recordLoginFailure(ip) {
  const now = Date.now();
  const current = loginFailures.get(ip);
  if (!current || now > current.resetAt) loginFailures.set(ip, { count: 1, resetAt: now + 15 * 60 * 1000 });
  else current.count += 1;
}
function securityHeaders() {
  return {
    "Content-Security-Policy": "default-src 'self'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; form-action 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self' data:; connect-src 'self' ws: wss:",
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cross-Origin-Opener-Policy": "same-origin"
  };
}
function sendJson(res, status, payload, extraHeaders = {}) {
  const body = JSON.stringify(payload);
  res.writeHead(status, {
    ...securityHeaders(),
    "Content-Type": "application/json; charset=utf-8",
    "Content-Length": Buffer.byteLength(body),
    "Cache-Control": "no-store",
    ...extraHeaders
  });
  res.end(body);
}
async function readJson(req) {
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    total += chunk.length;
    if (total > 32 * 1024) throw new Error("Request body too large");
    chunks.push(chunk);
  }
  return chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : {};
}
function sameOrigin(req) {
  if (!req.headers.origin) return true;
  try { return new URL(req.headers.origin).host === req.headers.host; } catch { return false; }
}
const staticFiles = new Map([
  ["/", { file: join(PUBLIC_DIR, "index.html"), type: "text/html; charset=utf-8" }],
  ["/index.html", { file: join(PUBLIC_DIR, "index.html"), type: "text/html; charset=utf-8" }],
  ["/styles.css", { file: join(PUBLIC_DIR, "styles.css"), type: "text/css; charset=utf-8" }],
  ["/app.js", { file: join(PUBLIC_DIR, "app.js"), type: "text/javascript; charset=utf-8" }],
  ["/favicon.svg", { file: join(PUBLIC_DIR, "favicon.svg"), type: "image/svg+xml" }],
  ["/vendor/xterm.css", { file: join(ROOT, "node_modules/@xterm/xterm/css/xterm.css"), type: "text/css; charset=utf-8" }],
  ["/vendor/xterm.js", { file: join(ROOT, "node_modules/@xterm/xterm/lib/xterm.js"), type: "text/javascript; charset=utf-8" }],
  ["/vendor/addon-fit.js", { file: join(ROOT, "node_modules/@xterm/addon-fit/lib/addon-fit.js"), type: "text/javascript; charset=utf-8" }]
]);
async function serveStatic(pathname, res) {
  const entry = staticFiles.get(pathname);
  if (!entry) return false;
  try {
    const body = await readFile(entry.file);
    res.writeHead(200, {
      ...securityHeaders(),
      "Content-Type": entry.type,
      "Content-Length": body.length,
      "Cache-Control": pathname.startsWith("/vendor/") ? "public, max-age=86400, immutable" : "no-store"
    });
    res.end(body);
  } catch (error) {
    console.error("Static file error:", error.message);
    sendJson(res, 500, { ok: false, error: "Static asset unavailable. Run npm install and npm run build." });
  }
  return true;
}

const server = http.createServer(async (req, res) => {
  try {
    const pathname = new URL(req.url || "/", "http://localhost").pathname;
    if (pathname === "/healthz" && req.method === "GET") {
      return sendJson(res, 200, { ok: true, service: "pax-webssh", version: "2.5.3", outboundMode: outboundMode(), perUserJumpHost: true, perUserProxy: true });
    }
    if (pathname === "/api/session" && req.method === "GET") {
      const state = authState(req);
      const headers = {};
      if (!state.session && state.trusted) {
        const issued = issueToken("session", SESSION_TTL_SECONDS, state.deviceId || randomUUID());
        headers["Set-Cookie"] = cookieHeader(req, SESSION_COOKIE, issued.token, SESSION_TTL_SECONDS);
        state.session = true;
      }
      return sendJson(res, 200, {
        ok: true,
        authenticated: state.authenticated,
        trusted: state.trusted,
        trustedExpiresAt: state.trustedExpiresAt,
        username: state.authenticated ? APP_AUTH_USER : null,
        outboundMode: state.authenticated ? outboundMode() : null,
        perUserJumpHost: true,
        perUserProxy: true,
        appName: "PaX WebSSH"
      }, headers);
    }
    if (pathname === "/api/login" && req.method === "POST") {
      if (!sameOrigin(req)) return sendJson(res, 403, { ok: false, error: "Invalid origin" });
      const ip = clientIp(req);
      if (loginBlocked(ip)) return sendJson(res, 429, { ok: false, error: "登录尝试过多，请 15 分钟后再试。" });
      const body = await readJson(req);
      const valid = constantTimeEqual(body.username || "", APP_AUTH_USER) && constantTimeEqual(body.password || "", APP_AUTH_PASSWORD);
      if (!valid) {
        recordLoginFailure(ip);
        return sendJson(res, 401, { ok: false, error: "网关用户名或密码不正确。" });
      }
      loginFailures.delete(ip);
      const deviceId = randomUUID();
      const session = issueToken("session", SESSION_TTL_SECONDS, deviceId);
      const cookies = [cookieHeader(req, SESSION_COOKIE, session.token, SESSION_TTL_SECONDS)];
      let trustedExpiresAt = null;
      if (body.trustDevice === true) {
        const trusted = issueToken("trusted-device", TRUSTED_DEVICE_TTL_SECONDS, deviceId);
        trustedExpiresAt = trusted.expiresAt;
        cookies.push(cookieHeader(req, TRUSTED_COOKIE, trusted.token, TRUSTED_DEVICE_TTL_SECONDS));
      }
      return sendJson(res, 200, {
        ok: true, authenticated: true, trusted: body.trustDevice === true,
        trustedExpiresAt, username: APP_AUTH_USER
      }, { "Set-Cookie": cookies });
    }
    if (pathname === "/api/logout" && req.method === "POST") {
      if (!sameOrigin(req)) return sendJson(res, 403, { ok: false, error: "Invalid origin" });
      const body = await readJson(req).catch(() => ({}));
      const cookies = [cookieHeader(req, SESSION_COOKIE, "", 0)];
      if (body.forgetDevice === true) {
        const requestCookies = parseCookies(req);
        const trusted = verifyToken(requestCookies[TRUSTED_COOKIE], "trusted-device");
        if (trusted?.device) revokedTrustedDevices.add(trusted.device);
        cookies.push(cookieHeader(req, TRUSTED_COOKIE, "", 0));
      }
      return sendJson(res, 200, { ok: true }, { "Set-Cookie": cookies });
    }
    if (req.method === "GET" && await serveStatic(pathname, res)) return;
    return sendJson(res, 404, { ok: false, error: "Not found" });
  } catch (error) {
    console.error("HTTP error:", error.message);
    return sendJson(res, 400, { ok: false, error: "Bad request" });
  }
});

function hostAllowed(host) {
  if (!ALLOWED_SSH_HOSTS.length) return true;
  const normalized = host.toLowerCase();
  return ALLOWED_SSH_HOSTS.some((pattern) => pattern.startsWith("*.") ? normalized.endsWith(pattern.slice(1)) : normalized === pattern);
}
function validateSshRequest(input) {
  const rawHost = String(input.host || "").trim();
  const host = rawHost.replace(/^\[|\]$/g, "");
  const port = Number(input.port || 22);
  const username = String(input.username || "").trim();
  const authMethod = String(input.authMethod || "password");
  if (!host || host.length > 253 || /[\s/@]/.test(host) || /^[a-z][a-z0-9+.-]*:/i.test(host) && !host.includes("::")) {
    throw new Error("SSH 主机地址无效，只填写域名或 IP。");
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("SSH 端口无效。");
  if (!username || username.length > 128 || /\s/.test(username)) throw new Error("SSH 用户名无效。");
  if (!["password", "publickey", "keyboard-interactive"].includes(authMethod)) throw new Error("不支持的 SSH 认证方式。");
  if (!hostAllowed(host)) throw new Error("该 SSH 主机不在服务器允许列表中。");
  return {
    host, port, username, authMethod,
    password: typeof input.password === "string" ? input.password : "",
    privateKey: typeof input.privateKey === "string" ? input.privateKey : "",
    passphrase: typeof input.passphrase === "string" ? input.passphrase : "",
    expectedFingerprint: typeof input.expectedFingerprint === "string" ? input.expectedFingerprint.trim() : "",
    jump: validateJumpRequest(input.jump),
    proxy: validateProxyRequest(input.proxy, input.jump),
    cols: clampInt(input.cols, 120, 20, 500),
    rows: clampInt(input.rows, 36, 8, 300)
  };
}
function validateJumpRequest(input) {
  if (!input || input.enabled !== true) return null;
  const host = String(input.host || "").trim().replace(/^\[|\]$/g, "");
  const port = Number(input.port || 22);
  const username = String(input.username || "").trim();
  const authMethod = String(input.authMethod || "password");
  if (!host || host.length > 253 || /[\s/@]/.test(host) || /^[a-z][a-z0-9+.-]*:/i.test(host) && !host.includes("::")) {
    throw new Error("跳板机地址无效，只填写域名或 IP。");
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("跳板机端口无效。");
  if (!username || username.length > 128 || /\s/.test(username)) throw new Error("跳板机用户名无效。");
  if (!["password", "publickey"].includes(authMethod)) throw new Error("跳板机只支持密码或私钥认证。");
  if (!hostAllowed(host)) throw new Error("该跳板机不在服务器允许列表中。");
  const password = typeof input.password === "string" ? input.password : "";
  const privateKey = typeof input.privateKey === "string" ? input.privateKey : "";
  if (authMethod === "password" && !password) throw new Error("请填写跳板机密码。");
  if (authMethod === "publickey" && !privateKey.trim()) throw new Error("请填写跳板机私钥。");
  return {
    host, port, username, authMethod, password, privateKey,
    passphrase: typeof input.passphrase === "string" ? input.passphrase : "",
    expectedFingerprint: typeof input.expectedFingerprint === "string" ? input.expectedFingerprint.trim() : ""
  };
}
function validateProxyRequest(input, jumpInput) {
  if (!input || input.enabled !== true) return null;
  if (jumpInput?.enabled === true) throw new Error("跳板机与代理只能选择一种出口，请关闭其中一个。");
  const protocol = String(input.protocol || "socks5").toLowerCase();
  const host = String(input.host || "").trim().replace(/^\[|\]$/g, "");
  const port = Number(input.port || (protocol === "http" ? 8080 : 1080));
  const username = typeof input.username === "string" ? input.username.trim() : "";
  const password = typeof input.password === "string" ? input.password : "";
  if (!["socks5", "socks5h", "http"].includes(protocol)) throw new Error("代理协议只支持 SOCKS5、SOCKS5H 或 HTTP CONNECT。");
  if (!host || host.length > 253 || /[\s/@]/.test(host) || /^[a-z][a-z0-9+.-]*:/i.test(host) && !host.includes("::")) {
    throw new Error("已开启代理：请填写有效的代理主机，只填写域名或 IP。");
  }
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("代理端口无效。");
  if (username.length > 255 || /\s/.test(username)) throw new Error("代理用户名无效。");
  if (password.length > 255) throw new Error("代理密码过长。");
  if (!username && password) throw new Error("已填写代理密码：请同时填写代理用户名。");
  if (!hostAllowed(host)) throw new Error("该代理主机不在服务器允许列表中。");
  return { protocol, host, port, username, password };
}
function fingerprintFromHex(hex) {
  return `SHA256:${Buffer.from(hex, "hex").toString("base64").replace(/=+$/, "")}`;
}
function normalizeFingerprint(value) { return String(value || "").trim().replace(/=+$/, ""); }

function parseOutboundProxy() {
  if (!OUTBOUND_PROXY_URL) return null;
  let url;
  try { url = new URL(OUTBOUND_PROXY_URL); }
  catch { console.error("Invalid OUTBOUND_PROXY_URL. Refusing to start."); process.exit(1); }
  if (!["socks5:", "socks5h:", "http:"].includes(url.protocol)) {
    console.error("OUTBOUND_PROXY_URL must use socks5://, socks5h://, or http://. Refusing to start.");
    process.exit(1);
  }
  return {
    protocol: url.protocol.replace(":", ""),
    host: url.hostname.replace(/^\[|\]$/g, ""),
    port: Number(url.port || (url.protocol === "http:" ? 8080 : 1080)),
    username: decodeURIComponent(url.username || ""),
    password: decodeURIComponent(url.password || "")
  };
}
const OUTBOUND_PROXY = parseOutboundProxy();
const JUMP_ENABLED = Boolean(JUMP_HOST);
if (OUTBOUND_PROXY && JUMP_ENABLED) {
  console.error("Set only one of OUTBOUND_PROXY_URL or JUMP_HOST. Refusing to start.");
  process.exit(1);
}
if (JUMP_ENABLED && (!JUMP_USERNAME || (!JUMP_PASSWORD && !JUMP_PRIVATE_KEY) || !JUMP_HOST_FINGERPRINT)) {
  console.error("JUMP_HOST requires JUMP_USERNAME, JUMP_PASSWORD or JUMP_PRIVATE_KEY, and JUMP_HOST_FINGERPRINT. Refusing to start.");
  process.exit(1);
}
if (JUMP_ENABLED && (!Number.isInteger(JUMP_PORT) || JUMP_PORT < 1 || JUMP_PORT > 65535)) {
  console.error("Invalid JUMP_PORT. Refusing to start.");
  process.exit(1);
}
function outboundMode() {
  if (JUMP_ENABLED) return "ssh-jump-host";
  if (OUTBOUND_PROXY) return OUTBOUND_PROXY.protocol;
  return "direct";
}
// Server-wide default jump host from the environment. A per-user jump host or
// proxy supplied from the login page takes precedence over server defaults.
const SERVER_JUMP = JUMP_ENABLED ? {
  host: JUMP_HOST, port: JUMP_PORT, username: JUMP_USERNAME,
  authMethod: JUMP_PRIVATE_KEY ? "publickey" : "password",
  password: JUMP_PASSWORD, privateKey: JUMP_PRIVATE_KEY,
  passphrase: JUMP_PASSPHRASE, expectedFingerprint: JUMP_HOST_FINGERPRINT
} : null;

class SocketReader {
  constructor(socket) {
    this.socket = socket;
    this.buffer = Buffer.alloc(0);
    this.waiters = [];
    this.error = null;
    this.onData = (chunk) => {
      this.buffer = Buffer.concat([this.buffer, chunk]);
      this.flush();
    };
    this.onError = (error) => { this.error = error; this.flush(); };
    this.onClose = () => { this.error = this.error || new Error("Proxy connection closed"); this.flush(); };
    socket.on("data", this.onData);
    socket.once("error", this.onError);
    socket.once("close", this.onClose);
  }
  flush() {
    while (this.waiters.length) {
      const waiter = this.waiters[0];
      if (this.buffer.length >= waiter.length) {
        this.waiters.shift();
        const result = this.buffer.subarray(0, waiter.length);
        this.buffer = this.buffer.subarray(waiter.length);
        waiter.resolve(Buffer.from(result));
      } else if (this.error) {
        this.waiters.shift();
        waiter.reject(this.error);
      } else break;
    }
  }
  read(length) {
    return new Promise((resolve, reject) => {
      this.waiters.push({ length, resolve, reject });
      this.flush();
    });
  }
  async readUntil(delimiter, maxBytes = 65536) {
    const marker = Buffer.from(delimiter);
    while (true) {
      const index = this.buffer.indexOf(marker);
      if (index >= 0) {
        const end = index + marker.length;
        const result = Buffer.from(this.buffer.subarray(0, end));
        this.buffer = this.buffer.subarray(end);
        return result;
      }
      if (this.buffer.length > maxBytes) throw new Error("Proxy response too large");
      if (this.error) throw this.error;
      await this.read(this.buffer.length + 1);
    }
  }
  detach() {
    this.socket.off("data", this.onData);
    this.socket.off("error", this.onError);
    this.socket.off("close", this.onClose);
    if (this.buffer.length) this.socket.unshift(this.buffer);
    this.buffer = Buffer.alloc(0);
  }
}

function ipv6ToBytes(address) {
  let value = address.toLowerCase();
  if (value.includes(".")) {
    const lastColon = value.lastIndexOf(":");
    const ipv4 = value.slice(lastColon + 1).split(".").map(Number);
    if (ipv4.length !== 4 || ipv4.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) throw new Error("Invalid IPv6 address");
    const high = ((ipv4[0] << 8) | ipv4[1]).toString(16);
    const low = ((ipv4[2] << 8) | ipv4[3]).toString(16);
    value = `${value.slice(0, lastColon)}:${high}:${low}`;
  }
  const [leftRaw, rightRaw] = value.split("::");
  const left = leftRaw ? leftRaw.split(":").filter(Boolean) : [];
  const right = rightRaw ? rightRaw.split(":").filter(Boolean) : [];
  const groups = value.includes("::")
    ? [...left, ...Array(Math.max(0, 8 - left.length - right.length)).fill("0"), ...right]
    : left;
  if (groups.length !== 8) throw new Error("Invalid IPv6 address");
  const bytes = Buffer.alloc(16);
  groups.forEach((group, index) => bytes.writeUInt16BE(parseInt(group || "0", 16), index * 2));
  return bytes;
}

function connectTcp(host, port, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host, port });
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error(`连接 ${host}:${port} 超时`));
    }, timeoutMs);
    socket.once("connect", () => { clearTimeout(timer); resolve(socket); });
    socket.once("error", (error) => { clearTimeout(timer); reject(error); });
  });
}

async function connectViaSocks5(proxy, targetHost, targetPort) {
  const socket = await connectTcp(proxy.host, proxy.port);
  socket.setTimeout(15000, () => socket.destroy(new Error("SOCKS5 proxy timeout")));
  const reader = new SocketReader(socket);
  try {
    const methods = proxy.username ? [0x00, 0x02] : [0x00];
    socket.write(Buffer.from([0x05, methods.length, ...methods]));
    const greeting = await reader.read(2);
    if (greeting[0] !== 0x05 || greeting[1] === 0xff) throw new Error("SOCKS5 代理拒绝连接");
    if (greeting[1] === 0x02) {
      const user = Buffer.from(proxy.username);
      const pass = Buffer.from(proxy.password);
      if (user.length > 255 || pass.length > 255) throw new Error("SOCKS5 用户名或密码过长");
      socket.write(Buffer.concat([Buffer.from([0x01, user.length]), user, Buffer.from([pass.length]), pass]));
      const auth = await reader.read(2);
      if (auth[1] !== 0x00) throw new Error("SOCKS5 代理认证失败");
    } else if (greeting[1] !== 0x00) {
      throw new Error("SOCKS5 代理不支持的认证方式");
    }

    let address;
    const ipVersion = net.isIP(targetHost);
    if (ipVersion === 4) {
      address = Buffer.concat([Buffer.from([0x01]), Buffer.from(targetHost.split(".").map(Number))]);
    } else if (ipVersion === 6) {
      address = Buffer.concat([Buffer.from([0x04]), ipv6ToBytes(targetHost)]);
    } else {
      const host = Buffer.from(targetHost);
      if (host.length > 255) throw new Error("目标主机名过长");
      address = Buffer.concat([Buffer.from([0x03, host.length]), host]);
    }
    const port = Buffer.alloc(2);
    port.writeUInt16BE(targetPort);
    socket.write(Buffer.concat([Buffer.from([0x05, 0x01, 0x00]), address, port]));

    const head = await reader.read(4);
    if (head[0] !== 0x05 || head[1] !== 0x00) throw new Error(`SOCKS5 连接目标失败（代码 ${head[1]}）`);
    const atyp = head[3];
    if (atyp === 0x01) await reader.read(4);
    else if (atyp === 0x04) await reader.read(16);
    else if (atyp === 0x03) {
      const length = (await reader.read(1))[0];
      await reader.read(length);
    } else throw new Error("SOCKS5 代理返回了无效地址类型");
    await reader.read(2);
    reader.detach();
    socket.setTimeout(0);
    return socket;
  } catch (error) {
    reader.detach();
    socket.destroy();
    throw error;
  }
}

async function connectViaHttpProxy(proxy, targetHost, targetPort) {
  const socket = await connectTcp(proxy.host, proxy.port);
  socket.setTimeout(15000, () => socket.destroy(new Error("HTTP proxy timeout")));
  const reader = new SocketReader(socket);
  try {
    const authority = net.isIP(targetHost) === 6 ? `[${targetHost}]:${targetPort}` : `${targetHost}:${targetPort}`;
    const headers = [
      `CONNECT ${authority} HTTP/1.1`,
      `Host: ${authority}`,
      "Proxy-Connection: Keep-Alive"
    ];
    if (proxy.username) {
      headers.push(`Proxy-Authorization: Basic ${Buffer.from(`${proxy.username}:${proxy.password}`).toString("base64")}`);
    }
    socket.write(`${headers.join("\r\n")}\r\n\r\n`);
    const response = (await reader.readUntil("\r\n\r\n")).toString("latin1");
    const status = Number(response.match(/^HTTP\/\d(?:\.\d)?\s+(\d+)/)?.[1] || 0);
    if (status !== 200) throw new Error(`HTTP 代理 CONNECT 失败（状态 ${status || "未知"}）`);
    reader.detach();
    socket.setTimeout(0);
    return socket;
  } catch (error) {
    reader.detach();
    socket.destroy();
    throw error;
  }
}

function connectViaJumpHost(targetHost, targetPort, jumpConfig) {
  return new Promise((resolve, reject) => {
    const jump = new SSHClient();
    let settled = false;
    let jumpHostKeyChallenge = null;
    const fail = (error) => {
      if (settled) return;
      settled = true;
      try { jump.end(); } catch {}
      reject(error);
    };
    jump.once("error", (error) => {
      if (jumpHostKeyChallenge) {
        const challengeError = new Error("跳板机主机指纹待确认。");
        challengeError.hostKeyChallenge = jumpHostKeyChallenge;
        fail(challengeError);
      } else {
        fail(new Error(`跳板机连接失败：${error.message}`));
      }
    });
    jump.once("ready", () => {
      jump.forwardOut("127.0.0.1", 0, targetHost, targetPort, (error, stream) => {
        if (error) return fail(new Error(`跳板机无法连接目标 ${targetHost}:${targetPort}：${error.message}`));
        settled = true;
        resolve({ socket: stream, jumpClient: jump });
      });
    });
    const options = {
      host: jumpConfig.host,
      port: jumpConfig.port,
      username: jumpConfig.username,
      readyTimeout: 20000,
      keepaliveInterval: 15000,
      keepaliveCountMax: 3,
      hostHash: "sha256",
      hostVerifier: (hashedKey) => {
        const fingerprint = fingerprintFromHex(hashedKey);
        if (normalizeFingerprint(jumpConfig.expectedFingerprint) === normalizeFingerprint(fingerprint)) return true;
        jumpHostKeyChallenge = {
          role: "jump", host: jumpConfig.host, port: jumpConfig.port, fingerprint,
          changed: Boolean(jumpConfig.expectedFingerprint),
          previousFingerprint: jumpConfig.expectedFingerprint || null
        };
        return false;
      }
    };
    if (jumpConfig.authMethod === "publickey") {
      options.privateKey = jumpConfig.privateKey;
      if (jumpConfig.passphrase) options.passphrase = jumpConfig.passphrase;
    } else {
      options.password = jumpConfig.password;
    }
    try { jump.connect(options); } catch (error) { fail(error); }
  });
}

async function connectViaProxy(proxy, targetHost, targetPort) {
  return proxy.protocol === "http"
    ? connectViaHttpProxy(proxy, targetHost, targetPort)
    : connectViaSocks5(proxy, targetHost, targetPort);
}

async function openOutboundSocket(config) {
  if (config.jump) return connectViaJumpHost(config.host, config.port, config.jump);
  if (config.proxy) {
    const socket = await connectViaProxy(config.proxy, config.host, config.port);
    return { socket, jumpClient: null };
  }
  if (SERVER_JUMP) return connectViaJumpHost(config.host, config.port, SERVER_JUMP);
  if (OUTBOUND_PROXY) {
    const socket = await connectViaProxy(OUTBOUND_PROXY, config.host, config.port);
    return { socket, jumpClient: null };
  }
  return { socket: null, jumpClient: null };
}

function friendlySshError(error, config) {
  const message = error?.message || String(error);
  const isIpv6 = net.isIP(config.host) === 6;
  if ((error?.code === "ENETUNREACH" || /ENETUNREACH/.test(message)) && isIpv6 && !config.jump && !config.proxy && outboundMode() === "direct") {
    return `SSH 连接失败：当前部署环境没有可用的 IPv6 出站路由，无法直连 IPv6-only VPS（${message}）。请改用该 VPS 的 IPv4 地址，或在登录页“高级选项 · 我的跳板机 / 代理”里填写一台双栈跳板机或代理。`;
  }
  if ((error?.code === "ENETUNREACH" || /ENETUNREACH/.test(message)) && config.jump) {
    return `SSH 连接失败：跳板机 ${config.jump.host} 也没有到目标主机的网络路由（${message}）。请确认跳板机本身能访问目标的 IPv6 地址。`;
  }
  if ((error?.code === "ENETUNREACH" || /ENETUNREACH/.test(message)) && config.proxy) {
    return `SSH 连接失败：代理 ${config.proxy.host} 也没有到目标主机的网络路由（${message}）。请确认代理本身能访问目标的 IPv6 地址。`;
  }
  if (error?.code === "ENETUNREACH" || /ENETUNREACH/.test(message)) {
    return `SSH 连接失败：当前出口没有到目标主机的网络路由（${message}）。`;
  }
  return `SSH 连接失败：${message}`;
}

const wss = new WebSocketServer({ noServer: true, maxPayload: 512 * 1024 });
server.on("upgrade", (req, socket, head) => {
  const pathname = new URL(req.url || "/", "http://localhost").pathname;
  if (pathname !== "/ws") {
    socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n");
    socket.destroy();
    return;
  }
  if (!sameOrigin(req) || !authState(req).authenticated) {
    socket.write("HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n");
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => wss.emit("connection", ws, req));
});

wss.on("connection", (ws) => {
  let ssh = null;
  let jumpClient = null;
  let outboundSocket = null;
  let stream = null;
  let connecting = false;
  let hostKeyChallenge = null;
  let keyboardFinish = null;
  let closed = false;
  const send = (payload) => { if (ws.readyState === ws.OPEN) ws.send(JSON.stringify(payload)); };
  const cleanupSsh = () => {
    try { stream?.end(); } catch {}
    try { ssh?.end(); } catch {}
    try { outboundSocket?.destroy?.(); } catch {}
    try { jumpClient?.end(); } catch {}
    stream = null; ssh = null; jumpClient = null; outboundSocket = null; connecting = false; keyboardFinish = null;
  };
  const heartbeat = setInterval(() => { if (ws.readyState === ws.OPEN) ws.ping(); }, 30000);
  heartbeat.unref();

  ws.on("message", (raw, isBinary) => {
    if (isBinary) {
      if (stream?.writable) stream.write(raw);
      return;
    }
    let message;
    try { message = JSON.parse(raw.toString("utf8")); }
    catch { send({ type: "error", message: "无效的客户端消息。" }); return; }

    if (message.type === "resize") {
      try { stream?.setWindow(clampInt(message.rows, 36, 8, 300), clampInt(message.cols, 120, 20, 500), 0, 0); } catch {}
      return;
    }
    if (message.type === "disconnect") {
      cleanupSsh();
      send({ type: "disconnected", message: "SSH 会话已断开。" });
      return;
    }
    if (message.type === "keyboard-interactive-response") {
      if (keyboardFinish) {
        const finish = keyboardFinish;
        keyboardFinish = null;
        finish(Array.isArray(message.answers) ? message.answers.map(String) : []);
      }
      return;
    }
    if (message.type !== "connect") return;
    if (connecting || ssh) {
      send({ type: "error", message: "已有 SSH 连接正在进行，请先断开。" });
      return;
    }
    let config;
    try { config = validateSshRequest(message); }
    catch (error) { send({ type: "error", message: error.message }); return; }
    if (config.authMethod === "publickey" && !config.privateKey.trim()) {
      send({ type: "error", message: "请填写 SSH 私钥。" });
      return;
    }

    connecting = true;
    hostKeyChallenge = null;
    ssh = new SSHClient();
    const via = config.jump ? `（经你的跳板机 ${config.jump.host}）` : config.proxy ? `（经你的 ${config.proxy.protocol.toUpperCase()} 代理 ${config.proxy.host}）` : JUMP_ENABLED ? `（经服务器跳板机 ${JUMP_HOST}）` : OUTBOUND_PROXY ? `（经服务器 ${OUTBOUND_PROXY.protocol.toUpperCase()} 代理）` : "";
    send({ type: "status", status: "connecting", message: `正在连接 ${config.username}@${config.host}:${config.port}${via}…` });

    ssh.on("ready", () => {
      send({ type: "status", status: "authenticating", message: "SSH 认证成功，正在打开终端…" });
      ssh.shell({ term: "xterm-256color", cols: config.cols, rows: config.rows }, (error, shellStream) => {
        connecting = false;
        if (error) {
          send({ type: "error", message: `无法打开 SSH 终端：${error.message}` });
          cleanupSsh();
          return;
        }
        stream = shellStream;
        send({ type: "ready", host: config.host, port: config.port, username: config.username, fingerprint: config.expectedFingerprint });
        stream.on("data", (data) => { if (ws.readyState === ws.OPEN) ws.send(data, { binary: true }); });
        stream.stderr.on("data", (data) => { if (ws.readyState === ws.OPEN) ws.send(data, { binary: true }); });
        stream.on("close", () => {
          if (!closed) send({ type: "disconnected", message: "SSH 终端已关闭。" });
          cleanupSsh();
        });
      });
    });
    ssh.on("keyboard-interactive", (name, instructions, _lang, prompts, finish) => {
      const looksLikePassword = prompts.length === 1 && /password|密码/i.test(prompts[0].prompt || "");
      if (config.authMethod === "password" && looksLikePassword && config.password) {
        finish([config.password]);
        return;
      }
      keyboardFinish = finish;
      send({
        type: "keyboard-interactive",
        name: name || "SSH 验证",
        instructions: instructions || "",
        prompts: prompts.map((prompt) => ({ prompt: prompt.prompt || "输入：", echo: Boolean(prompt.echo) }))
      });
    });
    ssh.on("error", (error) => {
      connecting = false;
      if (hostKeyChallenge) send({ type: "hostkey", ...hostKeyChallenge });
      else if (!closed) send({ type: "error", message: friendlySshError(error, config) });
      cleanupSsh();
    });
    ssh.on("close", () => {
      connecting = false;
      if (hostKeyChallenge && !closed) {
        send({ type: "hostkey", ...hostKeyChallenge });
        hostKeyChallenge = null;
      }
    });

    const options = {
      host: config.host,
      port: config.port,
      username: config.username,
      readyTimeout: 20000,
      keepaliveInterval: 15000,
      keepaliveCountMax: 3,
      tryKeyboard: config.authMethod !== "publickey",
      hostHash: "sha256",
      hostVerifier: (hashedKey) => {
        const fingerprint = fingerprintFromHex(hashedKey);
        if (normalizeFingerprint(config.expectedFingerprint) === normalizeFingerprint(fingerprint)) return true;
        hostKeyChallenge = {
          role: "target",
          host: config.host, port: config.port, fingerprint,
          changed: Boolean(config.expectedFingerprint),
          previousFingerprint: config.expectedFingerprint || null
        };
        return false;
      },
      algorithms: {
        serverHostKey: ["ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521", "rsa-sha2-512", "rsa-sha2-256", "ssh-rsa"]
      }
    };
    if (config.authMethod === "publickey") {
      options.privateKey = config.privateKey;
      if (config.passphrase) options.passphrase = config.passphrase;
    } else if (config.password) {
      options.password = config.password;
    }
    (async () => {
      try {
        const outbound = await openOutboundSocket(config);
        if (closed || !ssh) {
          try { outbound.socket?.destroy?.(); } catch {}
          try { outbound.jumpClient?.end(); } catch {}
          return;
        }
        outboundSocket = outbound.socket;
        jumpClient = outbound.jumpClient;
        if (outboundSocket) options.sock = outboundSocket;
        ssh.connect(options);
      } catch (error) {
        connecting = false;
        if (!closed && error.hostKeyChallenge) send({ type: "hostkey", ...error.hostKeyChallenge });
        else if (!closed) send({ type: "error", message: friendlySshError(error, config) });
        cleanupSsh();
      }
    })();
  });

  ws.on("close", () => { closed = true; clearInterval(heartbeat); cleanupSsh(); });
  ws.on("error", () => { closed = true; clearInterval(heartbeat); cleanupSsh(); });
  send({ type: "hello", message: "WebSocket 已连接。" });
});

server.on("clientError", (_error, socket) => {
  if (socket.writable) socket.end("HTTP/1.1 400 Bad Request\r\n\r\n");
});
server.listen(PORT, HOST, () => {
  console.log(`PaX WebSSH listening on ${HOST}:${PORT}`);
  console.log(`Trusted-device lifetime: ${Math.round(TRUSTED_DEVICE_TTL_SECONDS / 86400)} days`);
  console.log(`SSH outbound mode: ${outboundMode()}`);
});
function shutdown(signal) {
  console.log(`Received ${signal}; shutting down.`);
  for (const client of wss.clients) client.terminate();
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
