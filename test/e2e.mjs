import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import net from "node:net";
import { createHash } from "node:crypto";
import ssh2 from "ssh2";
import WebSocket from "ws";

const APP_PORT = 18080;
const BASE = `http://127.0.0.1:${APP_PORT}`;
const GATEWAY_USER = "admin";
const GATEWAY_PASSWORD = "test-gateway-password-123456";
const SSH_USER = "deploy";
const SSH_PASSWORD = "test-ssh-password";

const hostKey = ssh2.utils.generateKeyPairSync("ed25519");
const sshServer = new ssh2.Server({ hostKeys: [hostKey.private] }, (client) => {
  client.on("authentication", (ctx) => {
    if (ctx.method === "password" && ctx.username === SSH_USER && ctx.password === SSH_PASSWORD) ctx.accept();
    else ctx.reject(["password"]);
  });
  client.on("ready", () => {
    client.on("session", (accept) => {
      const session = accept();
      session.on("pty", (acceptPty) => acceptPty());
      session.on("window-change", (acceptWindow) => acceptWindow?.());
      session.on("shell", (acceptShell) => {
        const stream = acceptShell();
        stream.write("Welcome to PaX test SSH\r\n$ ");
        stream.on("data", (data) => {
          const text = data.toString("utf8");
          stream.write(text);
          if (text.includes("echo PAX_OK")) {
            stream.write("\r\nPAX_OK_OUTPUT\r\n$ ");
          }
        });
      });
    });
  });
  client.on("error", () => {});
});

await new Promise((resolve) => sshServer.listen(0, "127.0.0.1", resolve));
const sshPort = sshServer.address().port;

// Minimal authenticated SOCKS5 proxy used to verify OUTBOUND_PROXY_URL.
const socksServer = net.createServer((client) => {
  let stage = 0;
  let buffer = Buffer.alloc(0);
  client.on("data", (chunk) => {
    buffer = Buffer.concat([buffer, chunk]);
    if (stage === 0) {
      if (buffer.length < 2 || buffer.length < 2 + buffer[1]) return;
      buffer = buffer.subarray(2 + buffer[1]);
      stage = 1;
      client.write(Buffer.from([0x05, 0x02]));
    }
    if (stage === 1) {
      if (buffer.length < 2) return;
      const userLength = buffer[1];
      if (buffer.length < 3 + userLength) return;
      const passLength = buffer[2 + userLength];
      if (buffer.length < 3 + userLength + passLength) return;
      const user = buffer.subarray(2, 2 + userLength).toString();
      const pass = buffer.subarray(3 + userLength, 3 + userLength + passLength).toString();
      buffer = buffer.subarray(3 + userLength + passLength);
      stage = 2;
      client.write(Buffer.from([0x01, user === "proxyuser" && pass === "proxypass" ? 0x00 : 0x01]));
    }
    if (stage === 2) {
      if (buffer.length < 4) return;
      const atyp = buffer[3];
      let host;
      let offset;
      if (atyp === 0x01) {
        if (buffer.length < 10) return;
        host = [...buffer.subarray(4, 8)].join(".");
        offset = 8;
      } else if (atyp === 0x03) {
        if (buffer.length < 5 || buffer.length < 5 + buffer[4]) return;
        host = buffer.subarray(5, 5 + buffer[4]).toString();
        offset = 5 + buffer[4];
      } else if (atyp === 0x04) {
        if (buffer.length < 22) return;
        const groups = [];
        for (let i = 0; i < 16; i += 2) groups.push(buffer.readUInt16BE(4 + i).toString(16));
        host = groups.join(":");
        offset = 20;
      } else {
        client.destroy();
        return;
      }
      if (buffer.length < offset + 2) return;
      const port = buffer.readUInt16BE(offset);
      const rest = buffer.subarray(offset + 2);
      stage = 3;
      const upstream = net.createConnection({ host, port }, () => {
        client.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
        if (rest.length) upstream.write(rest);
        client.pipe(upstream);
        upstream.pipe(client);
      });
      upstream.on("error", () => client.destroy());
    }
  });
  client.on("error", () => {});
});
await new Promise((resolve) => socksServer.listen(0, "127.0.0.1", resolve));
const socksPort = socksServer.address().port;

// SSH jump host used to verify JUMP_HOST forwarding.
const jumpKey = ssh2.utils.generateKeyPairSync("ed25519");
const jumpFingerprint = `SHA256:${createHash("sha256")
  .update(ssh2.utils.parseKey(jumpKey.public).getPublicSSH())
  .digest("base64")
  .replace(/=+$/, "")}`;
const jumpServer = new ssh2.Server({ hostKeys: [jumpKey.private] }, (client) => {
  client.on("authentication", (ctx) => {
    if (ctx.method === "password" && ctx.username === "jump" && ctx.password === "jump-password") ctx.accept();
    else ctx.reject(["password"]);
  });
  client.on("ready", () => {
    client.on("tcpip", (accept, reject, info) => {
      const upstream = net.createConnection({ host: info.destIP, port: info.destPort }, () => {
        const stream = accept();
        stream.pipe(upstream);
        upstream.pipe(stream);
      });
      upstream.on("error", () => reject());
    });
  });
  client.on("error", () => {});
});
await new Promise((resolve) => jumpServer.listen(0, "127.0.0.1", resolve));
const jumpPort = jumpServer.address().port;
let app2;
let app3;

const app = spawn(process.execPath, ["server.mjs"], {
  cwd: new URL("..", import.meta.url),
  env: {
    ...process.env,
    PORT: String(APP_PORT),
    HOST: "127.0.0.1",
    APP_AUTH_USER: GATEWAY_USER,
    APP_AUTH_PASSWORD: GATEWAY_PASSWORD,
    SESSION_SECRET: "test-session-secret-at-least-32-characters",
    COOKIE_SECURE: "false",
    ALLOWED_SSH_HOSTS: "127.0.0.1",
    OUTBOUND_PROXY_URL: `socks5://proxyuser:proxypass@127.0.0.1:${socksPort}`
  },
  stdio: ["ignore", "pipe", "pipe"]
});
let appOutput = "";
app.stdout.on("data", (data) => { appOutput += data; });
app.stderr.on("data", (data) => { appOutput += data; });

function cookiePair(setCookie) {
  return setCookie.split(";")[0];
}
function findCookie(response, name) {
  const cookies = response.headers.getSetCookie?.() || [];
  const found = cookies.find((cookie) => cookie.startsWith(`${name}=`));
  assert.ok(found, `missing ${name} cookie`);
  return cookiePair(found);
}
async function waitForHealth(base = BASE) {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    try {
      const response = await fetch(`${base}/healthz`);
      if (response.ok) return response.json();
    } catch {}
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw new Error(`app did not start\n${appOutput}`);
}
function connectWs(cookie, port = APP_PORT, base = BASE) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/ws`, {
      headers: { Cookie: cookie, Origin: base }
    });
    ws.once("open", () => resolve(ws));
    ws.once("error", reject);
  });
}
function nextMessage(ws, predicate, timeoutMs = 10000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error("timed out waiting for WebSocket message"));
    }, timeoutMs);
    const onMessage = (data, isBinary) => {
      const value = isBinary ? { binary: data.toString("utf8") } : JSON.parse(data.toString("utf8"));
      if (predicate(value)) {
        cleanup();
        resolve(value);
      }
    };
    const cleanup = () => {
      clearTimeout(timer);
      ws.off("message", onMessage);
    };
    ws.on("message", onMessage);
  });
}

try {
  const health = await waitForHealth();
  assert.equal(health.ok, true);
  assert.equal(health.outboundMode, "socks5");
  assert.equal(health.version, "2.5.3");
  assert.equal(health.perUserJumpHost, true);
  assert.equal(health.perUserProxy, true);
  console.log("✓ health check");

  const page = await fetch(BASE).then((response) => response.text());
  assert.match(page, /glass-card/);
  assert.match(page, /信任此浏览器/);
  assert.match(page, /更换设备/);
  assert.match(page, /我的设备/);
  assert.match(page, /添加另一台/);
  assert.match(page, /id="deviceList"/);
  assert.match(page, /最多 12 台/);
  assert.match(page, /自动连接只作用于最近连接的一台/);
  assert.equal((page.match(/autocomplete="username"/g) || []).length, 1);
  assert.equal((page.match(/autocomplete="current-password"/g) || []).length, 1);
  assert.ok((page.match(/autocomplete="new-password"/g) || []).length >= 5);
  assert.ok((page.match(/data-lpignore="true"/g) || []).length >= 15);
  assert.match(page, /name="pax-ssh-secret"/);
  assert.match(page, /name="pax-proxy-secret"/);
  assert.match(page, /styles\.css\?v=2\.5\.3/);
  assert.match(page, /app\.js\?v=2\.5\.3/);
  assert.match(page, /id="jumpFields" class="jump-fields"/);
  assert.match(page, /id="proxyFields" class="proxy-fields"/);
  assert.match(page, /高级选项 · 我的跳板机 \/ 代理/);
  assert.match(page, /使用我的跳板机/);
  assert.match(page, /使用我的代理/);
  assert.match(page, /id="proxyHost"/);
  assert.match(page, /不会自动生成代理服务/);
  const appScript = await fetch(`${BASE}/app.js?v=2.5.3`).then((response) => response.text());
  assert.match(appScript, /pax\.webssh\.devices\.v2/);
  assert.match(appScript, /MAX_SAVED_DEVICES = 12/);
  assert.match(appScript, /pax\.webssh\.profile\.v1/);
  assert.match(appScript, /loadSavedDevices/);
  assert.match(appScript, /deviceIdentity/);
  assert.match(appScript, /继续连接/);
  assert.match(appScript, /deleteSavedDevice/);
  assert.match(appScript, /clearAllSavedDevices/);
  assert.match(appScript, /persistProfile\(config, \{ successful: false \}\)/);
  assert.match(appScript, /persistProfile\(config, \{ successful: true \}\)/);
  assert.match(appScript, /设备保存失败/);
  assert.match(appScript, /密钥加密保存失败/);
  const styles = await fetch(`${BASE}/styles.css?v=2.5.3`).then((response) => response.text());
  assert.match(styles, /\.glass-card > \*:not\(\.card-glow\)/);
  assert.match(styles, /align-items: start/);
  assert.match(styles, /\.hero-copy \{[^}]*justify-content: center/);
  assert.match(styles, /\.device-list \{[\s\S]*overflow-y: auto/);
  assert.match(styles, /max-height: min\(46vh, 430px\)/);
  console.log("✓ glass login page + multi-device storage");

  const anonymous = await fetch(`${BASE}/api/session`).then((response) => response.json());
  assert.equal(anonymous.authenticated, false);

  const wrong = await fetch(`${BASE}/api/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: BASE },
    body: JSON.stringify({ username: GATEWAY_USER, password: "wrong-password", trustDevice: true })
  });
  assert.equal(wrong.status, 401);
  console.log("✓ wrong gateway password rejected");

  const login = await fetch(`${BASE}/api/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: BASE },
    body: JSON.stringify({ username: GATEWAY_USER, password: GATEWAY_PASSWORD, trustDevice: true })
  });
  assert.equal(login.status, 200);
  const sessionCookie = findCookie(login, "pax_session");
  const trustedCookie = findCookie(login, "pax_trusted_device");
  console.log("✓ gateway login + trusted-device cookie");

  const trustedSessionResponse = await fetch(`${BASE}/api/session`, {
    headers: { Cookie: trustedCookie }
  });
  const trustedSession = await trustedSessionResponse.json();
  assert.equal(trustedSession.authenticated, true);
  assert.equal(trustedSession.trusted, true);
  findCookie(trustedSessionResponse, "pax_session");
  console.log("✓ trusted browser skips gateway password");

  const ws1 = await connectWs(sessionCookie);
  ws1.send(JSON.stringify({
    type: "connect", host: "127.0.0.1", port: sshPort, username: SSH_USER,
    authMethod: "password", password: SSH_PASSWORD, expectedFingerprint: "", cols: 100, rows: 30
  }));
  const hostKeyMessage = await nextMessage(ws1, (message) => message.type === "hostkey");
  assert.match(hostKeyMessage.fingerprint, /^SHA256:/);
  ws1.close();
  console.log(`✓ unknown SSH host key requires trust (${hostKeyMessage.fingerprint})`);

  const ws2 = await connectWs(sessionCookie);
  const readyPromise = nextMessage(ws2, (message) => message.type === "ready");
  const welcomePromise = nextMessage(ws2, (message) => message.binary?.includes("Welcome to PaX test SSH"));
  ws2.send(JSON.stringify({
    type: "connect", host: "127.0.0.1", port: sshPort, username: SSH_USER,
    authMethod: "password", password: SSH_PASSWORD,
    expectedFingerprint: hostKeyMessage.fingerprint, cols: 100, rows: 30
  }));
  await readyPromise;
  await welcomePromise;
  console.log("✓ SOCKS5 outbound proxy + trusted host key + SSH shell opened");

  const outputPromise = nextMessage(ws2, (message) => message.binary?.includes("PAX_OK_OUTPUT"));
  ws2.send(Buffer.from("echo PAX_OK\n"));
  await outputPromise;
  ws2.send(JSON.stringify({ type: "resize", cols: 120, rows: 36 }));
  ws2.send(JSON.stringify({ type: "disconnect" }));
  await nextMessage(ws2, (message) => message.type === "disconnected");
  ws2.close();
  console.log("✓ terminal input/output, resize and disconnect");

  const logout = await fetch(`${BASE}/api/logout`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: BASE, Cookie: `${sessionCookie}; ${trustedCookie}` },
    body: JSON.stringify({ forgetDevice: true })
  });
  assert.equal(logout.status, 200);
  const afterForget = await fetch(`${BASE}/api/session`, { headers: { Cookie: trustedCookie } })
    .then((response) => response.json());
  assert.equal(afterForget.authenticated, false);
  console.log("✓ forget-device revokes trusted browser in current process");

  // Second app instance: same target, reached through an SSH jump host.
  const APP2_PORT = 18081;
  const BASE2 = `http://127.0.0.1:${APP2_PORT}`;
  app2 = spawn(process.execPath, ["server.mjs"], {
    cwd: new URL("..", import.meta.url),
    env: {
      ...process.env,
      PORT: String(APP2_PORT),
      HOST: "127.0.0.1",
      APP_AUTH_USER: GATEWAY_USER,
      APP_AUTH_PASSWORD: GATEWAY_PASSWORD,
      SESSION_SECRET: "test-session-secret-at-least-32-characters",
      COOKIE_SECURE: "false",
      ALLOWED_SSH_HOSTS: "127.0.0.1",
      JUMP_HOST: "127.0.0.1",
      JUMP_PORT: String(jumpPort),
      JUMP_USERNAME: "jump",
      JUMP_PASSWORD: "jump-password",
      JUMP_HOST_FINGERPRINT: jumpFingerprint
    },
    stdio: ["ignore", "pipe", "pipe"]
  });
  app2.stdout.on("data", (data) => { appOutput += data; });
  app2.stderr.on("data", (data) => { appOutput += data; });
  const health2 = await waitForHealth(BASE2);
  assert.equal(health2.outboundMode, "ssh-jump-host");
  const login2 = await fetch(`${BASE2}/api/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: BASE2 },
    body: JSON.stringify({ username: GATEWAY_USER, password: GATEWAY_PASSWORD, trustDevice: false })
  });
  assert.equal(login2.status, 200);
  const sessionCookie2 = findCookie(login2, "pax_session");
  const ws3 = await connectWs(sessionCookie2, APP2_PORT, BASE2);
  const ready3 = nextMessage(ws3, (message) => message.type === "ready");
  const output3 = nextMessage(ws3, (message) => message.binary?.includes("PAX_OK_OUTPUT"));
  ws3.send(JSON.stringify({
    type: "connect", host: "127.0.0.1", port: sshPort, username: SSH_USER,
    authMethod: "password", password: SSH_PASSWORD,
    expectedFingerprint: hostKeyMessage.fingerprint, cols: 100, rows: 30
  }));
  await ready3;
  ws3.send(Buffer.from("echo PAX_OK\n"));
  await output3;
  ws3.close();
  console.log("✓ SSH jump-host forwarding to target");

  // Third app instance: no server-wide outbound route. The user supplies
  // their own jump host from the login page (per-user jump host).
  const APP3_PORT = 18082;
  const BASE3 = `http://127.0.0.1:${APP3_PORT}`;
  app3 = spawn(process.execPath, ["server.mjs"], {
    cwd: new URL("..", import.meta.url),
    env: {
      ...process.env,
      PORT: String(APP3_PORT),
      HOST: "127.0.0.1",
      APP_AUTH_USER: GATEWAY_USER,
      APP_AUTH_PASSWORD: GATEWAY_PASSWORD,
      SESSION_SECRET: "test-session-secret-at-least-32-characters",
      COOKIE_SECURE: "false",
      ALLOWED_SSH_HOSTS: "127.0.0.1",
      OUTBOUND_PROXY_URL: "",
      JUMP_HOST: ""
    },
    stdio: ["ignore", "pipe", "pipe"]
  });
  app3.stdout.on("data", (data) => { appOutput += data; });
  app3.stderr.on("data", (data) => { appOutput += data; });
  const health3 = await waitForHealth(BASE3);
  assert.equal(health3.outboundMode, "direct");
  const login3 = await fetch(`${BASE3}/api/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: BASE3 },
    body: JSON.stringify({ username: GATEWAY_USER, password: GATEWAY_PASSWORD, trustDevice: false })
  });
  assert.equal(login3.status, 200);
  const sessionCookie3 = findCookie(login3, "pax_session");
  const session3 = await fetch(`${BASE3}/api/session`, { headers: { Cookie: sessionCookie3 } })
    .then((response) => response.json());
  assert.equal(session3.outboundMode, "direct");
  assert.equal(session3.perUserJumpHost, true);
  assert.equal(session3.perUserProxy, true);

  // Per-user jump without a trusted fingerprint must ask to confirm the
  // jump host key first (role: "jump"), before reaching the target.
  const ws4 = await connectWs(sessionCookie3, APP3_PORT, BASE3);
  const jumpKeyMessagePromise = nextMessage(ws4, (message) => message.type === "hostkey");
  ws4.send(JSON.stringify({
    type: "connect", host: "127.0.0.1", port: sshPort, username: SSH_USER,
    authMethod: "password", password: SSH_PASSWORD,
    expectedFingerprint: hostKeyMessage.fingerprint, cols: 100, rows: 30,
    jump: {
      enabled: true, host: "127.0.0.1", port: jumpPort, username: "jump",
      authMethod: "password", password: "jump-password", expectedFingerprint: ""
    }
  }));
  const jumpKeyMessage = await jumpKeyMessagePromise;
  assert.equal(jumpKeyMessage.role, "jump");
  assert.equal(jumpKeyMessage.fingerprint, jumpFingerprint);
  ws4.close();
  console.log("✓ per-user jump host key requires trust first");

  // Incomplete per-user jump config is rejected with a clear error.
  const ws5 = await connectWs(sessionCookie3, APP3_PORT, BASE3);
  const jumpErrorPromise = nextMessage(ws5, (message) => message.type === "error");
  ws5.send(JSON.stringify({
    type: "connect", host: "127.0.0.1", port: sshPort, username: SSH_USER,
    authMethod: "password", password: SSH_PASSWORD,
    expectedFingerprint: hostKeyMessage.fingerprint, cols: 100, rows: 30,
    jump: { enabled: true, host: "127.0.0.1", port: jumpPort, username: "jump", authMethod: "password", password: "" }
  }));
  const jumpError = await jumpErrorPromise;
  assert.match(jumpError.message, /跳板机密码/);
  ws5.close();
  console.log("✓ incomplete per-user jump config rejected");

  // Trusted per-user jump fingerprint: full path page -> jump -> target.
  const ws6 = await connectWs(sessionCookie3, APP3_PORT, BASE3);
  const ready6 = nextMessage(ws6, (message) => message.type === "ready");
  const status6 = nextMessage(ws6, (message) => message.type === "status" && /你的跳板机/.test(message.message || ""));
  const output6 = nextMessage(ws6, (message) => message.binary?.includes("PAX_OK_OUTPUT"));
  ws6.send(JSON.stringify({
    type: "connect", host: "127.0.0.1", port: sshPort, username: SSH_USER,
    authMethod: "password", password: SSH_PASSWORD,
    expectedFingerprint: hostKeyMessage.fingerprint, cols: 100, rows: 30,
    jump: {
      enabled: true, host: "127.0.0.1", port: jumpPort, username: "jump",
      authMethod: "password", password: "jump-password",
      expectedFingerprint: jumpKeyMessage.fingerprint
    }
  }));
  await status6;
  await ready6;
  ws6.send(Buffer.from("echo PAX_OK\n"));
  await output6;
  ws6.close();
  console.log("✓ per-user jump host from login page reaches target");

  // Incomplete per-user proxy config is rejected with a clear error.
  const ws7 = await connectWs(sessionCookie3, APP3_PORT, BASE3);
  const proxyErrorPromise = nextMessage(ws7, (message) => message.type === "error");
  ws7.send(JSON.stringify({
    type: "connect", host: "127.0.0.1", port: sshPort, username: SSH_USER,
    authMethod: "password", password: SSH_PASSWORD,
    expectedFingerprint: hostKeyMessage.fingerprint, cols: 100, rows: 30,
    proxy: { enabled: true, protocol: "socks5", host: "", port: socksPort, username: "proxyuser", password: "proxypass" }
  }));
  const proxyError = await proxyErrorPromise;
  assert.match(proxyError.message, /代理主机/);
  ws7.close();
  console.log("✓ incomplete per-user proxy config rejected");

  // Per-user jump host and proxy are mutually exclusive.
  const ws8 = await connectWs(sessionCookie3, APP3_PORT, BASE3);
  const exclusiveErrorPromise = nextMessage(ws8, (message) => message.type === "error");
  ws8.send(JSON.stringify({
    type: "connect", host: "127.0.0.1", port: sshPort, username: SSH_USER,
    authMethod: "password", password: SSH_PASSWORD,
    expectedFingerprint: hostKeyMessage.fingerprint, cols: 100, rows: 30,
    jump: {
      enabled: true, host: "127.0.0.1", port: jumpPort, username: "jump",
      authMethod: "password", password: "jump-password",
      expectedFingerprint: jumpKeyMessage.fingerprint
    },
    proxy: { enabled: true, protocol: "socks5", host: "127.0.0.1", port: socksPort, username: "proxyuser", password: "proxypass" }
  }));
  const exclusiveError = await exclusiveErrorPromise;
  assert.match(exclusiveError.message, /只能选择一种/);
  ws8.close();
  console.log("✓ per-user jump host and proxy are mutually exclusive");

  // Per-user SOCKS5 proxy from the login page reaches the target even when
  // the server itself has no default outbound route.
  const ws9 = await connectWs(sessionCookie3, APP3_PORT, BASE3);
  const ready9 = nextMessage(ws9, (message) => message.type === "ready");
  const status9 = nextMessage(ws9, (message) => message.type === "status" && /你的 SOCKS5 代理/.test(message.message || ""));
  const output9 = nextMessage(ws9, (message) => message.binary?.includes("PAX_OK_OUTPUT"));
  ws9.send(JSON.stringify({
    type: "connect", host: "127.0.0.1", port: sshPort, username: SSH_USER,
    authMethod: "password", password: SSH_PASSWORD,
    expectedFingerprint: hostKeyMessage.fingerprint, cols: 100, rows: 30,
    proxy: { enabled: true, protocol: "socks5", host: "127.0.0.1", port: socksPort, username: "proxyuser", password: "proxypass" }
  }));
  await status9;
  await ready9;
  ws9.send(Buffer.from("echo PAX_OK\n"));
  await output9;
  ws9.close();
  console.log("✓ per-user SOCKS5 proxy from login page reaches target");

  // A per-user proxy takes precedence over the server-default proxy: with a
  // wrong per-user proxy password the connection must fail instead of
  // silently falling back to the working server-default OUTBOUND_PROXY_URL.
  const loginAgain = await fetch(`${BASE}/api/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Origin: BASE },
    body: JSON.stringify({ username: GATEWAY_USER, password: GATEWAY_PASSWORD, trustDevice: false })
  });
  assert.equal(loginAgain.status, 200);
  const sessionCookieAgain = findCookie(loginAgain, "pax_session");
  const ws10 = await connectWs(sessionCookieAgain);
  const precedenceErrorPromise = nextMessage(ws10, (message) => message.type === "error");
  ws10.send(JSON.stringify({
    type: "connect", host: "127.0.0.1", port: sshPort, username: SSH_USER,
    authMethod: "password", password: SSH_PASSWORD,
    expectedFingerprint: hostKeyMessage.fingerprint, cols: 100, rows: 30,
    proxy: { enabled: true, protocol: "socks5", host: "127.0.0.1", port: socksPort, username: "proxyuser", password: "wrong-proxy-password" }
  }));
  const precedenceError = await precedenceErrorPromise;
  assert.match(precedenceError.message, /SOCKS5 代理认证失败/);
  ws10.close();
  console.log("✓ per-user proxy takes precedence over server-default proxy");

  console.log("\nAll PaX WebSSH end-to-end tests passed.");
} finally {
  app.kill("SIGTERM");
  app2?.kill("SIGTERM");
  app3?.kill("SIGTERM");
  await Promise.all([
    new Promise((resolve) => sshServer.close(resolve)),
    new Promise((resolve) => socksServer.close(resolve)),
    new Promise((resolve) => jumpServer.close(resolve))
  ]);
}
