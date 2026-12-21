<p align="center">
  <img src="assets/banner.svg" alt="PaX WebSSH — Pax & xima original" width="100%">
</p>

<h1 align="center">PaX WebSSH</h1>

<p align="center">
  <strong>打开浏览器，连上你的服务器。</strong><br>
  毛玻璃网关 · 可信浏览器 · 多设备一键连接 · 跳板机 / 代理出口
</p>

<p align="center">
  <img alt="Version" src="https://img.shields.io/badge/version-2.5.2-7c3aed?style=flat-square">
  <img alt="Node.js" src="https://img.shields.io/badge/Node.js-%3E%3D22-339933?style=flat-square&logo=node.js&logoColor=white">
  <img alt="Terminal" src="https://img.shields.io/badge/terminal-xterm.js-22d3ee?style=flat-square">
  <img alt="Encryption" src="https://img.shields.io/badge/local%20secrets-AES--GCM-e879f9?style=flat-square">
</p>

<p align="center">
  <a href="#-三分钟部署">三分钟部署</a> ·
  <a href="#-使用攻略">使用攻略</a> ·
  <a href="#-ipv6-only-vps-怎么办">IPv6 攻略</a> ·
  <a href="#-安全清单">安全清单</a> ·
  <a href="#-故障排查">故障排查</a>
</p>

> **把麻烦留给程序，把方便留给人。**
>
> PaX WebSSH 是 Pax 与 xima 共同打造的原创 WebSSH：出门在外、临时借一台电脑、
> 或者目标只是一台 IPv6-only VPS 时，不用再跟客户端、账号密码和网络出口死磕。
> 第一次认真配置，之后在“我的设备”里点一下，就进终端。

---

## ✨ 为什么是 PaX WebSSH

| 痛点 | PaX 的解法 |
|---|---|
| 每次打开都要输网关账号密码 | **信任此浏览器**：签发 30 天可信设备 Cookie，下次自动跳过网关登录 |
| 服务器一多，账号密码填到手麻 | **我的设备**：最多保存 12 台，可滚动选择，一键“继续连接” |
| 连接失败后设备没保存，又要重填 | 点击连接时就先加密保存，不等 SSH 成功；成功后再更新上次连接时间 |
| 浏览器总把网关密码填进 SSH 框 | **自动填充隔离**：只有网关字段允许自动填充，SSH / 跳板机 / 代理字段全部隔离 |
| 部署平台没有 IPv6 出口，连不上纯 IPv6 VPS | 每位使用者可填自己的**双栈跳板机**或 **SOCKS5/HTTP 代理**，绕过去连接 |
| 怕连到假服务器 | SSH 主机与跳板机都做 **SHA-256 指纹确认**，指纹变化会重新警告 |
| 怕保存的密钥被服务器拿走 | 凭据用 **WebCrypto AES-GCM** 加密保存在当前浏览器，密钥不可导出、不上传保存 |

### 完整功能

- **毛玻璃登录页**：动态极光背景、网格、噪点、半透明玻璃卡片与 `backdrop-filter` 模糊，登录区字号与层级专门为清晰阅读调过。
- **SSH 认证**：密码、私钥（含口令、文件导入）、keyboard-interactive 交互验证。
- **完整终端**：xterm.js、窗口尺寸同步、复制选中、清屏、全屏、断开、返回设备列表。
- **多设备管理**：每台显示 `username@host:port`、认证方式、直连/跳板机/代理和上次连接时间；可一键连接、填入表单或单独删除。“添加另一台”只清空表单，不动已保存设备。
- **安全网关**：登录限速、HttpOnly + SameSite=Strict Cookie、HMAC 签名令牌、CSP、同源 WebSocket 校验。
- **单体架构**：网关登录、WebSocket 与 SSH 客户端由同一个 Node.js 服务完成，不用浏览器原生 Basic Auth 弹窗，也不启动 WebSSH2 子进程。

```mermaid
flowchart LR
    A["浏览器<br/>毛玻璃登录页 + xterm.js"] -->|"HTTPS / WSS"| B["PaX WebSSH<br/>Node.js 网关"]
    B -->|"SSH 直连"| C["你的 VPS"]
    B -->|"SSH 跳板机"| D["双栈跳板机"] --> C
    B -->|"SOCKS5 / HTTP 代理"| E["双栈代理"] --> C
    A -.->|"AES-GCM 加密凭据<br/>只存当前浏览器"| A
```

---

## 🚀 三分钟部署

先准备三样东西：

1. 一个支持 **Node.js 22+、HTTPS、WebSocket**，且能发起出站 TCP 连接的部署环境；
2. 一组独立的网关用户名和强密码；
3. 一串至少 32 位的随机 `SESSION_SECRET`，例如：

```bash
openssl rand -hex 32
```

### 方式一：云平台部署（推荐）

1. Fork 或导入本仓库，在部署平台创建 **Node.js Server** 项目并连接仓库，根目录选仓库根目录。
2. 设置命令：

   | 项目 | 命令 |
   |---|---|
   | Install | `npm install` |
   | Build | `npm run build` |
   | Start | `npm start` |

3. **不要手动设置 `PORT`**，由平台注入；服务默认绑定 `0.0.0.0:$PORT`。
4. 设置环境变量（最小集）：

   ```text
   APP_AUTH_USER=your-gateway-user
   APP_AUTH_PASSWORD=至少24位随机字符
   SESSION_SECRET=至少32位随机字符串
   COOKIE_SECURE=true
   ```

5. 绑定域名并启用 HTTPS，确认平台允许 **WebSocket Upgrade**。
6. 验收：
   - `https://你的域名/healthz` 返回 `{"ok":true,...}`
   - `https://你的域名/` 显示毛玻璃登录页

> 免费实例如果会休眠，SSH 长连接会在休眠、重启或维护时断开。需要持续在线，
> 就选不休眠的方案。

### 方式二：Docker

```bash
docker build -t pax-webssh .
docker run -d --name pax-webssh --restart unless-stopped \
  -p 8080:8080 \
  -e APP_AUTH_USER='your-gateway-user' \
  -e APP_AUTH_PASSWORD='至少24位随机字符' \
  -e SESSION_SECRET="$(openssl rand -hex 32)" \
  -e COOKIE_SECURE=true \
  pax-webssh
```

然后把你的 HTTPS 反向代理指向 `127.0.0.1:8080`，并确保代理转发 WebSocket。
容器内置 `/healthz` 健康检查。

### 方式三：本地运行

```bash
npm install
cp .env.example .env
# 编辑 .env，至少设置 APP_AUTH_USER、APP_AUTH_PASSWORD、SESSION_SECRET
set -a; source .env; set +a
npm run build
npm start
```

打开 <http://127.0.0.1:8080>。

> WebCrypto 加密保存密钥需要安全上下文：HTTPS 域名或 `http://localhost`。
> 普通 HTTP 域名下浏览器可能拒绝保存密钥。

### 环境变量全表

| 变量 | 必填 | 说明 |
|---|---:|---|
| `APP_AUTH_USER` | 是 | 网关用户名 |
| `APP_AUTH_PASSWORD` | 是 | 网关密码，建议至少 24 位随机字符；程序强制至少 12 位 |
| `SESSION_SECRET` | 强烈建议 | 至少 32 位随机字符串，签名会话与可信设备令牌；更换后所有可信浏览器失效 |
| `COOKIE_SECURE` | 否 | 生产环境建议 `true`；默认 `auto`，HTTPS 下自动启用 Secure Cookie |
| `TRUST_PROXY` | 否 | 默认 `true`，识别反向代理的 HTTPS 与真实 IP |
| `TRUSTED_DEVICE_TTL_SECONDS` | 否 | 可信浏览器有效期，默认 30 天 |
| `SESSION_TTL_SECONDS` | 否 | 普通会话有效期，默认 12 小时 |
| `ALLOWED_SSH_HOSTS` | 否 | SSH 主机白名单，逗号分隔，支持 `*.example.com`；留空表示允许任意主机 |
| `OUTBOUND_PROXY_URL` | 否 | 服务器默认双栈 SOCKS5/HTTP 代理出口，见 [IPv6 攻略](#-ipv6-only-vps-怎么办) |
| `JUMP_HOST` 等 | 否 | 服务器默认双栈 SSH 跳板机；与 `OUTBOUND_PROXY_URL` 只能二选一 |
| `HOST` / `PORT` | 否 | 监听地址与端口；云平台部署时不要手动设置 `PORT` |

完整示例见 [`.env.example`](.env.example)。**不要把真实 `.env` 提交到 Git。**

---

## 🧭 使用攻略

### 第一次连接

1. 打开你的 PaX WebSSH 域名，输入网关用户名和密码，保持“信任此浏览器”开启。
2. 填写 SSH 主机、端口、用户名，选择密码或私钥认证，保持“记住此设备与密钥”开启。
3. 首次连接新服务器时，核对弹出的 **SHA-256 主机指纹**，确认无误再信任。
4. 进入终端。搞定——这台设备已经进了“我的设备”。

### 之后每一次

- 打开页面：自动跳过网关登录；
- 在“我的设备”里点任意一台的 **“继续连接”**：直接进终端，不用再填账号密码；
- 已保存设备的密码框保持空白，只显示“已保存的密码将自动使用”，这是故意的；
- 添加新服务器：点“添加另一台”，只清空表单，已保存设备和密钥都保留；
- 终端里点“更换设备”：返回设备列表，不删除任何设备；
- 公共电脑用完：点 **“忘记此浏览器”**，清除可信 Cookie、全部设备、加密密钥和指纹记录。

### 指纹怎么核对

在服务器本机或可信渠道执行：

```bash
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

把输出的 `SHA256:...` 与 PaX 弹窗逐字对比。指纹突然变化时先停下，
确认是不是重装系统或换了主机密钥，别无脑点信任。

---

## 🌐 IPv6-only VPS 怎么办

如果连接纯 IPv6 VPS 时出现：

```text
connect ENETUNREACH 2a02:...:22 - Local (:::0)
```

这表示部署环境没有可用的 IPv6 出站路由，连接在到达 VPS 之前就失败了，
与 SSH 密码、私钥或指纹无关。把 IPv6 地址加方括号也救不了——**缺的是路，不是写法**。

按优先级选一条路：

| 方案 | 适合谁 | 怎么做 |
|---|---|---|
| 直连 IPv4 | VPS 有 IPv4 地址 | 直接填 IPv4，最简单 |
| 换双栈部署 | 你能控制部署环境 | 把 PaX 部署到支持 IPv6 出站的服务器或平台 |
| **我的跳板机**（推荐） | 每位使用者自己有双栈机器 | 登录页“高级选项”填自己的跳板机，密码或私钥均可 |
| **我的代理** | 已有双栈 SOCKS5/HTTP 代理 | 登录页“高级选项”填自己的代理；与跳板机互斥，二选一 |
| 服务器默认出口 | 部署者统一提供出口 | 后台配置 `JUMP_HOST` 或 `OUTBOUND_PROXY_URL` |

连接路径变成：

```text
PaX WebSSH ──IPv4──▶ 你的跳板机 / 代理 ──IPv6──▶ IPv6-only VPS
```

细节：

- 勾选“记住此设备与密钥”后，跳板机/代理凭据会随目标设备一起加密保存在当前浏览器，下次一键继续连接。
- 首次经跳板机连接会先弹出**跳板机指纹**确认，核对后再信任。
- 跳板机 SSH 服务必须允许 TCP 转发：`AllowTcpForwarding yes`。
- 使用者开启自己的跳板机/代理时，优先于服务器默认出口。
- 设置了 `ALLOWED_SSH_HOSTS` 白名单时，目标主机、跳板机和代理主机都必须在白名单内。
- 不要使用无认证的开放代理。

服务器默认跳板机示例：

```text
JUMP_HOST=jump.example.com
JUMP_PORT=22
JUMP_USERNAME=deploy
JUMP_PASSWORD=跳板机密码
JUMP_HOST_FINGERPRINT=SHA256:跳板机主机指纹
```

也可以用 `JUMP_PRIVATE_KEY` 代替 `JUMP_PASSWORD`，私钥换行写成 `\n`。

服务器默认代理示例：

```text
OUTBOUND_PROXY_URL=socks5://username:password@proxy.example.com:1080
```

> ⚠️ `OUTBOUND_PROXY_URL` 只是让服务器使用一个**已经存在的**代理服务作为默认出口。
> 把它敲进后台不会自动生成代理服务，也不会自动在登录页出现输入框——
> 登录页的“我的代理”在“高级选项”里，每位使用者填自己的。
> 没有真实代理时，请删掉这个变量，否则所有连接都会被强制走一个不存在的出口。

---

## 🔐 安全清单

WebSSH 是高权限入口。部署前逐项打勾：

- [ ] 全站 HTTPS，`COOKIE_SECURE=true`
- [ ] 网关密码独立、至少 24 位随机字符，不与任何 SSH 密码相同
- [ ] `SESSION_SECRET` 至少 32 位随机字符串，只放在部署平台的环境变量里
- [ ] 设置 `ALLOWED_SSH_HOSTS`，只允许连接自己的服务器、跳板机和代理
- [ ] SSH 使用普通用户 + 私钥登录，按需 sudo；避免 root 密码登录
- [ ] `.env`、真实密码、私钥、代理凭据从未进入 Git
- [ ] 公共电脑不开信任、不记密钥，用完点“忘记此浏览器”

还要知道的边界：

- 已保存的 SSH 密钥只在当前浏览器加密保存，但浏览器若被恶意扩展或同源 XSS 控制，仍可能被滥用。
- “忘记此浏览器”会在当前服务进程中撤销该可信设备；服务重启后内存撤销记录会清空。怀疑可信 Cookie 被复制时，立即更换 `SESSION_SECRET`，全部可信浏览器立刻失效。
- 更多说明见 [`SECURITY.md`](SECURITY.md)。

---

## 🛠 故障排查

| 现象 | 真正原因 | 解法 |
|---|---|---|
| `ENETUNREACH ... - Local (:::0)` | 部署环境没有 IPv6 出站路由 | 看 [IPv6 攻略](#-ipv6-only-vps-怎么办)，走跳板机/代理 |
| 页面能开，连接时 WebSocket 断开 | 反向代理或平台没转发 WebSocket Upgrade | 开启 WebSocket 转发；确认平台允许长连接 |
| 密钥保存失败 | 不在安全上下文 | 用 HTTPS 域名或 `http://localhost` |
| 浏览器把网关密码填进 SSH 框 | 旧版或浏览器强行自动填充 | 升级到 v2.5.2；已保存设备密码框本就应为空 |
| 设置了 `OUTBOUND_PROXY_URL` 却没出现输入框 | 它是后台默认出口，不是页面功能 | 页面入口在“高级选项 · 我的跳板机 / 代理”；没有真实代理就删掉该变量 |
| 所有可信浏览器突然失效 | `SESSION_SECRET` 被更换 | 预期行为；重新登录并信任即可 |
| SSH 连一会儿就断 | 免费实例休眠、重启或维护 | 换不休眠的方案，或接受重连 |
| 指纹变化警告 | 服务器重装、换密钥，或真的有中间人 | 通过可信渠道核对新指纹后再信任 |

---

## 🧪 开发与测试

```bash
npm ci
npm run build
npm test
```

端到端测试会在本机启动临时 SSH 服务和 PaX 网关，验证健康检查、网关登录、
可信浏览器、指纹确认、终端输入输出与缩放、忘记设备、跳板机、代理和多设备列表。
GitHub Actions 会在每次 push 和 PR 时自动跑同一套验证。

```text
.
├── assets/
│   └── banner.svg      # 项目横幅
├── public/
│   ├── index.html      # 毛玻璃登录页与终端界面
│   ├── styles.css      # 视觉样式
│   ├── app.js          # 可信设备、加密保存、多设备、终端逻辑
│   └── favicon.svg
├── test/
│   └── e2e.mjs         # 端到端验证
├── build.mjs           # 构建检查
├── server.mjs          # 网关、会话、WebSocket、SSH 服务
├── Dockerfile
├── package.json
└── .env.example
```

欢迎 Issue 和 PR：报问题时请带上版本、部署方式和脱敏后的报错，
**不要贴真实密码、私钥或代理凭据**。

---

---

## © 版权说明

Copyright © 2026 Pax & xima. All rights reserved.

本仓库目前**未添加开源许可证**。公开可见不等于授权使用：未经版权持有人书面许可，
不得复制、修改、分发或将本项目用于商业用途。许可证方案确定后会在此处更新。

<p align="center">
  <strong>PaX WebSSH · Pax &amp; xima original</strong><br>
  把麻烦留给程序，把方便留给人。
</p>
