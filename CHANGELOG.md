# Changelog

## v2.5.2 — 2026-12-21

- 修复登录页顶部大面积空白：装饰光晕不再占位把卡片内容向下推，左右两栏改为顶部对齐，左侧文案滚动时吸顶跟随。
- CI 升级 actions/checkout 与 actions/setup-node 至 v7，消除 Node 20 弃用警告，并同时在 Node 22 与 Node 24 上运行测试。

## v2.5.1 — 2026-12-21

PaX WebSSH 的正式版：**Pax & xima original**。

- 毛玻璃登录页与完整 xterm.js 终端。
- 可信浏览器免网关登录，默认有效期 30 天。
- “我的设备”最多保存 12 台服务器，可滚动选择、一键继续连接、单独删除；
  点击连接时即加密保存，不必等 SSH 成功。
- SSH、跳板机与代理凭据使用 WebCrypto AES-GCM 加密保存在当前浏览器，
  加密密钥为不可导出的 IndexedDB 密钥。
- 每位使用者可在登录页填写自己的双栈 SSH 跳板机或 SOCKS5/HTTP 代理，
  用于连接 IPv6-only VPS 或内网机器。
- SSH 主机与跳板机 SHA-256 指纹确认。
- 浏览器自动填充隔离：网关凭据不会串填到 SSH、跳板机或代理密码框。
- 登录限速、HttpOnly + SameSite=Strict Cookie、HMAC 签名令牌、CSP 与
  同源 WebSocket 校验。
- 端到端测试覆盖网关、可信浏览器、指纹、终端、跳板机、代理与多设备列表。
