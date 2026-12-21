(() => {
  "use strict";

  const PROFILE_KEY = "pax.webssh.profile.v1";
  const DEVICES_KEY = "pax.webssh.devices.v2";
  const MAX_SAVED_DEVICES = 12;
  const HOST_KEYS_KEY = "pax.webssh.hostkeys.v1";
  const $ = (id) => document.getElementById(id);

  const els = {
    loginView: $("loginView"), terminalView: $("terminalView"),
    gatewayStatus: $("gatewayStatus"), gatewayForm: $("gatewayForm"),
    gatewayUser: $("gatewayUser"), gatewayPassword: $("gatewayPassword"),
    trustBrowser: $("trustBrowser"), gatewayButton: $("gatewayButton"),
    trustedBanner: $("trustedBanner"), trustedUntil: $("trustedUntil"),
    lockGateway: $("lockGateway"), forgetBrowserTop: $("forgetBrowserTop"),
    myDevices: $("myDevices"), myDevicesMeta: $("myDevicesMeta"),
    myDevicesCount: $("myDevicesCount"), deviceList: $("deviceList"),
    addDeviceButton: $("addDeviceButton"),
    sshForm: $("sshForm"), sshHost: $("sshHost"), sshPort: $("sshPort"), sshUser: $("sshUser"),
    sshPassword: $("sshPassword"), sshPrivateKey: $("sshPrivateKey"), sshPassphrase: $("sshPassphrase"),
    keyboardPassword: $("keyboardPassword"), keyFile: $("keyFile"),
    jumpDetails: $("jumpDetails"), jumpSummary: $("jumpSummary"), useJump: $("useJump"),
    serverOutboundNote: $("serverOutboundNote"), jumpFields: $("jumpFields"),
    jumpHost: $("jumpHost"), jumpPort: $("jumpPort"), jumpUser: $("jumpUser"),
    jumpPassword: $("jumpPassword"), jumpPrivateKey: $("jumpPrivateKey"),
    jumpPassphrase: $("jumpPassphrase"), jumpKeyFile: $("jumpKeyFile"),
    jumpPasswordFields: $("jumpPasswordFields"), jumpKeyFields: $("jumpKeyFields"),
    useProxy: $("useProxy"), proxyFields: $("proxyFields"), proxyProtocol: $("proxyProtocol"),
    proxyHost: $("proxyHost"), proxyPort: $("proxyPort"), proxyUser: $("proxyUser"),
    proxyPassword: $("proxyPassword"),
    rememberDevice: $("rememberDevice"), autoConnect: $("autoConnect"),
    connectButton: $("connectButton"), formMessage: $("formMessage"),
    passwordFields: $("passwordFields"), keyFields: $("keyFields"), keyboardFields: $("keyboardFields"),
    terminal: $("terminal"), terminalHost: $("terminalHost"), terminalStatus: $("terminalStatus"),
    fingerprintText: $("fingerprintText"), disconnectButton: $("disconnectButton"),
    terminalSwitchButton: $("terminalSwitchButton"), copyButton: $("copyButton"),
    clearButton: $("clearButton"), fullscreenButton: $("fullscreenButton"),
    hostKeyModal: $("hostKeyModal"), hostKeyTitle: $("hostKeyTitle"), hostKeyText: $("hostKeyText"),
    hostKeyFingerprint: $("hostKeyFingerprint"), hostKeyWarning: $("hostKeyWarning"),
    trustHostKey: $("trustHostKey"), rejectHostKey: $("rejectHostKey"),
    keyboardModal: $("keyboardModal"), keyboardForm: $("keyboardForm"),
    keyboardTitle: $("keyboardTitle"), keyboardInstructions: $("keyboardInstructions"),
    keyboardPrompts: $("keyboardPrompts"), cancelKeyboard: $("cancelKeyboard"),
    toast: $("toast")
  };

  let authenticated = false;
  let trusted = false;
  let authMethod = "password";
  let jumpAuthMethod = "password";
  let savedDevices = loadSavedDevices();
  let selectedDeviceId = savedDevices[0]?.id || null;
  let pendingConfig = null;
  let pendingHostKey = null;
  let ws = null;
  let term = null;
  let fitAddon = null;
  let toastTimer = null;
  let connecting = false;

  function loadJson(key) {
    try { return JSON.parse(localStorage.getItem(key) || "null"); } catch { return null; }
  }
  function saveJson(key, value) { localStorage.setItem(key, JSON.stringify(value)); }
  function normalizeJump(raw) {
    if (!raw?.host || !raw?.username) return null;
    return {
      host: String(raw.host).trim(),
      port: Number(raw.port) || 22,
      username: String(raw.username).trim(),
      authMethod: raw.authMethod === "publickey" ? "publickey" : "password"
    };
  }
  function normalizeProxy(raw) {
    if (!raw?.host) return null;
    const protocol = ["socks5", "socks5h", "http"].includes(raw.protocol) ? raw.protocol : "socks5";
    return {
      protocol,
      host: String(raw.host).trim(),
      port: Number(raw.port) || (protocol === "http" ? 8080 : 1080),
      username: String(raw.username || "").trim()
    };
  }
  function deviceIdentity(profile) {
    const jump = normalizeJump(profile?.jump);
    const proxy = jump ? null : normalizeProxy(profile?.proxy);
    return JSON.stringify([
      String(profile?.host || "").trim().toLowerCase(),
      Number(profile?.port) || 22,
      String(profile?.username || "").trim(),
      profile?.authMethod || "password",
      jump ? ["jump", jump.host.toLowerCase(), jump.port, jump.username, jump.authMethod] : null,
      proxy ? ["proxy", proxy.protocol, proxy.host.toLowerCase(), proxy.port, proxy.username] : null
    ]);
  }
  function makeDeviceId(profile) {
    const identity = deviceIdentity(profile);
    let hash = 2166136261;
    for (let index = 0; index < identity.length; index += 1) {
      hash ^= identity.charCodeAt(index);
      hash = Math.imul(hash, 16777619);
    }
    return `device-${(hash >>> 0).toString(36)}-${identity.length.toString(36)}`;
  }
  function normalizeProfile(raw) {
    if (!raw?.host || !raw?.username) return null;
    const jump = normalizeJump(raw.jump);
    const profile = {
      id: String(raw.id || ""),
      host: String(raw.host).trim(),
      port: Number(raw.port) || 22,
      username: String(raw.username).trim(),
      authMethod: ["password", "publickey", "keyboard-interactive"].includes(raw.authMethod) ? raw.authMethod : "password",
      jump,
      proxy: jump ? null : normalizeProxy(raw.proxy),
      remember: true,
      autoConnect: Boolean(raw.autoConnect),
      lastConnected: Number(raw.lastConnected) || 0,
      lastAttempted: Number(raw.lastAttempted) || Number(raw.lastConnected) || 0,
      encryptedSecret: raw.encryptedSecret || null
    };
    if (!profile.id) profile.id = makeDeviceId(profile);
    return profile;
  }
  function sortAndCapDevices(devices) {
    const unique = [];
    const seen = new Set();
    [...devices]
      .map(normalizeProfile)
      .filter(Boolean)
      .sort((a, b) => Math.max(b.lastConnected, b.lastAttempted) - Math.max(a.lastConnected, a.lastAttempted))
      .forEach((profile) => {
        const identity = deviceIdentity(profile);
        if (seen.has(identity)) return;
        seen.add(identity);
        unique.push(profile);
      });
    return unique.slice(0, MAX_SAVED_DEVICES);
  }
  function loadSavedDevices() {
    const stored = loadJson(DEVICES_KEY);
    if (Array.isArray(stored)) return sortAndCapDevices(stored);
    // v2.5 migration: an old single-device profile becomes the first entry
    // in the multi-device list.
    const legacyProfile = loadJson(PROFILE_KEY);
    const migrated = legacyProfile ? sortAndCapDevices([legacyProfile]) : [];
    if (migrated.length) {
      try {
        saveJson(DEVICES_KEY, migrated);
        localStorage.removeItem(PROFILE_KEY);
      } catch {
        // Keep the old profile if migration storage is unavailable; the
        // in-memory migrated list still lets this session show the device.
      }
    }
    return migrated;
  }
  function saveSavedDevices() {
    savedDevices = sortAndCapDevices(savedDevices);
    saveJson(DEVICES_KEY, savedDevices);
    localStorage.removeItem(PROFILE_KEY);
  }
  function mostRecentSuccessfulProfile() {
    return [...savedDevices]
      .filter((profile) => profile.lastConnected > 0)
      .sort((a, b) => b.lastConnected - a.lastConnected)[0] || null;
  }
  function selectedProfile() {
    return savedDevices.find((profile) => profile.id === selectedDeviceId) || savedDevices[0] || null;
  }
  function toast(message, ms = 4200) {
    els.toast.textContent = message;
    els.toast.classList.remove("hidden");
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => els.toast.classList.add("hidden"), ms);
  }
  function setFormMessage(message = "", kind = "") {
    els.formMessage.textContent = message;
    els.formMessage.className = `form-message ${kind}`.trim();
  }
  function formatDate(timestamp) {
    if (!timestamp) return "未知时间";
    return new Intl.DateTimeFormat("zh-CN", {
      month: "numeric", day: "numeric", hour: "2-digit", minute: "2-digit"
    }).format(new Date(timestamp));
  }
  function setGatewayStatus(text, ok = false) {
    els.gatewayStatus.querySelector("span").textContent = text;
    els.gatewayStatus.classList.toggle("ok", ok);
  }
  function setBusy(button, busy, busyText) {
    if (!button.dataset.label) button.dataset.label = button.innerHTML;
    button.disabled = busy;
    button.innerHTML = busy ? `<span>${busyText}</span><b>…</b>` : button.dataset.label;
  }

  // ---------- Encrypted secret storage (WebCrypto + IndexedDB) ----------
  function openKeyDb(name = "pax-webssh") {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(name, 1);
      request.onupgradeneeded = () => request.result.createObjectStore("keys");
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }
  async function getEncryptionKey(create = true) {
    if (!window.crypto?.subtle || !window.indexedDB) return null;
    const db = await openKeyDb();
    const existing = await new Promise((resolve, reject) => {
      const tx = db.transaction("keys", "readonly");
      const request = tx.objectStore("keys").get("profile-key");
      request.onsuccess = () => resolve(request.result || null);
      request.onerror = () => reject(request.error);
    });
    if (existing) { db.close(); return existing; }
    if (!create) { db.close(); return null; }
    const key = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    await new Promise((resolve, reject) => {
      const tx = db.transaction("keys", "readwrite");
      tx.objectStore("keys").put(key, "profile-key");
      tx.oncomplete = resolve;
      tx.onerror = () => reject(tx.error);
    });
    db.close();
    return key;
  }
  function bytesToBase64(bytes) {
    let binary = "";
    bytes.forEach((byte) => { binary += String.fromCharCode(byte); });
    return btoa(binary);
  }
  function base64ToBytes(value) {
    return Uint8Array.from(atob(value), (char) => char.charCodeAt(0));
  }
  async function encryptSecret(secret) {
    const key = await getEncryptionKey(true);
    if (!key) return null;
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const plaintext = new TextEncoder().encode(JSON.stringify(secret));
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, plaintext);
    return { iv: bytesToBase64(iv), data: bytesToBase64(new Uint8Array(ciphertext)) };
  }
  async function decryptSecret(encrypted) {
    if (!encrypted?.iv || !encrypted?.data) return null;
    const key = await getEncryptionKey(false);
    if (!key) return null;
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: base64ToBytes(encrypted.iv) },
      key,
      base64ToBytes(encrypted.data)
    );
    return JSON.parse(new TextDecoder().decode(plaintext));
  }
  async function deleteEncryptionKey() {
    if (!window.indexedDB) return;
    for (const name of ["pax-webssh"]) {
      const db = await openKeyDb(name);
      await new Promise((resolve) => {
        const tx = db.transaction("keys", "readwrite");
        tx.objectStore("keys").delete("profile-key");
        tx.oncomplete = resolve;
        tx.onerror = resolve;
      });
      db.close();
    }
  }

  // ---------- Saved devices / trusted host keys ----------
  function hostKeyId(host, port) { return `${host.toLowerCase()}:${port}`; }
  function expectedFingerprint(host, port) {
    const records = loadJson(HOST_KEYS_KEY) || {};
    return records[hostKeyId(host, port)] || "";
  }
  function rememberFingerprint(host, port, fingerprint) {
    const records = loadJson(HOST_KEYS_KEY) || {};
    records[hostKeyId(host, port)] = fingerprint;
    saveJson(HOST_KEYS_KEY, records);
  }
  function profileMatchesForm(profile) {
    return Boolean(profile) &&
      profile.host === els.sshHost.value.trim() &&
      Number(profile.port) === Number(els.sshPort.value || 22) &&
      profile.username === els.sshUser.value.trim() &&
      profile.authMethod === authMethod;
  }
  function jumpMatchesForm(profile) {
    if (!els.useJump.checked) return !profile?.jump?.host;
    return Boolean(profile?.jump?.host) &&
      profile.jump.host === els.jumpHost.value.trim() &&
      Number(profile.jump.port) === Number(els.jumpPort.value || 22) &&
      profile.jump.username === els.jumpUser.value.trim() &&
      profile.jump.authMethod === jumpAuthMethod;
  }
  function proxyMatchesForm(profile) {
    if (!els.useProxy.checked) return !profile?.proxy?.host;
    return Boolean(profile?.proxy?.host) &&
      profile.proxy.protocol === els.proxyProtocol.value &&
      profile.proxy.host === els.proxyHost.value.trim() &&
      Number(profile.proxy.port) === Number(els.proxyPort.value || 1080) &&
      (profile.proxy.username || "") === els.proxyUser.value.trim();
  }
  function outboundMatchesForm(profile) {
    if (els.useJump.checked) return jumpMatchesForm(profile) && !profile?.proxy?.host;
    if (els.useProxy.checked) return proxyMatchesForm(profile) && !profile?.jump?.host;
    return !profile?.jump?.host && !profile?.proxy?.host;
  }
  function matchingSavedProfile() {
    const selected = selectedProfile();
    if (selected && profileMatchesForm(selected) && outboundMatchesForm(selected)) return selected;
    return savedDevices.find((profile) => profileMatchesForm(profile) && outboundMatchesForm(profile)) || null;
  }
  function resetSecretPlaceholders() {
    els.sshPassword.placeholder = "输入 SSH 密码";
    els.sshPrivateKey.placeholder = "-----BEGIN OPENSSH PRIVATE KEY-----";
    els.keyboardPassword.placeholder = "可留空，连接时再输入";
    els.jumpPassword.placeholder = "输入跳板机密码";
    els.jumpPrivateKey.placeholder = "-----BEGIN OPENSSH PRIVATE KEY-----";
    els.proxyPassword.placeholder = "输入代理密码";
  }
  function updateSecretPlaceholders(profile = matchingSavedProfile()) {
    resetSecretPlaceholders();
    if (!profile?.encryptedSecret) return;
    els.sshPassword.placeholder = "已保存的密码将自动使用";
    els.sshPrivateKey.placeholder = "已保存的私钥将自动使用；粘贴新私钥可替换";
    els.keyboardPassword.placeholder = "已保存的预填密码将自动使用";
    if (profile.jump?.host) {
      els.jumpPassword.placeholder = "已保存的跳板机密码将自动使用";
      els.jumpPrivateKey.placeholder = "已保存的跳板机私钥将自动使用；粘贴新私钥可替换";
    }
    if (profile.proxy?.host) {
      els.proxyPassword.placeholder = "已保存的代理密码将自动使用";
    }
  }
  function clearSecretInputs() {
    els.sshPassword.value = "";
    els.sshPrivateKey.value = "";
    els.sshPassphrase.value = "";
    els.keyboardPassword.value = "";
    els.jumpPassword.value = "";
    els.jumpPrivateKey.value = "";
    els.jumpPassphrase.value = "";
    els.proxyPassword.value = "";
  }
  function clearDeviceForm() {
    selectedDeviceId = null;
    els.sshHost.value = "";
    els.sshPort.value = 22;
    els.sshUser.value = "";
    clearSecretInputs();
    els.useJump.checked = false;
    els.jumpHost.value = "";
    els.jumpPort.value = 22;
    els.jumpUser.value = "";
    els.useProxy.checked = false;
    els.proxyProtocol.value = "socks5";
    els.proxyHost.value = "";
    els.proxyPort.value = 1080;
    els.proxyUser.value = "";
    els.jumpDetails.open = false;
    els.rememberDevice.checked = true;
    els.autoConnect.checked = false;
    els.autoConnect.disabled = false;
    setAuthMethod("password");
    setJumpAuthMethod("password");
    updateOutboundUi();
    resetSecretPlaceholders();
    renderSavedDevices();
  }
  function deviceMeta(profile) {
    const method = {
      password: "密码登录",
      publickey: "私钥登录",
      "keyboard-interactive": "交互验证"
    }[profile.authMethod] || "SSH";
    const via = profile.jump?.host
      ? `经跳板机 ${profile.jump.username}@${profile.jump.host}:${profile.jump.port}`
      : profile.proxy?.host
        ? `经 ${String(profile.proxy.protocol || "socks5").toUpperCase()} 代理 ${profile.proxy.host}:${profile.proxy.port}`
        : "直连";
    const connection = profile.lastConnected
      ? `上次连接 ${formatDate(profile.lastConnected)}`
      : "已保存 · 尚未成功连接";
    return `${method} · ${via} · ${connection}`;
  }
  function renderSavedDevices() {
    els.myDevices.classList.toggle("hidden", !authenticated);
    els.myDevicesCount.textContent = `${savedDevices.length} / ${MAX_SAVED_DEVICES}`;
    els.myDevicesMeta.textContent = savedDevices.length
      ? "列表可上下滑动选择；点“继续连接”即可使用已加密保存的账号与密钥。"
      : "勾选“记住此设备与密钥”并点击连接后，服务器会先保存到这里。";
    els.deviceList.innerHTML = "";
    if (!savedDevices.length) {
      const empty = document.createElement("div");
      empty.className = "device-empty";
      empty.textContent = "还没有保存的设备。先在下方填写一台服务器并点击连接，它会先加入这里。";
      els.deviceList.append(empty);
      return;
    }
    const recentSuccessful = mostRecentSuccessfulProfile();
    savedDevices.forEach((profile) => {
      const card = document.createElement("article");
      card.className = `device-card${profile.id === selectedDeviceId ? " selected" : ""}`;

      const top = document.createElement("div");
      top.className = "device-card-top";
      const titleWrap = document.createElement("div");
      titleWrap.className = "device-card-title";
      const title = document.createElement("strong");
      title.textContent = `${profile.username}@${profile.host}:${profile.port}`;
      const meta = document.createElement("small");
      meta.textContent = deviceMeta(profile);
      titleWrap.append(title, meta);

      const tags = document.createElement("div");
      tags.className = "device-tags";
      if (recentSuccessful?.id === profile.id) {
        const recent = document.createElement("span");
        recent.className = "device-tag";
        recent.textContent = "最近成功";
        tags.append(recent);
        if (profile.autoConnect) {
          const auto = document.createElement("span");
          auto.className = "device-tag auto";
          auto.textContent = "自动连接";
          tags.append(auto);
        }
      } else if (!profile.lastConnected) {
        const pending = document.createElement("span");
        pending.className = "device-tag";
        pending.textContent = "待连接确认";
        tags.append(pending);
      }
      if (!profile.encryptedSecret) {
        const noSecret = document.createElement("span");
        noSecret.className = "device-tag";
        noSecret.textContent = "密钥未保存";
        tags.append(noSecret);
      }
      top.append(titleWrap, tags);

      const actions = document.createElement("div");
      actions.className = "device-actions";
      const continueButton = document.createElement("button");
      continueButton.type = "button";
      continueButton.className = "device-continue";
      continueButton.textContent = "继续连接 →";
      continueButton.addEventListener("click", () => connectSavedDevice(profile, continueButton));

      const fillButton = document.createElement("button");
      fillButton.type = "button";
      fillButton.className = "device-fill";
      fillButton.textContent = "填入";
      fillButton.addEventListener("click", () => {
        fillFormFromProfile(profile);
        setFormMessage(`已填入 ${profile.username}@${profile.host}:${profile.port}，已保存的密钥会自动使用。`, "success");
        els.sshForm.scrollIntoView({ behavior: "smooth", block: "start" });
        els.connectButton.focus();
      });

      const deleteButton = document.createElement("button");
      deleteButton.type = "button";
      deleteButton.className = "device-delete";
      deleteButton.textContent = "删除";
      deleteButton.addEventListener("click", () => deleteSavedDevice(profile));

      actions.append(continueButton, fillButton, deleteButton);
      card.append(top, actions);
      els.deviceList.append(card);
    });
  }
  async function connectSavedDevice(profile, button) {
    setBusy(button, true, "正在连接");
    setFormMessage("");
    try {
      fillFormFromProfile(profile);
      const config = await gatherConfig(profile);
      await persistProfile(config, { successful: false });
      await connect(config);
    } catch (error) {
      setFormMessage(error.message, "error");
      showLogin();
    } finally {
      if (!connecting) setBusy(button, false);
    }
  }
  function deleteSavedDevice(profile) {
    if (!confirm(`只删除已保存设备 ${profile.username}@${profile.host}:${profile.port} 吗？其他设备不会受影响。`)) return;
    const wasSelected = selectedDeviceId === profile.id;
    savedDevices = savedDevices.filter((item) => item.id !== profile.id);
    saveSavedDevices();
    if (wasSelected) {
      clearDeviceForm();
      selectedDeviceId = savedDevices[0]?.id || null;
      if (savedDevices[0]) fillFormFromProfile(savedDevices[0]);
    }
    renderSavedDevices();
    toast("已删除这台保存设备，其他设备仍保留。");
  }
  function fillFormFromProfile(profile = savedDevices[0]) {
    if (!profile?.host) {
      renderSavedDevices();
      return;
    }
    selectedDeviceId = profile.id;
    clearSecretInputs();
    els.sshHost.value = profile.host || "";
    els.sshPort.value = profile.port || 22;
    els.sshUser.value = profile.username || "";
    els.rememberDevice.checked = true;
    els.autoConnect.disabled = false;
    els.autoConnect.checked = Boolean(profile.autoConnect && mostRecentSuccessfulProfile()?.id === profile.id);
    setAuthMethod(profile.authMethod || "password");
    if (profile.jump?.host) {
      els.useJump.checked = true;
      els.useProxy.checked = false;
      els.jumpHost.value = profile.jump.host || "";
      els.jumpPort.value = profile.jump.port || 22;
      els.jumpUser.value = profile.jump.username || "";
      setJumpAuthMethod(profile.jump.authMethod || "password");
    } else {
      els.useJump.checked = false;
      els.jumpHost.value = "";
      els.jumpPort.value = 22;
      els.jumpUser.value = "";
      setJumpAuthMethod("password");
    }
    if (profile.proxy?.host && !profile.jump?.host) {
      els.useProxy.checked = true;
      els.proxyProtocol.value = profile.proxy.protocol || "socks5";
      els.proxyHost.value = profile.proxy.host || "";
      els.proxyPort.value = profile.proxy.port || 1080;
      els.proxyUser.value = profile.proxy.username || "";
    } else {
      els.useProxy.checked = false;
      els.proxyProtocol.value = "socks5";
      els.proxyHost.value = "";
      els.proxyPort.value = 1080;
      els.proxyUser.value = "";
    }
    updateOutboundUi();
    updateSecretPlaceholders(profile);
    renderSavedDevices();
  }
  async function persistProfile(config, { successful = false } = {}) {
    if (!els.rememberDevice.checked) {
      // Not remembering this connection must never erase existing devices.
      renderSavedDevices();
      return true;
    }
    const now = Date.now();
    const candidate = normalizeProfile({
      host: config.host,
      port: config.port,
      username: config.username,
      authMethod: config.authMethod,
      jump: config.jump ? {
        host: config.jump.host, port: config.jump.port,
        username: config.jump.username, authMethod: config.jump.authMethod
      } : null,
      proxy: config.proxy ? {
        protocol: config.proxy.protocol, host: config.proxy.host,
        port: config.proxy.port, username: config.proxy.username || ""
      } : null,
      autoConnect: els.autoConnect.checked,
      lastConnected: successful ? now : 0,
      lastAttempted: now
    });
    const identity = deviceIdentity(candidate);
    const existing = savedDevices.find((profile) => deviceIdentity(profile) === identity);
    candidate.lastConnected = successful ? now : (existing?.lastConnected || 0);
    let encryptedSecret = null;
    let encryptionFailed = false;
    try {
      encryptedSecret = await encryptSecret({
        password: config.password || "",
        privateKey: config.privateKey || "",
        passphrase: config.passphrase || "",
        jumpPassword: config.jump?.password || "",
        jumpPrivateKey: config.jump?.privateKey || "",
        jumpPassphrase: config.jump?.passphrase || "",
        proxyPassword: config.proxy?.password || ""
      });
      if (!encryptedSecret) encryptionFailed = true;
    } catch {
      encryptionFailed = true;
    }
    if (!encryptedSecret && existing?.encryptedSecret) {
      encryptedSecret = existing.encryptedSecret;
      encryptionFailed = false;
    }
    const profile = {
      ...candidate,
      id: existing?.id || candidate.id,
      encryptedSecret
    };
    const beforeCount = savedDevices.length;
    const previousDevices = savedDevices;
    savedDevices = savedDevices.filter((item) => deviceIdentity(item) !== identity);
    savedDevices.unshift(profile);
    try {
      saveSavedDevices();
    } catch (error) {
      savedDevices = previousDevices;
      renderSavedDevices();
      toast(`设备保存失败：浏览器无法写入本地存储（${error?.name || "StorageError"}）。本次连接仍会继续，但下次可能需要重新填写。`, 8000);
      return false;
    }
    selectedDeviceId = profile.id;
    fillFormFromProfile(profile);
    if (encryptionFailed) {
      toast("设备已保存到“我的设备”，但密钥加密保存失败；下次连接这台时需要重新输入密钥。", 8000);
    } else if (!existing && beforeCount >= MAX_SAVED_DEVICES) {
      toast(`已保存到“我的设备”；超过 ${MAX_SAVED_DEVICES} 台，最久未使用的已保存设备已被移除。`, 6500);
    } else if (!successful) {
      toast("已先保存到“我的设备”，正在连接；失败或等待指纹确认后也能在这里找到它。", 5200);
    } else {
      toast("已保存到“我的设备”，下次可一键继续连接。");
    }
    return true;
  }
  async function clearAllSavedDevices({ keepHostKeys = true } = {}) {
    savedDevices = [];
    selectedDeviceId = null;
    localStorage.removeItem(DEVICES_KEY);
    localStorage.removeItem(PROFILE_KEY);
    if (!keepHostKeys) {
      localStorage.removeItem(HOST_KEYS_KEY);
    }
    await deleteEncryptionKey().catch(() => {});
    clearDeviceForm();
    renderSavedDevices();
  }

  // ---------- Gateway session ----------
  function renderAuthState(session = {}) {
    authenticated = Boolean(session.authenticated);
    trusted = Boolean(session.trusted);
    els.gatewayForm.classList.toggle("hidden", authenticated);
    els.trustedBanner.classList.toggle("hidden", !(authenticated && trusted));
    els.sshForm.classList.toggle("locked", !authenticated);
    els.sshForm.inert = !authenticated;
    els.forgetBrowserTop.classList.toggle("hidden", !trusted);
    if (authenticated && trusted) {
      setGatewayStatus("可信浏览器已解锁", true);
      els.trustedUntil.textContent = session.trustedExpiresAt
        ? `已跳过网关登录，信任有效至 ${formatDate(session.trustedExpiresAt)}。`
        : "已跳过网关登录。";
    } else if (authenticated) {
      setGatewayStatus("网关已解锁", true);
    } else {
      setGatewayStatus("等待网关登录", false);
    }
    if (authenticated && session.outboundMode && session.outboundMode !== "direct") {
      const label = session.outboundMode === "ssh-jump-host" ? "服务器跳板机" : `${session.outboundMode.toUpperCase()} 代理`;
      els.serverOutboundNote.textContent = `服务器已配置默认出口（${label}）。不开启“我的跳板机 / 代理”时会使用它；开启后优先使用你自己的出口。`;
      els.serverOutboundNote.classList.remove("hidden");
    } else {
      els.serverOutboundNote.classList.add("hidden");
    }
    renderSavedDevices();
  }
  async function refreshSession() {
    try {
      const response = await fetch("/api/session", { credentials: "same-origin", cache: "no-store" });
      const data = await response.json();
      renderAuthState(data);
      return data;
    } catch {
      setGatewayStatus("无法连接网关", false);
      setFormMessage("无法读取登录状态，请检查网络后刷新。", "error");
      return { authenticated: false };
    }
  }
  els.gatewayForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setBusy(els.gatewayButton, true, "正在验证");
    setFormMessage("");
    try {
      const response = await fetch("/api/login", {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          username: els.gatewayUser.value.trim(),
          password: els.gatewayPassword.value,
          trustDevice: els.trustBrowser.checked
        })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || "登录失败");
      els.gatewayPassword.value = "";
      renderAuthState(data);
      fillFormFromProfile(mostRecentSuccessfulProfile() || savedDevices[0]);
      toast(data.trusted ? "登录成功，此浏览器已被信任。" : "登录成功。");
      const firstContinue = els.deviceList.querySelector(".device-continue");
      if (firstContinue) firstContinue.focus();
      else els.sshHost.focus();
    } catch (error) {
      setFormMessage(error.message, "error");
    } finally {
      setBusy(els.gatewayButton, false);
    }
  });
  async function logout(forgetDevice) {
    await fetch("/api/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ forgetDevice })
    }).catch(() => {});
    renderAuthState({ authenticated: false, trusted: false });
  }
  els.lockGateway.addEventListener("click", async () => {
    await logout(false);
    clearDeviceForm();
    toast("本次会话已锁定。刷新页面后，可信浏览器仍可自动解锁。");
  });
  els.forgetBrowserTop.addEventListener("click", async () => {
    if (!confirm("确定要忘记此浏览器吗？可信登录、全部已保存设备、加密密钥和主机指纹都会被清除。")) return;
    disconnect(false);
    await clearAllSavedDevices({ keepHostKeys: false });
    await logout(true);
    showLogin();
    toast("此浏览器已被忘记，下次需要重新登录并输入密钥。");
  });

  // ---------- Form interactions ----------
  function setAuthMethod(method) {
    authMethod = method;
    document.querySelectorAll("[data-auth]").forEach((button) => {
      button.classList.toggle("active", button.dataset.auth === method);
    });
    els.passwordFields.classList.toggle("hidden", method !== "password");
    els.keyFields.classList.toggle("hidden", method !== "publickey");
    els.keyboardFields.classList.toggle("hidden", method !== "keyboard-interactive");
  }
  document.querySelectorAll("[data-auth]").forEach((button) => {
    button.addEventListener("click", () => { setAuthMethod(button.dataset.auth); updateSecretPlaceholders(); });
  });
  function setJumpAuthMethod(method) {
    jumpAuthMethod = method === "publickey" ? "publickey" : "password";
    document.querySelectorAll("[data-jump-auth]").forEach((button) => {
      button.classList.toggle("active", button.dataset.jumpAuth === jumpAuthMethod);
    });
    els.jumpPasswordFields.classList.toggle("hidden", jumpAuthMethod !== "password");
    els.jumpKeyFields.classList.toggle("hidden", jumpAuthMethod !== "publickey");
  }
  function updateOutboundUi() {
    const jumpEnabled = els.useJump.checked;
    const proxyEnabled = els.useProxy.checked;
    els.jumpFields.classList.toggle("hidden", !jumpEnabled);
    els.proxyFields.classList.toggle("hidden", !proxyEnabled);
    if (jumpEnabled) {
      const host = els.jumpHost.value.trim();
      const user = els.jumpUser.value.trim();
      els.jumpSummary.textContent = host
        ? `经你的跳板机 ${user ? `${user}@` : ""}${host}:${els.jumpPort.value || 22} 连接目标。`
        : "已开启跳板机：填写你的双栈跳板机，连接将经它转发。";
    } else if (proxyEnabled) {
      const host = els.proxyHost.value.trim();
      const protocol = els.proxyProtocol.value.toUpperCase();
      els.jumpSummary.textContent = host
        ? `经你的 ${protocol} 代理 ${host}:${els.proxyPort.value || 1080} 连接目标。`
        : "已开启代理：填写你已有的双栈 SOCKS5 / HTTP 代理。";
    } else {
      els.jumpSummary.textContent = "直连目标；连接 IPv6-only VPS 时，可经你自己的双栈跳板机或代理。";
    }
  }
  function updateJumpUi() { updateOutboundUi(); }
  document.querySelectorAll("[data-jump-auth]").forEach((button) => {
    button.addEventListener("click", () => { setJumpAuthMethod(button.dataset.jumpAuth); updateSecretPlaceholders(); });
  });
  els.useJump.addEventListener("change", () => {
    if (els.useJump.checked) els.useProxy.checked = false;
    updateOutboundUi();
    updateSecretPlaceholders();
    if (els.useJump.checked) els.jumpHost.focus();
  });
  els.useProxy.addEventListener("change", () => {
    if (els.useProxy.checked) els.useJump.checked = false;
    updateOutboundUi();
    updateSecretPlaceholders();
    if (els.useProxy.checked) els.proxyHost.focus();
  });
  [els.jumpHost, els.jumpPort, els.jumpUser].forEach((input) => {
    input.addEventListener("input", () => {
      updateOutboundUi();
      updateSecretPlaceholders();
    });
  });
  [els.proxyHost, els.proxyPort, els.proxyUser].forEach((input) => {
    input.addEventListener("input", () => {
      updateOutboundUi();
      updateSecretPlaceholders();
    });
  });
  els.proxyProtocol.addEventListener("change", () => {
    if (els.proxyProtocol.value === "http" && Number(els.proxyPort.value) === 1080) els.proxyPort.value = 8080;
    if (els.proxyProtocol.value !== "http" && Number(els.proxyPort.value) === 8080) els.proxyPort.value = 1080;
    updateOutboundUi();
    updateSecretPlaceholders();
  });
  els.jumpKeyFile.addEventListener("change", async () => {
    const file = els.jumpKeyFile.files?.[0];
    if (!file) return;
    if (file.size > 256 * 1024) { toast("私钥文件过大。"); return; }
    els.jumpPrivateKey.value = await file.text();
    toast(`已导入跳板机私钥文件：${file.name}`);
  });
  document.querySelectorAll("[data-reveal]").forEach((button) => {
    button.addEventListener("click", () => {
      const input = $(button.dataset.reveal);
      input.type = input.type === "password" ? "text" : "password";
      input.focus();
    });
  });
  els.keyFile.addEventListener("change", async () => {
    const file = els.keyFile.files?.[0];
    if (!file) return;
    if (file.size > 256 * 1024) { toast("私钥文件过大。"); return; }
    els.sshPrivateKey.value = await file.text();
    toast(`已导入私钥文件：${file.name}`);
  });
  [els.sshHost, els.sshPort, els.sshUser].forEach((input) => {
    input.addEventListener("input", () => updateSecretPlaceholders());
  });
  els.rememberDevice.addEventListener("change", () => {
    els.autoConnect.disabled = !els.rememberDevice.checked;
    if (!els.rememberDevice.checked) els.autoConnect.checked = false;
  });
  els.addDeviceButton.addEventListener("click", () => {
    clearDeviceForm();
    setFormMessage("已清空表单，请输入另一台设备；上方已保存设备不会被删除。", "success");
    els.sshForm.scrollIntoView({ behavior: "smooth", block: "start" });
    els.sshHost.focus();
  });

  async function gatherConfig(preferredProfile = null) {
    const host = els.sshHost.value.trim();
    const port = Number(els.sshPort.value || 22);
    const username = els.sshUser.value.trim();
    if (!host || !username) throw new Error("请填写 SSH 主机和用户名。");
    let secret = {
      password: authMethod === "keyboard-interactive" ? els.keyboardPassword.value : els.sshPassword.value,
      privateKey: els.sshPrivateKey.value,
      passphrase: els.sshPassphrase.value
    };
    const jumpEnabled = els.useJump.checked;
    const jumpHost = els.jumpHost.value.trim();
    const jumpPort = Number(els.jumpPort.value || 22);
    const jumpUser = els.jumpUser.value.trim();
    let jumpSecret = {
      password: els.jumpPassword.value,
      privateKey: els.jumpPrivateKey.value,
      passphrase: els.jumpPassphrase.value
    };
    if (jumpEnabled && (!jumpHost || !jumpUser)) throw new Error("已开启跳板机：请填写跳板机主机和用户名。");
    const proxyEnabled = els.useProxy.checked;
    if (jumpEnabled && proxyEnabled) throw new Error("跳板机与代理只能选择一种出口，请关闭其中一个。");
    const proxyProtocol = els.proxyProtocol.value;
    const proxyHost = els.proxyHost.value.trim();
    const proxyPort = Number(els.proxyPort.value || (proxyProtocol === "http" ? 8080 : 1080));
    const proxyUser = els.proxyUser.value.trim();
    let proxyPassword = els.proxyPassword.value;
    if (proxyEnabled && !proxyHost) throw new Error("已开启代理：请填写代理主机。");
    if (proxyEnabled && (!Number.isInteger(proxyPort) || proxyPort < 1 || proxyPort > 65535)) throw new Error("代理端口无效。");
    if (proxyEnabled && !proxyUser && proxyPassword) throw new Error("已填写代理密码：请同时填写代理用户名。");

    const needsSavedSecret =
      (authMethod === "password" && !secret.password) ||
      (authMethod === "publickey" && !secret.privateKey.trim()) ||
      (authMethod === "keyboard-interactive" && !secret.password);
    const needsSavedJumpSecret = jumpEnabled && (
      (jumpAuthMethod === "password" && !jumpSecret.password) ||
      (jumpAuthMethod === "publickey" && !jumpSecret.privateKey.trim())
    );
    const reusableProfile = preferredProfile && profileMatchesForm(preferredProfile) && outboundMatchesForm(preferredProfile)
      ? preferredProfile
      : matchingSavedProfile();
    const canReuseTarget = needsSavedSecret && Boolean(reusableProfile);
    const canReuseJump = needsSavedJumpSecret && Boolean(reusableProfile?.jump?.host);
    const canReuseProxy = proxyEnabled && Boolean(proxyUser) && !proxyPassword && Boolean(reusableProfile?.proxy?.host);
    if ((canReuseTarget || canReuseJump || canReuseProxy) && reusableProfile?.encryptedSecret) {
      let decrypted;
      try {
        decrypted = await decryptSecret(reusableProfile.encryptedSecret);
      } catch {
        throw new Error("无法解密已保存的密钥，请重新输入。");
      }
      if (decrypted && canReuseTarget) {
        secret = {
          password: secret.password || decrypted.password || "",
          privateKey: secret.privateKey || decrypted.privateKey || "",
          passphrase: secret.passphrase || decrypted.passphrase || ""
        };
      }
      if (decrypted && canReuseJump) {
        jumpSecret = {
          password: jumpSecret.password || decrypted.jumpPassword || "",
          privateKey: jumpSecret.privateKey || decrypted.jumpPrivateKey || "",
          passphrase: jumpSecret.passphrase || decrypted.jumpPassphrase || ""
        };
      }
      if (decrypted && canReuseProxy) {
        proxyPassword = proxyPassword || decrypted.proxyPassword || "";
      }
    }
    if (authMethod === "password" && !secret.password) throw new Error("请输入 SSH 密码。");
    if (authMethod === "publickey" && !secret.privateKey.trim()) throw new Error("请输入或导入 SSH 私钥。");
    let jump = null;
    if (jumpEnabled) {
      if (jumpAuthMethod === "password" && !jumpSecret.password) throw new Error("请输入跳板机密码。");
      if (jumpAuthMethod === "publickey" && !jumpSecret.privateKey.trim()) throw new Error("请输入或导入跳板机私钥。");
      jump = {
        enabled: true,
        host: jumpHost, port: jumpPort, username: jumpUser, authMethod: jumpAuthMethod,
        password: jumpSecret.password || "",
        privateKey: jumpSecret.privateKey || "",
        passphrase: jumpSecret.passphrase || "",
        expectedFingerprint: expectedFingerprint(jumpHost, jumpPort)
      };
    }
    const proxy = proxyEnabled ? {
      enabled: true,
      protocol: proxyProtocol,
      host: proxyHost,
      port: proxyPort,
      username: proxyUser,
      password: proxyPassword || ""
    } : null;
    return {
      host, port, username, authMethod,
      password: secret.password || "",
      privateKey: secret.privateKey || "",
      passphrase: secret.passphrase || "",
      expectedFingerprint: expectedFingerprint(host, port),
      jump,
      proxy
    };
  }

  // ---------- Terminal ----------
  function ensureTerminal() {
    if (term) return;
    term = new Terminal({
      cursorBlink: true,
      cursorStyle: "bar",
      fontFamily: "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace",
      fontSize: 14,
      lineHeight: 1.25,
      scrollback: 10000,
      allowTransparency: true,
      theme: {
        background: "rgba(2, 8, 17, 0.72)",
        foreground: "#dbeafe",
        cursor: "#54e0ff",
        selectionBackground: "rgba(84, 224, 255, 0.28)",
        black: "#0f172a", red: "#fb7185", green: "#52e6a8", yellow: "#f6c453",
        blue: "#60a5fa", magenta: "#c084fc", cyan: "#54e0ff", white: "#e2e8f0",
        brightBlack: "#64748b", brightRed: "#fda4af", brightGreen: "#86efac",
        brightYellow: "#fde68a", brightBlue: "#93c5fd", brightMagenta: "#d8b4fe",
        brightCyan: "#a5f3fc", brightWhite: "#ffffff"
      }
    });
    fitAddon = new FitAddon.FitAddon();
    term.loadAddon(fitAddon);
    term.open(els.terminal);
    term.onData((data) => {
      if (ws?.readyState === WebSocket.OPEN) ws.send(new TextEncoder().encode(data));
    });
    term.onResize(({ cols, rows }) => {
      if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "resize", cols, rows }));
    });
    new ResizeObserver(() => fitTerminal()).observe(els.terminal);
    window.addEventListener("resize", fitTerminal);
  }
  function fitTerminal() {
    if (!term || els.terminalView.classList.contains("hidden")) return;
    requestAnimationFrame(() => { try { fitAddon.fit(); } catch {} });
  }
  function showTerminal(config) {
    els.loginView.classList.add("hidden");
    els.terminalView.classList.remove("hidden");
    els.terminalHost.textContent = `${config.username}@${config.host}:${config.port}`;
    els.terminalStatus.textContent = "正在建立加密连接…";
    els.fingerprintText.textContent = config.expectedFingerprint
      ? `主机指纹：${config.expectedFingerprint}`
      : "主机指纹：等待服务器确认";
    ensureTerminal();
    term.clear();
    term.writeln("\x1b[36mPaX WebSSH\x1b[0m  ·  secure shell");
    term.writeln(`Connecting to ${config.username}@${config.host}:${config.port} ...`);
    if (config.jump) term.writeln(`Via your jump host ${config.jump.username}@${config.jump.host}:${config.jump.port}`);
    if (config.proxy) term.writeln(`Via your ${config.proxy.protocol.toUpperCase()} proxy ${config.proxy.host}:${config.proxy.port}`);
    fitTerminal();
  }
  function showLogin() {
    els.terminalView.classList.add("hidden");
    els.loginView.classList.remove("hidden");
    connecting = false;
    setBusy(els.connectButton, false);
    els.deviceList.querySelectorAll(".device-continue").forEach((button) => setBusy(button, false));
    renderSavedDevices();
  }
  function closeSocket() {
    if (ws) {
      try { ws.close(); } catch {}
      ws = null;
    }
  }
  function disconnect(showMessage = true) {
    if (ws?.readyState === WebSocket.OPEN) ws.send(JSON.stringify({ type: "disconnect" }));
    closeSocket();
    connecting = false;
    if (showMessage) showLogin();
  }

  async function connect(config) {
    if (!authenticated) {
      const session = await refreshSession();
      if (!session.authenticated) throw new Error("请先完成网关登录。");
    }
    pendingConfig = config;
    connecting = true;
    showTerminal(config);
    closeSocket();
    const protocol = location.protocol === "https:" ? "wss:" : "ws:";
    ws = new WebSocket(`${protocol}//${location.host}/ws`);
    ws.binaryType = "arraybuffer";

    ws.addEventListener("open", () => {
      fitTerminal();
      ws.send(JSON.stringify({
        type: "connect",
        ...config,
        cols: term?.cols || 120,
        rows: term?.rows || 36
      }));
    });
    ws.addEventListener("message", async (event) => {
      if (event.data instanceof ArrayBuffer) {
        term?.write(new Uint8Array(event.data));
        return;
      }
      let message;
      try { message = JSON.parse(event.data); } catch { return; }
      if (message.type === "status") {
        els.terminalStatus.textContent = message.message;
      } else if (message.type === "ready") {
        connecting = false;
        els.terminalStatus.textContent = "已连接 · SSH 会话进行中";
        els.fingerprintText.textContent = `主机指纹：${message.fingerprint || config.expectedFingerprint}`;
        await persistProfile(config, { successful: true });
        fitTerminal();
        term?.focus();
      } else if (message.type === "hostkey") {
        connecting = false;
        pendingHostKey = message;
        closeSocket();
        showLogin();
        const isJump = message.role === "jump";
        els.hostKeyTitle.textContent = isJump ? "确认跳板机指纹" : "确认服务器指纹";
        els.hostKeyText.textContent = message.changed
          ? `${isJump ? "跳板机 " : ""}${message.host}:${message.port} 的主机指纹已发生变化，请谨慎确认。`
          : `这是你第一次连接${isJump ? "跳板机 " : " "}${message.host}:${message.port}。请通过可信渠道核对下面的 SHA-256 指纹。`;
        els.hostKeyFingerprint.textContent = message.fingerprint;
        els.hostKeyWarning.classList.toggle("hidden", !message.changed);
        els.hostKeyModal.classList.remove("hidden");
        els.trustHostKey.focus();
      } else if (message.type === "keyboard-interactive") {
        openKeyboardModal(message);
      } else if (message.type === "error") {
        connecting = false;
        els.terminalStatus.textContent = "连接失败 · 详情见下方终端";
        term?.writeln(`\r\n\x1b[31m${message.message}\x1b[0m`);
        setBusy(els.connectButton, false);
        els.deviceList.querySelectorAll(".device-continue").forEach((button) => setBusy(button, false));
      } else if (message.type === "disconnected") {
        connecting = false;
        els.terminalStatus.textContent = message.message;
      }
    });
    ws.addEventListener("close", () => {
      if (connecting) {
        connecting = false;
        els.terminalStatus.textContent = "连接已关闭。";
      }
    });
    ws.addEventListener("error", () => {
      els.terminalStatus.textContent = "WebSocket 连接失败。";
    });
  }

  els.sshForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setFormMessage("");
    setBusy(els.connectButton, true, "正在连接");
    try {
      const config = await gatherConfig();
      await persistProfile(config, { successful: false });
      await connect(config);
    } catch (error) {
      setFormMessage(error.message, "error");
      showLogin();
    } finally {
      if (!connecting) setBusy(els.connectButton, false);
    }
  });
  els.trustHostKey.addEventListener("click", async () => {
    if (!pendingHostKey || !pendingConfig) return;
    rememberFingerprint(pendingHostKey.host, pendingHostKey.port, pendingHostKey.fingerprint);
    if (pendingHostKey.role === "jump" && pendingConfig.jump) {
      pendingConfig.jump.expectedFingerprint = pendingHostKey.fingerprint;
    } else {
      pendingConfig.expectedFingerprint = pendingHostKey.fingerprint;
    }
    els.hostKeyModal.classList.add("hidden");
    pendingHostKey = null;
    try { await connect(pendingConfig); }
    catch (error) { setFormMessage(error.message, "error"); showLogin(); }
  });
  els.rejectHostKey.addEventListener("click", () => {
    els.hostKeyModal.classList.add("hidden");
    pendingHostKey = null;
    setFormMessage("已取消连接：未信任该服务器指纹。", "error");
  });

  function openKeyboardModal(message) {
    els.keyboardTitle.textContent = message.name || "服务器验证";
    els.keyboardInstructions.textContent = message.instructions || "请输入服务器要求的验证信息。";
    els.keyboardPrompts.innerHTML = "";
    (message.prompts || []).forEach((prompt, index) => {
      const label = document.createElement("label");
      label.className = "field";
      const span = document.createElement("span");
      span.textContent = prompt.prompt || `验证 ${index + 1}`;
      const input = document.createElement("input");
      input.type = prompt.echo ? "text" : "password";
      input.autocomplete = "one-time-code";
      input.required = true;
      label.append(span, input);
      els.keyboardPrompts.append(label);
    });
    els.keyboardModal.classList.remove("hidden");
    els.keyboardPrompts.querySelector("input")?.focus();
  }
  els.keyboardForm.addEventListener("submit", (event) => {
    event.preventDefault();
    const answers = [...els.keyboardPrompts.querySelectorAll("input")].map((input) => input.value);
    if (ws?.readyState === WebSocket.OPEN) {
      ws.send(JSON.stringify({ type: "keyboard-interactive-response", answers }));
    }
    els.keyboardModal.classList.add("hidden");
  });
  els.cancelKeyboard.addEventListener("click", () => {
    els.keyboardModal.classList.add("hidden");
    disconnect(true);
  });

  els.disconnectButton.addEventListener("click", () => {
    disconnect(true);
    toast("SSH 会话已断开，保存的设备仍可下次继续连接。");
  });
  els.terminalSwitchButton.addEventListener("click", () => {
    disconnect(false);
    clearDeviceForm();
    showLogin();
    setFormMessage("已返回“我的设备”。已保存设备不会被删除，可直接继续连接另一台，或在下方添加新设备。", "success");
    els.myDevices.scrollIntoView({ behavior: "smooth", block: "start" });
    const firstContinue = els.deviceList.querySelector(".device-continue");
    if (firstContinue) firstContinue.focus();
    else els.sshHost.focus();
  });
  els.clearButton.addEventListener("click", () => { term?.clear(); term?.focus(); });
  els.copyButton.addEventListener("click", async () => {
    const selection = term?.getSelection();
    if (!selection) { toast("请先在终端中选中文字。"); return; }
    await navigator.clipboard.writeText(selection).catch(() => {});
    toast("已复制选中内容。");
    term?.focus();
  });
  els.fullscreenButton.addEventListener("click", async () => {
    const shell = document.querySelector(".terminal-shell");
    if (document.fullscreenElement) await document.exitFullscreen().catch(() => {});
    else await shell.requestFullscreen().catch(() => {});
    fitTerminal();
  });
  window.addEventListener("beforeunload", closeSocket);

  (async function init() {
    const session = await refreshSession();
    const mostRecent = mostRecentSuccessfulProfile();
    if (session.authenticated) fillFormFromProfile(mostRecent || savedDevices[0]);
    else updateOutboundUi();
    if (session.authenticated && mostRecent?.autoConnect && mostRecent?.host) {
      setTimeout(async () => {
        try { await connect(await gatherConfig(mostRecent)); }
        catch (error) { setFormMessage(error.message, "error"); showLogin(); }
      }, 450);
    } else if (!session.authenticated) {
      els.gatewayUser.focus();
    } else if (savedDevices[0]?.host) {
      els.deviceList.querySelector(".device-continue")?.focus();
    } else {
      els.sshHost.focus();
    }
  })();
})();
