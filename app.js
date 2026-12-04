const els = {
  status: document.getElementById("status"),
  statusText: document.getElementById("status-text"),
  linkBox: document.getElementById("link-box"),
  link: document.getElementById("link"),
  linkAnchor: document.getElementById("link-anchor"),
  countdown: document.getElementById("countdown"),
  userBox: document.getElementById("user-box"),
  userName: document.getElementById("user-name"),
  userId: document.getElementById("user-id"),
  captchaBox: document.getElementById("captcha-box"),
  captchaContainer: document.getElementById("hcaptcha"),
  captchaStatus: document.getElementById("captcha-status"),
  tokenBox: document.getElementById("token-box"),
  token: document.getElementById("token"),
  errorBox: document.getElementById("error-box"),
  errorText: document.getElementById("error-text"),
};

const STATUS_TEXT = {
  identity: "Discord のクライアント情報を取得しています...",
  gateway: "Discord に接続しています...",
  exchange: "トークンを取得しています...",
};

const state = {
  socket: null,
  privateKey: null,
  widgetId: null,
  countdownTimer: null,
  expiresAt: 0,
  finished: false,
  hcaptcha: null,
};

function setStatus(message, { error = false, busy = true } = {}) {
  els.statusText.textContent = message;
  els.status.classList.toggle("error", error);
  els.status.classList.toggle("busy", busy);
}

function send(payload) {
  if (state.socket?.readyState === WebSocket.OPEN) {
    state.socket.send(JSON.stringify(payload));
  }
}

async function start() {
  state.finished = false;
  state.privateKey = null;
  state.widgetId = null;
  clearInterval(state.countdownTimer);
  els.errorBox.hidden = true;
  els.linkBox.hidden = true;
  els.userBox.hidden = true;
  els.captchaBox.hidden = true;
  els.tokenBox.hidden = true;
  els.token.value = "";
  setStatus("鍵を生成しています...");

  try {
    const keyPair = await crypto.subtle.generateKey(
      { name: "RSA-OAEP", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["encrypt", "decrypt"],
    );
    state.privateKey = keyPair.privateKey;
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", keyPair.publicKey));
    connect(spki);
  } catch (error) {
    showError(
      `鍵を生成できませんでした (${error.message})。HTTPS で開いているか確認してください。`,
    );
  }
}

function connect(spki) {
  const scheme = location.protocol === "https:" ? "wss" : "ws";
  const socket = new WebSocket(`${scheme}://${location.host}/api/session`);
  state.socket = socket;

  socket.addEventListener("open", () => {
    socket.send(
      JSON.stringify({
        type: "start",
        publicKey: base64(spki),
        locale: navigator.language || "ja",
        timezone: Intl.DateTimeFormat().resolvedOptions().timeZone || "",
      }),
    );
  });

  socket.addEventListener("message", (event) => {
    handleMessage(event).catch((error) => {
      showError(`処理に失敗しました (${error.message})`);
    });
  });

  socket.addEventListener("close", () => {
    if (!state.finished) {
      showError("接続が切れました。もう一度試してください。");
    }
  });
}

async function handleMessage(event) {
  let message;
  try {
    message = JSON.parse(event.data);
  } catch {
    return;
  }

  switch (message.type) {
    case "status":
      setStatus(STATUS_TEXT[message.status] || "処理しています...");
      return;
    case "link":
      showLink(message.url, message.expiresIn);
      return;
    case "nonce": {
      const nonce = await decryptBytes(message.encrypted);
      send({ type: "nonce_proof", nonce: base64Url(nonce) });
      return;
    }
    case "user": {
      const payload = await decryptText(message.encrypted);
      showUser(payload);
      return;
    }
    case "captcha":
      await showCaptcha(message.challenge);
      return;
    case "encrypted_token": {
      const token = await decryptText(message.encrypted);
      showToken(token);
      return;
    }
    case "error":
      showError(message.message);
      return;
  }
}

function showLink(url, expiresIn) {
  els.link.value = url;
  els.linkAnchor.href = url;
  els.linkBox.hidden = false;
  state.expiresAt = Date.now() + Math.max(0, expiresIn) * 1000;
  clearInterval(state.countdownTimer);
  updateCountdown();
  state.countdownTimer = setInterval(updateCountdown, 1000);
  setStatus("スマホでリンクを開いてください。");
}

function updateCountdown() {
  const seconds = Math.max(0, Math.ceil((state.expiresAt - Date.now()) / 1000));
  els.countdown.textContent = `残り ${seconds} 秒`;
  if (seconds === 0) clearInterval(state.countdownTimer);
}

function showUser(payload) {
  const [id, , , username] = String(payload).split(":");
  els.userName.textContent = username || "(不明)";
  els.userId.textContent = id ? `(${id})` : "";
  els.userBox.hidden = false;
  setStatus("スマホでログインを承認してください。");
}

async function showCaptcha(challenge) {
  els.captchaBox.hidden = false;
  els.captchaStatus.textContent = "hCaptcha を読み込んでいます...";
  setStatus("Discord が CAPTCHA を求めています。ブラウザで認証してください。");

  try {
    await loadHcaptcha();
  } catch {
    els.captchaStatus.textContent =
      "hCaptcha を読み込めませんでした。ネットワーク設定や拡張機能を確認して、ページを再読み込みしてください。";
    setStatus("hCaptcha を読み込めませんでした。", { error: true, busy: false });
    return;
  }

  if (state.widgetId !== null) {
    try {
      hcaptcha.remove(state.widgetId);
    } catch {
      // すでに削除済み
    }
    state.widgetId = null;
  }
  els.captchaContainer.innerHTML = "";

  const options = {
    sitekey: challenge.sitekey,
    theme: "dark",
    reCaptchaCompat: false,
    callback: (token) => {
      els.captchaStatus.textContent = "認証しました。トークンを取得しています...";
      send({ type: "captcha", token });
    },
    "expired-callback": () => {
      els.captchaStatus.textContent = "認証の有効期限が切れました。もう一度認証してください。";
    },
    "error-callback": (code) => {
      els.captchaStatus.textContent = `hCaptcha エラー: ${String(code)}`;
    },
  };
  if (challenge.rqdata) options.rqdata = challenge.rqdata;

  try {
    state.widgetId = hcaptcha.render(els.captchaContainer, options);
    if (challenge.rqdata && typeof hcaptcha.setData === "function") {
      try {
        hcaptcha.setData(state.widgetId, { rqdata: challenge.rqdata });
      } catch {
        // rqdata なしでも認証自体は試せる
      }
    }
    els.captchaStatus.textContent = "「私はロボットではありません」にチェックを入れてください。";
  } catch (error) {
    els.captchaStatus.textContent = `hCaptcha を表示できませんでした (${error.message})。`;
  }
}

function loadHcaptcha() {
  if (state.hcaptcha) return state.hcaptcha;
  state.hcaptcha = new Promise((resolve, reject) => {
    window.onHcaptchaLoad = () => resolve();
    const script = document.createElement("script");
    script.src =
      "https://js.hcaptcha.com/1/api.js?render=explicit&host=discord.com&onload=onHcaptchaLoad&recaptchacompat=off";
    script.async = true;
    script.onerror = () => reject(new Error("hCaptcha のスクリプトを読み込めませんでした"));
    document.head.appendChild(script);
  });
  return state.hcaptcha;
}

function showToken(token) {
  state.finished = true;
  clearInterval(state.countdownTimer);
  els.token.value = token;
  els.tokenBox.hidden = false;
  els.linkBox.hidden = true;
  els.userBox.hidden = true;
  els.captchaBox.hidden = true;
  setStatus("ログインしました。トークンをコピーしてください。", { busy: false });
  try {
    state.socket?.close();
  } catch {
    // すでに閉じている
  }
}

function showError(message) {
  state.finished = true;
  clearInterval(state.countdownTimer);
  els.errorText.textContent = message;
  els.errorBox.hidden = false;
  els.linkBox.hidden = true;
  els.captchaBox.hidden = true;
  setStatus("失敗しました。", { error: true, busy: false });
  try {
    state.socket?.close();
  } catch {
    // すでに閉じている
  }
}

async function decryptBytes(encrypted) {
  const bytes = decodeBase64(encrypted);
  const plain = await crypto.subtle.decrypt({ name: "RSA-OAEP" }, state.privateKey, bytes);
  return new Uint8Array(plain);
}

async function decryptText(encrypted) {
  return new TextDecoder().decode(await decryptBytes(encrypted));
}

async function copyText(value) {
  if (navigator.clipboard?.writeText) {
    await navigator.clipboard.writeText(value);
    return;
  }
  const area = document.createElement("textarea");
  area.value = value;
  document.body.appendChild(area);
  area.select();
  document.execCommand("copy");
  area.remove();
}

function flash(button, text) {
  const original = button.textContent;
  button.textContent = text;
  setTimeout(() => {
    button.textContent = original;
  }, 1500);
}

function base64(bytes) {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

function base64Url(bytes) {
  return base64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function decodeBase64(text) {
  const normalized = text.replace(/-/g, "+").replace(/_/g, "/");
  const padded = normalized.padEnd(Math.ceil(normalized.length / 4) * 4, "=");
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

document.getElementById("copy-link").addEventListener("click", async (event) => {
  try {
    await copyText(els.link.value);
    flash(event.currentTarget, "コピーしました");
  } catch {
    els.link.focus();
    els.link.select();
  }
});

document.getElementById("copy-token").addEventListener("click", async (event) => {
  try {
    await copyText(els.token.value);
    flash(event.currentTarget, "コピーしました");
  } catch {
    els.token.focus();
    els.token.select();
  }
});

document.getElementById("retry").addEventListener("click", () => location.reload());

loadHcaptcha().catch(() => {});
start();
