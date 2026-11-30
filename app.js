"use strict";

const LABEL_PATTERNS = {
  adr: /^\s*(?:adr|android)\s*[:\-]\s*(https?:\/\/\S+)/im,
  ios: /^\s*(?:ios|iphone|ipad)\s*[:\-]\s*(https?:\/\/\S+)/im,
  resources: /^\s*(?:resources?|res|data)\s*[:\-]\s*(https?:\/\/\S+)/im,
};

let appConfig = {
  resolverApiEndpoint: null,
  presets: [],
};

function logLine(message) {
  const el = document.getElementById("status-log");
  const ts = new Date().toLocaleTimeString("vi-VN", { hour12: false });
  el.textContent += `\n[${ts}] ${message}`;
  el.scrollTop = el.scrollHeight;
}

function isValidHttpUrl(value) {
  if (typeof value !== "string" || !value.trim()) return false;
  try {
    const parsed = new URL(value);
    return parsed.protocol === "http:" || parsed.protocol === "https:";
  } catch {
    return false;
  }
}

async function resolveViaBackend(shortUrl, label) {
  if (!isValidHttpUrl(appConfig.resolverApiEndpoint)) {
    logLine(
      `[${label}] Chưa cấu hình resolverApiEndpoint trong config.json. ` +
        `GitHub Pages không thể vượt CORS/Cloudflare của link4m trực tiếp từ trình duyệt.`
    );
    return null;
  }

  const endpoint = `${appConfig.resolverApiEndpoint}${encodeURIComponent(shortUrl)}`;
  logLine(`[${label}] Gửi yêu cầu tới API resolver...`);

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20000);

  try {
    const resp = await fetch(endpoint, { signal: controller.signal });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    const data = await resp.json();
    const resolved = data.directUrl || data.url || null;
    if (!isValidHttpUrl(resolved)) {
      throw new Error("API không trả về trường directUrl/url hợp lệ.");
    }
    logLine(`[${label}] Đã nhận link gốc: ${resolved}`);
    return resolved;
  } catch (err) {
    logLine(`[${label}] Lỗi gọi API resolver: ${err.message}`);
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function createTargetRow(label, shortUrl, directUrl) {
  const row = document.createElement("div");
  row.className = "target-row";

  const lbl = document.createElement("span");
  lbl.className = "target-label";
  lbl.textContent = label;

  const urlText = document.createElement("span");
  urlText.className = "target-url";
  urlText.textContent = isValidHttpUrl(directUrl)
    ? directUrl
    : `${shortUrl} (chưa có directUrl)`;

  const btnGroup = document.createElement("div");
  btnGroup.className = "actions";
  btnGroup.style.marginTop = "0";

  if (isValidHttpUrl(directUrl)) {
    const directBtn = document.createElement("a");
    directBtn.className = "btn";
    directBtn.href = directUrl;
    directBtn.target = "_blank";
    directBtn.rel = "noopener noreferrer";
    directBtn.textContent = "Tải thẳng";
    btnGroup.appendChild(directBtn);
  } else {
    const resolveBtn = document.createElement("button");
    resolveBtn.type = "button";
    resolveBtn.textContent = "Giải link (API)";
    resolveBtn.disabled = !isValidHttpUrl(appConfig.resolverApiEndpoint);
    resolveBtn.addEventListener("click", async () => {
      resolveBtn.disabled = true;
      const resolved = await resolveViaBackend(shortUrl, label);
      if (resolved) {
        urlText.textContent = resolved;
        window.open(resolved, "_blank", "noopener,noreferrer");
      }
      resolveBtn.disabled = !isValidHttpUrl(appConfig.resolverApiEndpoint);
    });
    btnGroup.appendChild(resolveBtn);
  }

  const openShort = document.createElement("a");
  openShort.className = "btn secondary";
  openShort.href = shortUrl;
  openShort.target = "_blank";
  openShort.rel = "noopener noreferrer";
  openShort.textContent = "Mở link gốc";
  btnGroup.appendChild(openShort);

  row.append(lbl, urlText, btnGroup);
  return row;
}

function renderPresets() {
  const container = document.getElementById("preset-list");
  const badge = document.getElementById("api-badge");

  if (isValidHttpUrl(appConfig.resolverApiEndpoint)) {
    badge.textContent = "API: Đã cấu hình";
    badge.className = "badge badge-ok";
  } else {
    badge.textContent = "API: Chưa cấu hình";
    badge.className = "badge badge-warn";
  }

  container.innerHTML = "";
  if (!Array.isArray(appConfig.presets) || appConfig.presets.length === 0) {
    container.textContent = "Không có preset nào trong config.json.";
    return;
  }

  for (const preset of appConfig.presets) {
    const box = document.createElement("div");
    box.className = "preset-item";

    const title = document.createElement("div");
    title.className = "preset-title";
    title.textContent = preset.title || preset.id;

    const meta = document.createElement("div");
    meta.className = "preset-meta";
    meta.textContent = `Video ID: ${preset.id} | Ngày đăng: ${preset.publishDate || "unknown"}`;

    box.append(title, meta);

    const targets = preset.targets || {};
    for (const [label, info] of Object.entries(targets)) {
      if (info && isValidHttpUrl(info.shortUrl)) {
        box.appendChild(createTargetRow(label, info.shortUrl, info.directUrl));
      }
    }
    container.appendChild(box);
  }
}

function parseDescription(text) {
  const found = {};
  for (const [key, regex] of Object.entries(LABEL_PATTERNS)) {
    const match = text.match(regex);
    if (match && isValidHttpUrl(match[1])) {
      found[key] = match[1].replace(/[).,;]+$/, "");
    }
  }
  return found;
}

async function init() {
  try {
    const resp = await fetch("./config.json", { cache: "no-store" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    appConfig = await resp.json();
    renderPresets();
    logLine(`Đã tải config.json (${appConfig.presets.length} preset).`);
  } catch (err) {
    logLine(`Không thể tải config.json: ${err.message}`);
  }

  document.getElementById("btn-parse").addEventListener("click", () => {
    const raw = document.getElementById("desc-input").value;
    const output = document.getElementById("parsed-output");
    output.innerHTML = "";

    const found = parseDescription(raw);
    const entries = Object.entries(found);
    if (entries.length === 0) {
      output.textContent = "Không tìm thấy dòng adr:, ios: hoặc resources: hợp lệ.";
      return;
    }

    for (const [label, url] of entries) {
      output.appendChild(createTargetRow(label, url, null));
    }
    logLine(`Đã tách ${entries.length} link từ mô tả.`);
  });

  document.getElementById("btn-clear").addEventListener("click", () => {
    document.getElementById("desc-input").value = "";
    document.getElementById("parsed-output").innerHTML = "";
  });
}

document.addEventListener("DOMContentLoaded", init);
