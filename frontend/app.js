/**
 * TapSafe Frontend Logic (Clean Vanilla JS — Zero Build Step Needed)
 *
 * Connects to either:
 *   - Live AWS API Gateway (`window.TAPSAFE_CONFIG.API_BASE_URL`), OR
 *   - Local preview server (`python scripts/local_server.py`) when API_BASE_URL is ""
 */

(function () {
  const CFG = window.TAPSAFE_CONFIG || {
    APP_NAME: "TapSafe",
    TAGLINE: "Dissect fake festive WhatsApp invites in the cloud before your parents tap Install.",
    API_BASE_URL: "",
    REGION_LABEL: "AWS ap-south-1 (Mumbai)",
  };

  const API_BASE = (CFG.API_BASE_URL || "").replace(/\/$/, "");
  let currentReport = null;
  let currentLang = "en";

  // DOM refs
  const $ = (id) => document.getElementById(id);

  $("app-name").textContent = CFG.APP_NAME;
  $("app-tagline").textContent = CFG.TAGLINE;
  $("cloud-badge").textContent = `Zero-Exec AWS Quarantine • ${CFG.REGION_LABEL}`;
  document.title = `${CFG.APP_NAME} — Cloud Forensic Sandbox for WhatsApp Invite Scams`;

  // Tab switching
  document.querySelectorAll(".tab").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(`panel-${btn.dataset.tab}`).classList.add("active");
      hideError();
    });
  });

  // File Dropzone
  const dropzone = $("dropzone");
  const fileInput = $("file-input");

  dropzone.addEventListener("click", () => fileInput.click());
  dropzone.addEventListener("keydown", (e) => {
    if (e.key === "Enter" || e.key === " ") {
      e.preventDefault();
      fileInput.click();
    }
  });
  dropzone.addEventListener("dragover", (e) => {
    e.preventDefault();
    dropzone.classList.add("dragover");
  });
  dropzone.addEventListener("dragleave", () => dropzone.classList.remove("dragover"));
  dropzone.addEventListener("drop", (e) => {
    e.preventDefault();
    dropzone.classList.remove("dragover");
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      scanFile(e.dataTransfer.files[0]);
    }
  });
  fileInput.addEventListener("change", () => {
    if (fileInput.files && fileInput.files[0]) {
      scanFile(fileInput.files[0]);
      fileInput.value = "";
    }
  });

  // 1-Click Demo File Buttons (fetches harmless synthetic demo binary and sends through real upload pipeline!)
  document.querySelectorAll(".btn-demo").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const demoName = btn.dataset.demo;
      try {
        showProgress("Loading harmless demo file...", demoName);
        const resp = await fetch(`demos/${encodeURIComponent(demoName)}`);
        if (!resp.ok) throw new Error(`Demo asset not found (${demoName}).`);
        const blob = await resp.blob();
        const demoFile = new File([blob], demoName, { type: "application/octet-stream" });
        await scanFile(demoFile);
      } catch (err) {
        hideProgress();
        showError(err.message || "Failed to load demo sample.");
      }
    });
  });

  // URL Scan & Demo Links
  $("btn-scan-url").addEventListener("click", () => {
    const text = $("url-input").value.trim();
    if (!text) {
      showError("Please paste a WhatsApp link or message first.");
      return;
    }
    scanUrl(text);
  });

  $("btn-demo-url").addEventListener("click", () => {
    $("url-input").value =
      "Namaste! Sharma family warmly invites you to the wedding. Open card here: http://xn--sharma-wedding.xyz/Sharma_Invite_2026.pdf.apk";
    scanUrl($("url-input").value);
  });

  $("btn-demo-safe-url").addEventListener("click", () => {
    $("url-input").value = "https://sancharsaathi.gov.in/";
    scanUrl($("url-input").value);
  });

  // Language Switcher
  document.querySelectorAll(".lang-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      currentLang = btn.dataset.lang;
      document.querySelectorAll(".lang-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      updateLanguageView();
    });
  });

  // Voice Alert Button (Polly MP3 if available, else browser speechSynthesis)
  $("btn-play-voice").addEventListener("click", () => {
    if (!currentReport) return;
    const audioEl = $("polly-audio");
    const pollyUrl = currentReport.audio_urls && currentReport.audio_urls[currentLang];

    if (pollyUrl) {
      audioEl.src = pollyUrl;
      audioEl.classList.remove("hidden");
      audioEl.play().catch(() => {});
      $("voice-source").textContent = "Playing Amazon Polly cloud voice MP3 (S3 Private Audio)";
      return;
    }

    // Fallback: Browser SpeechSynthesis (also used for Bengali bn-IN since Polly lacks Bengali)
    audioEl.classList.add("hidden");
    const text = getTranslatedSummary(currentLang);
    if ("speechSynthesis" in window) {
      window.speechSynthesis.cancel();
      const utter = new SpeechSynthesisUtterance(text);
      utter.lang = currentLang === "hi" ? "hi-IN" : currentLang === "bn" ? "bn-IN" : "en-IN";
      utter.rate = 0.95;
      window.speechSynthesis.speak(utter);
      $("voice-source").textContent =
        currentLang === "bn"
          ? "Playing Bengali via browser voice (Amazon Translate text + browser speech)"
          : "Playing via browser voice fallback";
    } else {
      showError("Voice playback is not supported in this browser.");
    }
  });

  // WhatsApp Card Download + Copy Actions
  $("btn-download-card").addEventListener("click", () => {
    const canvas = $("wa-canvas");
    const link = document.createElement("a");
    link.download = `${CFG.APP_NAME}_Family_Alert.png`;
    link.href = canvas.toDataURL("image/png");
    link.click();
  });

  $("btn-copy-wa").addEventListener("click", () => {
    if (!currentReport) return;
    const emoji = currentReport.verdict === "DANGER" ? "🚨" : currentReport.verdict === "SUSPICIOUS" ? "⚠️" : "✅";
    const hiText = (currentReport.translations && currentReport.translations.hi) || "";
    const msg = [
      `${emoji} *${CFG.APP_NAME} FAMILY SAFETY ALERT*`,
      `File/Link: ${currentReport.filename}`,
      `Verdict: *${currentReport.verdict} (${currentReport.risk_score}/100)*`,
      "",
      currentReport.summary_en,
      hiText ? `\nहिंदी चेतावनी: ${hiText}` : "",
      "",
      "📞 Cyber Fraud Helpline: 1930 | Report at: https://sancharsaathi.gov.in/",
    ].join("\n");
    copyText(msg, $("btn-copy-wa"), "✅ Copied for WhatsApp!");
  });

  $("btn-copy-incident").addEventListener("click", () => {
    if (!currentReport) return;
    const evidence = [
      `Suspected Cyber Fraud Evidence (${CFG.APP_NAME} Static Forensic Report)`,
      `Target: ${currentReport.filename}`,
      `Verdict: ${currentReport.verdict} (Risk Score: ${currentReport.risk_score}/100)`,
      `SHA-256: ${currentReport.sha256}`,
      `Detected Type: ${currentReport.detected_type}`,
      currentReport.package_name ? `Package/Host: ${currentReport.package_name}` : "",
      currentReport.permissions && currentReport.permissions.length
        ? `Dangerous Permissions: ${currentReport.permissions.join(", ")}`
        : "",
      currentReport.extracted_urls && currentReport.extracted_urls.length
        ? `Extracted Scammer URLs: ${currentReport.extracted_urls.join(", ")}`
        : "",
    ]
      .filter(Boolean)
      .join("\n");
    copyText(evidence, $("btn-copy-incident"), "✅ Evidence Copied!");
  });

  $("btn-refresh-radar").addEventListener("click", loadRadar);

  // Core API Flows
  async function scanFile(file) {
    hideError();
    if (file.size > 15 * 1024 * 1024) {
      showError("File exceeds the 15 MB cloud quarantine safety limit.");
      return;
    }

    try {
      showProgress("Step 1/4: Requesting locked S3 Quarantine pass...", `File: ${file.name}`);
      const presignResp = await fetch(`${API_BASE}/api/presign`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ filename: file.name, size_bytes: file.size }),
      });
      const presignData = await presignResp.json();
      if (!presignResp.ok) throw new Error(presignData.error || "Failed to initialize cloud upload.");

      showProgress("Step 2/4: Uploading directly to S3 Quarantine (24h auto-delete)...", "Browser never executes this file.");
      const putResp = await fetch(presignData.upload_url, {
        method: "PUT",
        headers: { "Content-Type": "application/octet-stream" },
        body: file,
      });
      if (!putResp.ok) throw new Error("Failed to upload file into S3 Quarantine bucket.");

      showProgress(
        "Step 3/4: Dissecting binary AXML & permissions in AWS Lambda...",
        "Running zero-execution static scan + Amazon Translate + Amazon Polly"
      );
      const report = await pollScanResult(presignData.scan_id);
      hideProgress();
      renderReport(report);
      loadRadar();
    } catch (err) {
      hideProgress();
      showError(err.message || "Something went wrong during cloud scan.");
    }
  }

  async function pollScanResult(scanId) {
    for (let attempt = 0; attempt < 25; attempt++) {
      const resp = await fetch(`${API_BASE}/api/result/${encodeURIComponent(scanId)}`);
      if (resp.ok) {
        const data = await resp.json();
        if (data.status === "COMPLETED") return data;
        if (data.status === "FAILED") throw new Error(data.error || "Cloud dissector failed.");
      }
      await new Promise((r) => setTimeout(r, 1500));
    }
    throw new Error("Scan timed out waiting for AWS Lambda. Please try again.");
  }

  async function scanUrl(text) {
    hideError();
    try {
      showProgress("Analyzing link & message in AWS Lambda...", "Checking spoofed domains, RDAP age, URLhaus + Translate/Polly");
      const resp = await fetch(`${API_BASE}/api/scan-url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "URL analysis failed.");
      hideProgress();
      renderReport(data);
      loadRadar();
    } catch (err) {
      hideProgress();
      showError(err.message || "Failed to scan URL.");
    }
  }

  async function loadRadar() {
    try {
      const resp = await fetch(`${API_BASE}/api/radar`);
      if (!resp.ok) return;
      const data = await resp.json();
      $("radar-alerts").textContent = data.total_alerts ?? 0;
      $("radar-hits").textContent = data.total_detections ?? 0;

      const list = $("radar-list");
      const items = data.items || [];
      if (!items.length) {
        list.innerHTML = `<p class="muted-small">No threat waves recorded yet. Scan one of the demo scam invites to see DynamoDB live tracking!</p>`;
        return;
      }

      list.innerHTML = items
        .slice(0, 8)
        .map(
          (item) => `
          <div class="radar-item ${escapeHtml(item.verdict)}">
            <div class="radar-item-top">
              <span class="radar-item-name">${escapeHtml(item.filename)}</span>
              <span class="sev-tag sev-${item.verdict === "DANGER" ? "critical" : "medium"}">${escapeHtml(item.risk_score)}/100</span>
            </div>
            <div class="radar-item-sub">
              Theme: ${escapeHtml((item.lure_category || "").replace(/_/g, " "))} • Seen <strong>${escapeHtml(item.scan_count || 1)}×</strong>
            </div>
          </div>`
        )
        .join("");
    } catch {
      $("radar-list").innerHTML = `<p class="muted-small">Radar temporarily offline.</p>`;
    }
  }

  // Render Report UI
  function renderReport(report) {
    currentReport = report;
    currentLang = "en";
    document.querySelectorAll(".lang-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.lang === "en");
    });

    const card = $("result-card");
    card.classList.remove("hidden");

    const banner = $("verdict-banner");
    banner.className = `verdict-banner ${report.verdict}`;
    $("verdict-pill").textContent = report.verdict;
    $("score-num").textContent = report.risk_score ?? 0;

    const headlines = {
      DANGER: "STOP! Dangerous Scam Detected — Do NOT Install",
      SUSPICIOUS: "Caution! Suspicious Indicators Detected",
      SAFE: "Verified Safe — No Hidden Spyware Found",
    };
    $("verdict-headline").textContent = headlines[report.verdict] || report.verdict;
    $("verdict-meta").textContent = `${report.filename} • Type: ${report.detected_type} • Lure: ${(report.lure_category || "general").replace(/_/g, " ")}`;

    const hits = report.campaign_hits || 1;
    $("wave-text").textContent =
      report.verdict === "SAFE"
        ? `✅ Scanned ${hits} time(s) • Safe signature logged`
        : `📡 Viral Wave Alert: Seen ${hits} time(s) in DynamoDB campaign tracker`;
    $("hash-chip").textContent = `SHA-256: ${(report.sha256 || "").slice(0, 16)}…`;

    updateLanguageView();

    // 3-Step UPI Theft Chain
    const chains = report.attack_chains || [];
    if (chains.length) {
      $("chain-section").classList.remove("hidden");
      $("chain-grid").innerHTML = chains
        .map(
          (c) => `
          <div class="chain-step">
            <div class="chain-step-num">Step ${escapeHtml(c.step)} • ${escapeHtml(c.stage)}</div>
            <h4>${escapeHtml(c.title)}</h4>
            <p>${escapeHtml(c.plain_english)}</p>
          </div>`
        )
        .join("");
    } else {
      $("chain-section").classList.add("hidden");
    }

    // Safety Actions
    $("safety-actions").innerHTML = (report.safety_actions || [])
      .map((a) => `<li>${escapeHtml(a)}</li>`)
      .join("");

    // Technical Forensic Drawer
    const metaTiles = [
      ["Magic Bytes", report.magic_type],
      ["Detected Type", report.detected_type],
      ["Disguised File?", report.is_disguised ? "YES (Spoofed)" : "No"],
      ["Binary AXML Valid?", report.is_apk ? (report.valid_axml ? "Yes (Parsed)" : "Fallback") : "N/A"],
      ["Package / Host", report.package_name || "—"],
      ["Size", `${report.size_bytes || 0} bytes`],
    ];
    $("forensic-meta").innerHTML = metaTiles
      .map(([k, v]) => `<div class="meta-tile"><span>${escapeHtml(k)}</span><strong>${escapeHtml(v)}</strong></div>`)
      .join("");

    $("flag-list").innerHTML = (report.flags || []).length
      ? report.flags
          .map(
            (f) => `
            <div class="flag-item">
              <span class="sev-tag sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
              <strong>${escapeHtml(f.title)}:</strong> ${escapeHtml(f.detail)}
            </div>`
          )
          .join("")
      : `<p class="muted-small">No suspicious flags triggered.</p>`;

    const perms = report.permission_details || [];
    if (perms.length) {
      $("perms-block").classList.remove("hidden");
      $("perm-list").innerHTML = perms
        .map(
          (p) => `
          <div class="perm-item">
            <span class="sev-tag sev-${escapeHtml(p.severity)}">${escapeHtml(p.severity)}</span>
            <strong>${escapeHtml(p.short_name)}</strong> — ${escapeHtml(p.label)}
            <div class="muted-small" style="margin:3px 0 0;">${escapeHtml(p.plain)}</div>
          </div>`
        )
        .join("");
    } else {
      $("perms-block").classList.add("hidden");
    }

    const urls = report.extracted_urls || [];
    if (urls.length) {
      $("urls-block").classList.remove("hidden");
      $("url-list").innerHTML = urls.map((u) => `<li><code>${escapeHtml(u)}</code></li>`).join("");
    } else {
      $("urls-block").classList.add("hidden");
    }

    drawWhatsAppCard(report);
    card.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function getTranslatedSummary(lang) {
    if (!currentReport) return "";
    const tr = currentReport.translations || {};
    return tr[lang] || currentReport.summary_en || "";
  }

  function updateLanguageView() {
    if (!currentReport) return;
    const text = getTranslatedSummary(currentLang);
    $("summary-text").textContent = text;

    const audioEl = $("polly-audio");
    const pollyUrl = currentReport.audio_urls && currentReport.audio_urls[currentLang];
    if (pollyUrl) {
      audioEl.src = pollyUrl;
      audioEl.classList.remove("hidden");
      $("voice-source").textContent = "Amazon Polly MP3 ready (click Play)";
    } else {
      audioEl.classList.add("hidden");
      $("voice-source").textContent =
        currentLang === "bn"
          ? "Bengali text via Amazon Translate • Voice via browser speech"
          : "Click Play for spoken alert";
    }
  }

  // Draw High-Res Downloadable Family WhatsApp Alert Card PNG on HTML5 Canvas
  function drawWhatsAppCard(report) {
    const canvas = $("wa-canvas");
    const ctx = canvas.getContext("2d");
    const W = canvas.width;
    const H = canvas.height;

    const palette = {
      DANGER: { header: "#b91c1c", bg: "#fef2f2", accent: "#dc2626", title: "STOP! FAKE INVITE SCAM ALERT" },
      SUSPICIOUS: { header: "#b45309", bg: "#fffbeb", accent: "#d97706", title: "CAUTION! SUSPICIOUS FILE / LINK" },
      SAFE: { header: "#15803d", bg: "#f0fdf4", accent: "#16a34a", title: "VERIFIED SAFE DOCUMENT" },
    }[report.verdict] || { header: "#1e293b", bg: "#f8fafc", accent: "#334155", title: "SCAN REPORT" };

    // Background
    ctx.fillStyle = palette.bg;
    ctx.fillRect(0, 0, W, H);

    // Header Bar
    ctx.fillStyle = palette.header;
    ctx.fillRect(0, 0, W, 108);

    ctx.fillStyle = "#ffffff";
    ctx.font = "bold 30px Segoe UI, sans-serif";
    ctx.fillText(palette.title, 36, 54);
    ctx.font = "600 18px Segoe UI, sans-serif";
    ctx.fillStyle = "rgba(255,255,255,0.9)";
    ctx.fillText(`Scanned safely in AWS Quarantine by ${CFG.APP_NAME}`, 36, 86);

    // Score Badge
    ctx.fillStyle = "#ffffff";
    roundRect(ctx, W - 170, 20, 134, 68, 12);
    ctx.fill();
    ctx.fillStyle = palette.accent;
    ctx.font = "bold 32px Segoe UI, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(`${report.risk_score}/100`, W - 103, 55);
    ctx.font = "bold 13px Segoe UI, sans-serif";
    ctx.fillText("RISK SCORE", W - 103, 76);
    ctx.textAlign = "left";

    // Target File Box
    ctx.fillStyle = "#ffffff";
    roundRect(ctx, 36, 130, W - 72, 62, 10);
    ctx.fill();
    ctx.strokeStyle = "#e2e8f0";
    ctx.lineWidth = 1.5;
    ctx.stroke();

    ctx.fillStyle = "#64748b";
    ctx.font = "bold 13px Segoe UI, sans-serif";
    ctx.fillText("SCANNED FILE / LINK", 54, 154);
    ctx.fillStyle = "#0f172a";
    ctx.font = "bold 20px Segoe UI, sans-serif";
    ctx.fillText(truncate(report.filename, 56), 54, 180);

    // English Warning
    ctx.fillStyle = "#0f172a";
    ctx.font = "bold 16px Segoe UI, sans-serif";
    ctx.fillText("Why this matters:", 36, 228);
    ctx.font = "18px Segoe UI, sans-serif";
    ctx.fillStyle = "#1e293b";
    let y = wrapText(ctx, report.summary_en || "", 36, 256, W - 72, 26, 4);

    // Hindi Warning (if present)
    const hiText = report.translations && report.translations.hi;
    if (hiText) {
      y += 14;
      ctx.fillStyle = palette.accent;
      ctx.font = "bold 16px Segoe UI, sans-serif";
      ctx.fillText("हिंदी चेतावनी (Share with Parents):", 36, y);
      ctx.fillStyle = "#0f172a";
      ctx.font = "18px Segoe UI, sans-serif";
      wrapText(ctx, hiText, 36, y + 28, W - 72, 26, 3);
    }

    // Footer Strip
    ctx.fillStyle = "#0f172a";
    ctx.fillRect(0, H - 64, W, 64);
    ctx.fillStyle = "#f8fafc";
    ctx.font = "bold 17px Segoe UI, sans-serif";
    ctx.fillText("Cyber Fraud Helpline: 1930   |   Report at: sancharsaathi.gov.in (Chakshu)", 36, H - 25);
  }

  function roundRect(ctx, x, y, w, h, r) {
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.arcTo(x + w, y, x + w, y + h, r);
    ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r);
    ctx.arcTo(x, y, x + w, y, r);
    ctx.closePath();
  }

  function wrapText(ctx, text, x, y, maxWidth, lineHeight, maxLines) {
    const words = String(text).split(/\s+/);
    let line = "";
    let lines = 0;
    for (let i = 0; i < words.length; i++) {
      const test = line ? `${line} ${words[i]}` : words[i];
      if (ctx.measureText(test).width > maxWidth && line) {
        ctx.fillText(line, x, y);
        line = words[i];
        y += lineHeight;
        lines++;
        if (lines >= maxLines - 1) break;
      } else {
        line = test;
      }
    }
    if (line) {
      ctx.fillText(truncate(line, 88), x, y);
      y += lineHeight;
    }
    return y;
  }

  function truncate(str, n) {
    const s = String(str || "");
    return s.length > n ? s.slice(0, n - 1) + "…" : s;
  }

  function showProgress(title, sub) {
    $("progress-title").textContent = title;
    $("progress-sub").textContent = sub || "";
    $("progress-box").classList.remove("hidden");
  }

  function hideProgress() {
    $("progress-box").classList.add("hidden");
  }

  function showError(msg) {
    $("error-box").textContent = `⚠️ ${msg}`;
    $("error-box").classList.remove("hidden");
  }

  function hideError() {
    $("error-box").classList.add("hidden");
  }

  function copyText(text, btn, doneLabel) {
    const orig = btn.textContent;
    navigator.clipboard.writeText(text).then(() => {
      btn.textContent = doneLabel;
      setTimeout(() => (btn.textContent = orig), 2200);
    });
  }

  function escapeHtml(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  // Initial radar load
  loadRadar();
})();
