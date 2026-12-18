/**
 * TapSafe Frontend Logic (Clean Vanilla JS)
 * Drives the consumer-first UI, SVG Risk Gauge, Amazon Polly / Browser Voice playback,
 * high-resolution bilingual WhatsApp Warning Card canvas, and collapsible technical report.
 */

(function () {
  const CFG = window.TAPSAFE_CONFIG || {
    APP_NAME: "TapSafe",
    API_BASE_URL: "",
  };

  const API_BASE = (CFG.API_BASE_URL || "").replace(/\/$/, "");
  const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 42; // r = 42 -> 263.89
  let currentReport = null;
  let currentLang = "en";
  const $ = (id) => document.getElementById(id);

  // Branding
  $("app-name").textContent = CFG.APP_NAME;
  $("footer-brand").textContent = CFG.APP_NAME;
  document.title = `${CFG.APP_NAME} — Check WhatsApp Invites & Links Safely`;

  // Top-level View Navigation
  function switchView(viewName) {
    document.querySelectorAll(".nav-tab").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === viewName);
    });
    document.querySelectorAll(".view").forEach((v) => {
      v.classList.toggle("active", v.id === `view-${viewName}`);
    });
    if (viewName === "radar") loadRadar();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }

  document.querySelectorAll(".nav-tab").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  $("brand-home").addEventListener("click", () => switchView("scanner"));
  $("btn-open-arch").addEventListener("click", () => switchView("architecture"));
  $("btn-back-scanner").addEventListener("click", () => switchView("scanner"));

  // Input Mode Switch (File vs Link)
  document.querySelectorAll(".mode-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".mode-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".input-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(`panel-${btn.dataset.inputTab}`).classList.add("active");
      hideError();
    });
  });

  // Report Sub-Tabs
  function switchResultTab(tabName) {
    document.querySelectorAll(".rtab").forEach((b) => {
      b.classList.toggle("active", b.dataset.rtab === tabName);
    });
    document.querySelectorAll(".rpanel").forEach((p) => {
      p.classList.toggle("active", p.id === `rpanel-${tabName}`);
    });
  }

  document.querySelectorAll(".rtab").forEach((btn) => {
    btn.addEventListener("click", () => switchResultTab(btn.dataset.rtab));
  });

  // Dropzone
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
    if (e.dataTransfer.files && e.dataTransfer.files[0]) scanFile(e.dataTransfer.files[0]);
  });
  fileInput.addEventListener("change", () => {
    if (fileInput.files && fileInput.files[0]) {
      scanFile(fileInput.files[0]);
      fileInput.value = "";
    }
  });

  // Harmless Demo Sample Cards
  document.querySelectorAll(".sample-card[data-demo]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const demoName = btn.dataset.demo;
      try {
        showProgress("Loading safe sample…", demoName);
        const resp = await fetch(`demos/${encodeURIComponent(demoName)}`);
        if (!resp.ok) throw new Error(`Sample file not found: ${demoName}`);
        const blob = await resp.blob();
        await scanFile(new File([blob], demoName, { type: "application/octet-stream" }));
      } catch (err) {
        hideProgress();
        showError(err.message || "Could not load sample file.");
      }
    });
  });

  // URL Scan Actions
  $("btn-scan-url").addEventListener("click", () => {
    const text = $("url-input").value.trim();
    if (!text) return showError("Please paste a WhatsApp link or message first.");
    scanUrl(text);
  });

  $("btn-demo-url").addEventListener("click", () => {
    $("url-input").value =
      "Namaste! Sharma family warmly invites you to the wedding. Open card: http://xn--sharma-wedding.xyz/Sharma_Invite_2026.pdf.apk";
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

  // Voice Alert Playback
  $("btn-play-voice").addEventListener("click", () => {
    if (!currentReport) return;
    const audioEl = $("polly-audio");
    const pollyUrl = currentReport.audio_urls && currentReport.audio_urls[currentLang];

    if (pollyUrl) {
      audioEl.src = pollyUrl;
      audioEl.classList.remove("hidden");
      audioEl.play().catch(() => {});
      $("voice-source").textContent = "Playing spoken alert aloud";
      return;
    }

    audioEl.classList.add("hidden");
    const text = getTranslatedSummary(currentLang);
    if ("speechSynthesis" in window) {
      window.speechSynthesis.cancel();
      const u = new SpeechSynthesisUtterance(text);
      u.lang = currentLang === "hi" ? "hi-IN" : currentLang === "bn" ? "bn-IN" : "en-IN";
      u.rate = 0.95;
      window.speechSynthesis.speak(u);
      $("voice-source").textContent = "Playing spoken alert aloud";
    }
  });

  // Download & Copy Actions
  $("btn-download-card").addEventListener("click", () => {
    const link = document.createElement("a");
    link.download = `${CFG.APP_NAME}_Family_Warning.png`;
    link.href = $("wa-canvas").toDataURL("image/png");
    link.click();
  });

  $("btn-copy-wa").addEventListener("click", () => {
    if (!currentReport) return;
    const hiText = (currentReport.translations && currentReport.translations.hi) || "";
    const msg = [
      `*${CFG.APP_NAME} FAMILY SAFETY ALERT*`,
      `File/Link: ${currentReport.filename}`,
      `Result: *${currentReport.verdict} (${currentReport.risk_score}/100)*`,
      "",
      currentReport.summary_en,
      hiText ? `\nहिंदी चेतावनी: ${hiText}` : "",
      "",
      "Cyber Fraud Helpline: 1930 | Report: https://sancharsaathi.gov.in/",
    ].join("\n");
    copyText(msg, $("btn-copy-wa"), "Copied for WhatsApp");
  });

  $("btn-copy-incident").addEventListener("click", () => {
    if (!currentReport) return;
    const dex = currentReport.dex_analysis || {};
    const evidence = [
      `Suspected Cyber Fraud Evidence (${CFG.APP_NAME})`,
      `File/Link: ${currentReport.filename}`,
      `Result: ${currentReport.verdict} (${currentReport.risk_score}/100)`,
      `SHA-256: ${currentReport.sha256}`,
      currentReport.package_name ? `Package/Domain: ${currentReport.package_name}` : "",
      (dex.targeted_upi_apps || []).length ? `Targeted UPI Apps: ${dex.targeted_upi_apps.join(", ")}` : "",
      (dex.telegram_bots || []).length ? `Telegram Bot C2: ${dex.telegram_bots.join(", ")}` : "",
      (currentReport.permissions || []).length ? `Permissions: ${currentReport.permissions.join(", ")}` : "",
      (currentReport.extracted_urls || []).length ? `Extracted Links: ${currentReport.extracted_urls.join(", ")}` : "",
    ]
      .filter(Boolean)
      .join("\n");
    copyText(evidence, $("btn-copy-incident"), "Details Copied");
  });

  $("btn-refresh-radar").addEventListener("click", loadRadar);

  // API Flows
  async function scanFile(file) {
    hideError();
    if (file.size > 15 * 1024 * 1024) {
      return showError("File exceeds the 15 MB size limit.");
    }
    try {
      showProgress("Preparing private cloud check…", file.name);
      let presignResp;
      try {
        presignResp = await fetch(`${API_BASE}/api/presign`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ filename: file.name, size_bytes: file.size }),
        });
      } catch (e) {
        throw new Error(`Could not connect to server: ${e.message}`);
      }
      const presign = await presignResp.json();
      if (!presignResp.ok) throw new Error(presign.error || "Could not start file check.");

      showProgress("Uploading to isolated quarantine…", "Your device never executes this file.");
      let putResp;
      try {
        putResp = await fetch(presign.upload_url, {
          method: "PUT",
          headers: { "Content-Type": "application/octet-stream" },
          body: file,
        });
      } catch (e) {
        throw new Error(`Secure upload interrupted: ${e.message}`);
      }
      if (!putResp.ok) throw new Error(`Upload failed (HTTP ${putResp.status}).`);

      showProgress("Inspecting inside file safely…", "Checking permissions, hidden links, and preparing Hindi & Bengali voice alerts");
      const report = await pollScanResult(presign.scan_id);
      hideProgress();
      renderReport(report);
      loadRadar();
    } catch (err) {
      hideProgress();
      showError(err.message || "Something went wrong while checking this file.");
    }
  }

  async function pollScanResult(scanId) {
    for (let i = 0; i < 25; i++) {
      const resp = await fetch(`${API_BASE}/api/result/${encodeURIComponent(scanId)}`);
      if (resp.ok) {
        const data = await resp.json();
        if (data.status === "COMPLETED") return data;
        if (data.status === "FAILED") throw new Error(data.error || "Inspection failed.");
      }
      await new Promise((r) => setTimeout(r, 1500));
    }
    throw new Error("The check took longer than expected. Please try again.");
  }

  async function scanUrl(text) {
    hideError();
    try {
      showProgress("Analyzing link & message…", "Checking spoofed domains, registration age & malware feeds");
      const resp = await fetch(`${API_BASE}/api/scan-url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "Could not check link.");
      hideProgress();
      renderReport(data);
      loadRadar();
    } catch (err) {
      hideProgress();
      showError(err.message || "Could not check link.");
    }
  }

  async function loadRadar() {
    try {
      const resp = await fetch(`${API_BASE}/api/radar`);
      if (!resp.ok) return;
      const data = await resp.json();
      $("nav-radar-count").textContent = data.total_alerts ?? 0;
      $("radar-alerts").textContent = data.total_alerts ?? 0;
      $("radar-hits").textContent = data.total_detections ?? 0;

      const items = data.items || [];
      if (!items.length) {
        $("radar-list").innerHTML = `<p class="muted-copy">No scam alerts recorded yet. Try one of the harmless sample invites to see alerts appear here.</p>`;
        return;
      }

      $("radar-list").innerHTML = items
        .map(
          (it) => `
          <div class="radar-item ${escapeHtml(it.verdict)}">
            <div>
              <div class="radar-name">${escapeHtml(it.filename)}</div>
              <div class="radar-meta">
                Category: ${escapeHtml((it.lure_category || "general").replace(/_/g, " "))} • Caught <strong>${escapeHtml(it.scan_count || 1)}×</strong>
              </div>
            </div>
            <span class="sev sev-${it.verdict === "DANGER" ? "critical" : "medium"}">${escapeHtml(it.risk_score)}/100</span>
          </div>`
        )
        .join("");
    } catch {
      $("radar-list").innerHTML = `<p class="muted-copy">Recent alerts are temporarily unavailable.</p>`;
    }
  }

  function renderReport(report) {
    currentReport = report;
    currentLang = "en";
    document.querySelectorAll(".lang-btn").forEach((b) => b.classList.toggle("active", b.dataset.lang === "en"));

    const card = $("result-card");
    card.classList.remove("hidden");
    $("tech-drawer").open = false;
    switchResultTab("summary");

    const banner = $("verdict-banner");
    banner.className = `verdict-hero ${report.verdict}`;
    $("verdict-pill").textContent =
      report.verdict === "DANGER" ? "Scam Alert" : report.verdict === "SUSPICIOUS" ? "Be Careful" : "Verified Safe";

    const score = Math.max(0, Math.min(100, Number(report.risk_score) || 0));
    $("score-num").textContent = score;
    const arc = $("gauge-arc");
    const targetOffset = GAUGE_CIRCUMFERENCE * (1 - score / 100);
    arc.style.strokeDashoffset = String(GAUGE_CIRCUMFERENCE);
    requestAnimationFrame(() => {
      arc.style.strokeDashoffset = String(targetOffset);
    });

    const hits = report.campaign_hits || 1;
    $("wave-pill").textContent =
      report.verdict === "SAFE" ? `Checked ${hits}×` : `Reported ${hits}× across India`;

    const titles = {
      DANGER: "STOP — Do Not Install or Open This",
      SUSPICIOUS: "Be Careful — Confirm With the Sender First",
      SAFE: "Looks Safe — No Hidden Scam App Found",
    };
    $("verdict-headline").textContent = titles[report.verdict] || report.verdict;
    $("verdict-meta").textContent = report.filename || "";

    // Plain-English Signals
    const dex = report.dex_analysis || {};
    const signals = [];
    if (report.is_disguised) signals.push("Disguised as a document, actually an Android app");
    if ((dex.telegram_bots || []).length) signals.push("Sends stolen OTPs to scammers on Telegram");
    if ((dex.targeted_upi_apps || []).length)
      signals.push(`Targets ${dex.targeted_upi_apps.slice(0, 3).join(", ")}`);
    if ((report.intent_actions || []).includes("android.provider.Telephony.SMS_RECEIVED"))
      signals.push("Intercepts incoming bank SMS OTPs");
    if ((report.intent_actions || []).includes("android.app.action.DEVICE_ADMIN_ENABLED"))
      signals.push("Attempts to block uninstalling");

    if (signals.length) {
      $("highlight-strip").classList.remove("hidden");
      $("highlight-strip").innerHTML = signals.map((s) => `<span class="sig-chip">${escapeHtml(s)}</span>`).join("");
    } else {
      $("highlight-strip").classList.add("hidden");
    }

    updateLanguageView();

    // 3-Step Visual Timeline
    const chains = report.attack_chains || [];
    $("chain-wrap").classList.toggle("hidden", chains.length === 0);
    $("chain-grid").innerHTML = chains
      .map(
        (c) => `
        <div class="step-card">
          <span class="step-num">STEP 0${escapeHtml(c.step)}</span>
          <h4>${escapeHtml(c.title)}</h4>
          <p>${escapeHtml(c.plain_english)}</p>
        </div>`
      )
      .join("");

    // Collapsible Technical Report
    const metaTiles = [
      ["Magic Bytes", report.magic_type],
      ["Detected Type", report.detected_type],
      ["Binary AXML", report.is_apk ? (report.valid_axml ? "Valid AXML" : "Fallback") : "N/A"],
      ["Dalvik DEX", dex.valid_dex_header ? `DEX v${dex.dex_version} (${dex.dex_string_count} strings)` : report.is_apk ? "Raw Scan" : "N/A"],
      ["Package / Host", report.package_name || "—"],
      ["SHA-256", (report.sha256 || "").slice(0, 18) + "…"],
    ];
    $("forensic-meta").innerHTML = metaTiles
      .map(([k, v]) => `<div class="meta-tile"><span>${escapeHtml(k)}</span><strong>${escapeHtml(v)}</strong></div>`)
      .join("");

    const upiApps = dex.targeted_upi_apps || [];
    $("upi-targets-block").classList.toggle("hidden", upiApps.length === 0);
    $("upi-targets-list").innerHTML = upiApps.map((u) => `<span class="tag-pill">${escapeHtml(u)}</span>`).join("");

    const exfilRows = [];
    (dex.telegram_bots || []).forEach((b) =>
      exfilRows.push({ sev: "critical", title: "Telegram Bot API Exfiltration", detail: b })
    );
    (dex.firebase_dbs || []).forEach((f) =>
      exfilRows.push({ sev: "high", title: "Firebase External DB", detail: f })
    );
    (dex.api_hits || []).forEach((a) =>
      exfilRows.push({ sev: "high", title: `${a.api} — ${a.title}`, detail: a.detail })
    );
    $("dex-apis-block").classList.toggle("hidden", exfilRows.length === 0);
    $("dex-apis-list").innerHTML = exfilRows
      .map(
        (r) => `
        <div class="tech-row">
          <span class="sev sev-${r.sev}">${r.sev}</span><strong>${escapeHtml(r.title)}</strong>
          <div class="tech-row-sub">${escapeHtml(r.detail)}</div>
        </div>`
      )
      .join("");

    if (report.signer_info) {
      $("signer-block").classList.remove("hidden");
      const hints = (report.signer_info.hints || []).join(" • ");
      $("signer-detail").innerHTML = `<strong>${escapeHtml(report.signer_info.summary)}</strong>${
        hints ? `<div class="tech-row-sub">Hints: ${escapeHtml(hints)}</div>` : ""
      }`;
    } else {
      $("signer-block").classList.add("hidden");
    }

    const intents = report.intent_actions || [];
    $("intents-block").classList.toggle("hidden", intents.length === 0);
    $("intents-list").innerHTML = intents.map((i) => `<span class="tag-pill neutral">${escapeHtml(i)}</span>`).join("");

    const perms = report.permission_details || [];
    $("perms-block").classList.toggle("hidden", perms.length === 0);
    $("perm-list").innerHTML = perms
      .map(
        (p) => `
        <div class="tech-row">
          <span class="sev sev-${escapeHtml(p.severity)}">${escapeHtml(p.severity)}</span>
          <strong>${escapeHtml(p.short_name)}</strong> — ${escapeHtml(p.label)}
          <div class="tech-row-sub">${escapeHtml(p.plain)}</div>
        </div>`
      )
      .join("");

    const urls = report.extracted_urls || [];
    $("urls-block").classList.toggle("hidden", urls.length === 0);
    $("url-list").innerHTML = urls.map((u) => `<li><code>${escapeHtml(u)}</code></li>`).join("");

    $("flag-list").innerHTML = (report.flags || []).length
      ? report.flags
          .map(
            (f) => `
            <div class="tech-row">
              <span class="sev sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
              <strong>${escapeHtml(f.title)}</strong>
              <div class="tech-row-sub">${escapeHtml(f.detail)}</div>
            </div>`
          )
          .join("")
      : `<p class="muted-copy">No suspicious flags triggered.</p>`;

    $("safety-actions").innerHTML = (report.safety_actions || []).map((a) => `<li>${escapeHtml(a)}</li>`).join("");

    drawWhatsAppCard(report);
    card.scrollIntoView({ behavior: "smooth", block: "start" });
  }

  function getTranslatedSummary(lang) {
    if (!currentReport) return "";
    return (currentReport.translations && currentReport.translations[lang]) || currentReport.summary_en || "";
  }

  function updateLanguageView() {
    if (!currentReport) return;
    $("summary-text").textContent = getTranslatedSummary(currentLang);
    const audioEl = $("polly-audio");
    const pollyUrl = currentReport.audio_urls && currentReport.audio_urls[currentLang];
    if (pollyUrl) {
      audioEl.src = pollyUrl;
      audioEl.classList.remove("hidden");
      $("voice-source").textContent = "Spoken alert ready — press Listen or Play";
    } else {
      audioEl.classList.add("hidden");
      $("voice-source").textContent = "Choose a language and tap Listen aloud";
    }
  }

  // Editorial High-Res Bilingual Family Warning Card (1080x640)
  function drawWhatsAppCard(report) {
    const canvas = $("wa-canvas");
    const ctx = canvas.getContext("2d");
    const W = canvas.width;
    const H = canvas.height;

    const theme = {
      DANGER: { band: "#b91c1c", soft: "#fef2f2", accent: "#dc2626", title: "SCAM ALERT — DO NOT INSTALL" },
      SUSPICIOUS: { band: "#b45309", soft: "#fffbeb", accent: "#d97706", title: "CAUTION — VERIFY BEFORE OPENING" },
      SAFE: { band: "#15803d", soft: "#f0fdf4", accent: "#16a34a", title: "VERIFIED SAFE DOCUMENT" },
    }[report.verdict] || { band: "#0f172a", soft: "#f8fafc", accent: "#334155", title: "SAFETY REPORT" };

    ctx.fillStyle = "#ffffff";
    ctx.fillRect(0, 0, W, H);

    // Top Band
    ctx.fillStyle = theme.band;
    ctx.fillRect(0, 0, W, 128);

    ctx.fillStyle = "#ffffff";
    ctx.font = "800 34px 'Plus Jakarta Sans', 'Segoe UI', sans-serif";
    ctx.fillText(theme.title, 44, 62);

    ctx.fillStyle = "rgba(255,255,255,0.88)";
    ctx.font = "500 18px 'Plus Jakarta Sans', 'Segoe UI', sans-serif";
    ctx.fillText(`Verified by ${CFG.APP_NAME}  •  Forward to protect family & elders`, 44, 98);

    // Score Pill
    ctx.fillStyle = "#ffffff";
    roundRect(ctx, W - 196, 26, 152, 76, 16);
    ctx.fill();
    ctx.fillStyle = theme.accent;
    ctx.textAlign = "center";
    ctx.font = "800 34px 'Plus Jakarta Sans', 'Segoe UI', sans-serif";
    ctx.fillText(`${report.risk_score}/100`, W - 120, 65);
    ctx.font = "700 12px 'Plus Jakarta Sans', 'Segoe UI', sans-serif";
    ctx.fillText("DANGER SCORE", W - 120, 88);
    ctx.textAlign = "left";

    // File Callout Box
    ctx.fillStyle = theme.soft;
    roundRect(ctx, 44, 156, W - 88, 72, 14);
    ctx.fill();
    ctx.fillStyle = "#64748b";
    ctx.font = "700 12px 'Plus Jakarta Sans', 'Segoe UI', sans-serif";
    ctx.fillText("CHECKED FILE OR LINK", 64, 182);
    ctx.fillStyle = "#0f172a";
    ctx.font = "700 21px 'JetBrains Mono', monospace";
    ctx.fillText(truncate(report.filename, 56), 64, 212);

    // English Explanation
    ctx.fillStyle = "#0f172a";
    ctx.font = "700 16px 'Plus Jakarta Sans', 'Segoe UI', sans-serif";
    ctx.fillText("Summary", 44, 268);
    ctx.fillStyle = "#334155";
    ctx.font = "500 20px 'Plus Jakarta Sans', 'Segoe UI', sans-serif";
    let y = wrapText(ctx, report.summary_en || "", 44, 298, W - 88, 30, 4);

    // Hindi Explanation
    const hi = report.translations && report.translations.hi;
    if (hi) {
      y += 16;
      ctx.fillStyle = theme.accent;
      ctx.font = "700 16px 'Noto Sans Devanagari', 'Segoe UI', sans-serif";
      ctx.fillText("हिंदी चेतावनी (परिवार के साथ साझा करें)", 44, y);
      ctx.fillStyle = "#0f172a";
      ctx.font = "500 20px 'Noto Sans Devanagari', 'Segoe UI', sans-serif";
      wrapText(ctx, hi, 44, y + 32, W - 88, 30, 3);
    }

    // Bottom Helpline Strip
    ctx.fillStyle = "#0f172a";
    ctx.fillRect(0, H - 72, W, 72);
    ctx.fillStyle = "#f8fafc";
    ctx.font = "600 18px 'Plus Jakarta Sans', 'Segoe UI', sans-serif";
    ctx.fillText("National Cyber Fraud Helpline: 1930   •   Report online: sancharsaathi.gov.in", 44, H - 29);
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

  function wrapText(ctx, text, x, y, maxW, lh, maxL) {
    const words = String(text).split(/\s+/);
    let line = "";
    let count = 0;
    for (const w of words) {
      const test = line ? `${line} ${w}` : w;
      if (ctx.measureText(test).width > maxW && line) {
        ctx.fillText(line, x, y);
        line = w;
        y += lh;
        count++;
        if (count >= maxL - 1) break;
      } else {
        line = test;
      }
    }
    if (line) {
      ctx.fillText(truncate(line, 92), x, y);
      y += lh;
    }
    return y;
  }

  function truncate(s, n) {
    const str = String(s || "");
    return str.length > n ? str.slice(0, n - 1) + "…" : str;
  }
  function showProgress(t, s) {
    $("progress-title").textContent = t;
    $("progress-sub").textContent = s || "";
    $("progress-box").classList.remove("hidden");
  }
  function hideProgress() { $("progress-box").classList.add("hidden"); }
  function showError(m) {
    $("error-box").textContent = m;
    $("error-box").classList.remove("hidden");
  }
  function hideError() { $("error-box").classList.add("hidden"); }
  function copyText(text, btn, doneLabel) {
    const orig = btn.textContent;
    navigator.clipboard.writeText(text).then(() => {
      btn.textContent = doneLabel;
      setTimeout(() => (btn.textContent = orig), 2200);
    });
  }
  function escapeHtml(v) {
    return String(v ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  loadRadar();
})();
