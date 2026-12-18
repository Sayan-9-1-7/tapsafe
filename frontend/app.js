/**
 * TapSafe Clean Tabbed Frontend Logic (Vanilla JS)
 * Connects directly to live AWS API Gateway (`config.js`) or local preview server.
 */

(function () {
  const CFG = window.TAPSAFE_CONFIG || {
    APP_NAME: "TapSafe",
    TAGLINE: "Dissect suspicious .apk files and links in an isolated AWS quarantine before your parents tap Install.",
    API_BASE_URL: "",
    REGION_LABEL: "AWS ap-south-1 (Mumbai)",
  };

  const API_BASE = (CFG.API_BASE_URL || "").replace(/\/$/, "");
  let currentReport = null;
  let currentLang = "en";
  const $ = (id) => document.getElementById(id);

  // Branding
  $("app-name").textContent = CFG.APP_NAME;
  $("app-tagline").textContent = CFG.TAGLINE;
  $("cloud-badge").textContent = API_BASE ? CFG.REGION_LABEL : "Local Preview";
  document.title = `${CFG.APP_NAME} — Cloud Static Forensic Sandbox`;

  // Top-level View Switching (Scanner | Live Radar | How AWS Works)
  function switchView(viewName) {
    document.querySelectorAll(".nav-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.view === viewName);
    });
    document.querySelectorAll(".view").forEach((v) => {
      v.classList.toggle("active", v.id === `view-${viewName}`);
    });
    if (viewName === "radar") loadRadar();
  }

  document.querySelectorAll(".nav-btn").forEach((btn) => {
    btn.addEventListener("click", () => switchView(btn.dataset.view));
  });
  $("brand-home").addEventListener("click", () => switchView("scanner"));

  // Input Tab Switching (File vs Link)
  document.querySelectorAll(".seg-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".seg-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".input-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(`panel-${btn.dataset.inputTab}`).classList.add("active");
      hideError();
    });
  });

  // Result Sub-Tab Switching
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

  $("btn-jump-wa").addEventListener("click", () => switchResultTab("whatsapp"));
  $("btn-jump-forensics").addEventListener("click", () => switchResultTab("forensics"));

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

  // 1-Click Safe Demos
  document.querySelectorAll(".chip[data-demo]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const demoName = btn.dataset.demo;
      try {
        showProgress("Loading harmless demo file…", demoName);
        const resp = await fetch(`demos/${encodeURIComponent(demoName)}`);
        if (!resp.ok) throw new Error(`Demo file not found: ${demoName}`);
        const blob = await resp.blob();
        await scanFile(new File([blob], demoName, { type: "application/octet-stream" }));
      } catch (err) {
        hideProgress();
        showError(err.message || "Could not load demo sample.");
      }
    });
  });

  // URL Scan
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

  // Language Switch
  document.querySelectorAll(".lang-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      currentLang = btn.dataset.lang;
      document.querySelectorAll(".lang-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      updateLanguageView();
    });
  });

  // Voice Alert (Amazon Polly MP3 or browser SpeechSynthesis fallback)
  $("btn-play-voice").addEventListener("click", () => {
    if (!currentReport) return;
    const audioEl = $("polly-audio");
    const pollyUrl = currentReport.audio_urls && currentReport.audio_urls[currentLang];

    if (pollyUrl) {
      audioEl.src = pollyUrl;
      audioEl.classList.remove("hidden");
      audioEl.play().catch(() => {});
      $("voice-source").textContent = "Playing Amazon Polly MP3 from private S3 Audio bucket";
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
      $("voice-source").textContent =
        currentLang === "bn"
          ? "Bengali text via Amazon Translate • Voice via browser speech"
          : "Playing via browser speech fallback";
    }
  });

  // WhatsApp Card Download & Copy
  $("btn-download-card").addEventListener("click", () => {
    const link = document.createElement("a");
    link.download = `${CFG.APP_NAME}_Family_Alert.png`;
    link.href = $("wa-canvas").toDataURL("image/png");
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
      "📞 Cyber Fraud Helpline: 1930 | Report: https://sancharsaathi.gov.in/",
    ].join("\n");
    copyText(msg, $("btn-copy-wa"), "✅ Copied for WhatsApp!");
  });

  $("btn-copy-incident").addEventListener("click", () => {
    if (!currentReport) return;
    const dex = currentReport.dex_analysis || {};
    const evidence = [
      `Cyber Fraud Forensic Evidence (${CFG.APP_NAME})`,
      `Target: ${currentReport.filename}`,
      `Verdict: ${currentReport.verdict} (${currentReport.risk_score}/100)`,
      `SHA-256: ${currentReport.sha256}`,
      currentReport.package_name ? `Package/Host: ${currentReport.package_name}` : "",
      (dex.targeted_upi_apps || []).length ? `Targeted UPI Apps: ${dex.targeted_upi_apps.join(", ")}` : "",
      (dex.telegram_bots || []).length ? `Telegram Bot C2: ${dex.telegram_bots.join(", ")}` : "",
      (currentReport.permissions || []).length ? `Permissions: ${currentReport.permissions.join(", ")}` : "",
      (currentReport.extracted_urls || []).length ? `Extracted URLs: ${currentReport.extracted_urls.join(", ")}` : "",
    ]
      .filter(Boolean)
      .join("\n");
    copyText(evidence, $("btn-copy-incident"), "✅ Evidence Copied!");
  });

  $("btn-refresh-radar").addEventListener("click", loadRadar);

  // Cloud API Flows
  async function scanFile(file) {
    hideError();
    if (file.size > 15 * 1024 * 1024) {
      return showError("File exceeds the 15 MB cloud quarantine limit.");
    }
    try {
      showProgress("Step 1/3: Issuing S3 Quarantine upload pass…", file.name);
      let presignResp;
      try {
        presignResp = await fetch(`${API_BASE}/api/presign`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ filename: file.name, size_bytes: file.size }),
        });
      } catch (e) {
        throw new Error(`Could not reach AWS API Gateway (/api/presign): ${e.message}`);
      }
      const presign = await presignResp.json();
      if (!presignResp.ok) throw new Error(presign.error || "Failed to request S3 upload URL.");

      showProgress("Step 2/3: Uploading to locked S3 Quarantine (24h TTL)…", "Untrusted file is never executed.");
      let putResp;
      try {
        putResp = await fetch(presign.upload_url, {
          method: "PUT",
          headers: { "Content-Type": "application/octet-stream" },
          body: file,
        });
      } catch (e) {
        throw new Error(`S3 Quarantine upload blocked (CORS/Network): ${e.message}`);
      }
      if (!putResp.ok) throw new Error(`Failed to upload file to S3 Quarantine (HTTP ${putResp.status}).`);

      showProgress(
        "Step 3/3: Dissecting binary AXML & Dalvik DEX in AWS Lambda…",
        "Running static forensics + Amazon Translate + Amazon Polly"
      );
      const report = await pollScanResult(presign.scan_id);
      hideProgress();
      renderReport(report);
      loadRadar();
    } catch (err) {
      hideProgress();
      showError(err.message || "Cloud scan failed.");
    }
  }

  async function pollScanResult(scanId) {
    for (let i = 0; i < 25; i++) {
      const resp = await fetch(`${API_BASE}/api/result/${encodeURIComponent(scanId)}`);
      if (resp.ok) {
        const data = await resp.json();
        if (data.status === "COMPLETED") return data;
        if (data.status === "FAILED") throw new Error(data.error || "Dissector reported failure.");
      }
      await new Promise((r) => setTimeout(r, 1500));
    }
    throw new Error("Timed out waiting for AWS Lambda dissector.");
  }

  async function scanUrl(text) {
    hideError();
    try {
      showProgress("Scanning link & message in AWS Lambda…", "Checking spoofed domains, RDAP age, URLhaus + Translate/Polly");
      const resp = await fetch(`${API_BASE}/api/scan-url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      });
      const data = await resp.json();
      if (!resp.ok) throw new Error(data.error || "URL scan failed.");
      hideProgress();
      renderReport(data);
      loadRadar();
    } catch (err) {
      hideProgress();
      showError(err.message || "Failed to analyze link.");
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
        $("radar-list").innerHTML = `<p class="muted">No active scam waves recorded yet. Scan a demo scam invite to see DynamoDB tracking live.</p>`;
        return;
      }

      $("radar-list").innerHTML = items
        .map(
          (it) => `
          <div class="radar-item ${escapeHtml(it.verdict)}">
            <div>
              <div class="radar-name">${escapeHtml(it.filename)}</div>
              <div class="radar-meta">
                Theme: ${escapeHtml((it.lure_category || "").replace(/_/g, " "))} • SHA-256: <code>${escapeHtml(it.sha256_prefix || "")}</code> • Seen <strong>${escapeHtml(it.scan_count || 1)}×</strong>
              </div>
            </div>
            <span class="sev sev-${it.verdict === "DANGER" ? "critical" : "medium"}">${escapeHtml(it.risk_score)}/100</span>
          </div>`
        )
        .join("");
    } catch {
      $("radar-list").innerHTML = `<p class="muted">Could not reach Live Radar endpoint.</p>`;
    }
  }

  function renderReport(report) {
    currentReport = report;
    currentLang = "en";
    document.querySelectorAll(".lang-btn").forEach((b) => b.classList.toggle("active", b.dataset.lang === "en"));

    const card = $("result-card");
    card.classList.remove("hidden");
    switchResultTab("summary");

    const banner = $("verdict-banner");
    banner.className = `verdict-top ${report.verdict}`;
    $("verdict-pill").textContent = report.verdict;
    $("score-num").textContent = report.risk_score ?? 0;
    $("wave-pill").textContent = `Seen ${report.campaign_hits || 1}× in DynamoDB`;

    const titles = {
      DANGER: "STOP! Dangerous Scam — Do NOT Install",
      SUSPICIOUS: "Caution — Verify Before Opening",
      SAFE: "Verified Safe — No Hidden Spyware Found",
    };
    $("verdict-headline").textContent = titles[report.verdict] || report.verdict;
    $("verdict-meta").textContent = `${report.filename} • ${report.detected_type} • SHA-256: ${(report.sha256 || "").slice(0, 16)}…`;

    // High-signal highlights strip
    const dex = report.dex_analysis || {};
    const highlights = [];
    if (report.is_disguised) highlights.push({ text: "🎭 Disguised File Extension / Spoof", cls: "" });
    if ((dex.telegram_bots || []).length) highlights.push({ text: "✈️ Telegram Bot OTP Exfiltration", cls: "" });
    if ((dex.targeted_upi_apps || []).length)
      highlights.push({ text: `💳 Targets ${dex.targeted_upi_apps.slice(0, 3).join(", ")}`, cls: "" });
    if ((report.intent_actions || []).includes("android.provider.Telephony.SMS_RECEIVED"))
      highlights.push({ text: "📩 SMS OTP Hijack Receiver", cls: "" });
    if ((report.intent_actions || []).includes("android.app.action.DEVICE_ADMIN_ENABLED"))
      highlights.push({ text: "🔒 Anti-Uninstall Device Admin", cls: "" });
    if (report.signer_info && report.signer_info.is_debug_or_suspicious)
      highlights.push({ text: "🔑 Debug / Unsigned APK Cert", cls: "warn" });

    if (highlights.length) {
      $("highlight-strip").classList.remove("hidden");
      $("highlight-strip").innerHTML = highlights
        .map((h) => `<span class="hl-chip ${h.cls}">${escapeHtml(h.text)}</span>`)
        .join("");
    } else {
      $("highlight-strip").classList.add("hidden");
    }

    updateLanguageView();

    // Tab 2: 3-Step Theft Chain
    const chains = report.attack_chains || [];
    $("rtab-chain-btn").classList.toggle("hidden", chains.length === 0);
    $("chain-grid").innerHTML = chains
      .map(
        (c) => `
        <div class="chain-card">
          <div class="chain-num">Step ${escapeHtml(c.step)} • ${escapeHtml(c.stage)}</div>
          <h4>${escapeHtml(c.title)}</h4>
          <p>${escapeHtml(c.plain_english)}</p>
        </div>`
      )
      .join("");

    // Tab 3: Deep Forensics
    const metaTiles = [
      ["Magic Bytes", report.magic_type],
      ["Detected Type", report.detected_type],
      ["Binary AXML", report.is_apk ? (report.valid_axml ? "Valid AXML" : "Fallback") : "N/A"],
      ["Dalvik DEX", dex.valid_dex_header ? `DEX v${dex.dex_version} (${dex.dex_string_count} strings)` : report.is_apk ? "Raw Scan" : "N/A"],
      ["Package / Host", report.package_name || "—"],
      ["File Size", `${report.size_bytes || 0} bytes`],
    ];
    $("forensic-meta").innerHTML = metaTiles
      .map(([k, v]) => `<div class="meta-tile"><span>${escapeHtml(k)}</span><strong>${escapeHtml(v)}</strong></div>`)
      .join("");

    const upiApps = dex.targeted_upi_apps || [];
    $("upi-targets-block").classList.toggle("hidden", upiApps.length === 0);
    $("upi-targets-list").innerHTML = upiApps.map((u) => `<span class="tag-pill">${escapeHtml(u)}</span>`).join("");

    const apiHits = dex.api_hits || [];
    const exfilRows = [];
    (dex.telegram_bots || []).forEach((b) =>
      exfilRows.push({ sev: "critical", title: "Telegram Bot API Exfiltration", detail: b })
    );
    (dex.firebase_dbs || []).forEach((f) =>
      exfilRows.push({ sev: "high", title: "Firebase External DB", detail: f })
    );
    apiHits.forEach((a) => exfilRows.push({ sev: "high", title: `${a.api} — ${a.title}`, detail: a.detail }));

    $("dex-apis-block").classList.toggle("hidden", exfilRows.length === 0);
    $("dex-apis-list").innerHTML = exfilRows
      .map(
        (r) => `
        <div class="forensic-row">
          <span class="sev sev-${r.sev}">${r.sev}</span><strong>${escapeHtml(r.title)}</strong>
          <div class="forensic-sub">${escapeHtml(r.detail)}</div>
        </div>`
      )
      .join("");

    if (report.signer_info) {
      $("signer-block").classList.remove("hidden");
      const hints = (report.signer_info.hints || []).join(" • ");
      $("signer-detail").innerHTML = `<strong>${escapeHtml(report.signer_info.summary)}</strong>${
        hints ? `<div class="forensic-sub">Certificate Hints: ${escapeHtml(hints)}</div>` : ""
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
        <div class="forensic-row">
          <span class="sev sev-${escapeHtml(p.severity)}">${escapeHtml(p.severity)}</span>
          <strong>${escapeHtml(p.short_name)}</strong> — ${escapeHtml(p.label)}
          <div class="forensic-sub">${escapeHtml(p.plain)}</div>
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
            <div class="forensic-row">
              <span class="sev sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span>
              <strong>${escapeHtml(f.title)}</strong>
              <div class="forensic-sub">${escapeHtml(f.detail)}</div>
            </div>`
          )
          .join("")
      : `<p class="muted">No suspicious flags triggered.</p>`;

    // Tab 5: Safety Actions
    $("safety-actions").innerHTML = (report.safety_actions || []).map((a) => `<li>${escapeHtml(a)}</li>`).join("");

    // Tab 4: Render WhatsApp Card Canvas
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
      $("voice-source").textContent = "Amazon Polly cloud MP3 ready";
    } else {
      audioEl.classList.add("hidden");
      $("voice-source").textContent =
        currentLang === "bn"
          ? "Bengali text via Amazon Translate • Voice via browser speech"
          : "Click Play for spoken alert";
    }
  }

  function drawWhatsAppCard(report) {
    const canvas = $("wa-canvas");
    const ctx = canvas.getContext("2d");
    const W = canvas.width;
    const H = canvas.height;

    const theme = {
      DANGER: { header: "#b91c1c", bg: "#fef2f2", accent: "#dc2626", title: "STOP! FAKE INVITE SCAM ALERT" },
      SUSPICIOUS: { header: "#b45309", bg: "#fffbeb", accent: "#d97706", title: "CAUTION! SUSPICIOUS FILE / LINK" },
      SAFE: { header: "#15803d", bg: "#f0fdf4", accent: "#16a34a", title: "VERIFIED SAFE DOCUMENT" },
    }[report.verdict] || { header: "#0f172a", bg: "#f8fafc", accent: "#334155", title: "SCAN REPORT" };

    ctx.fillStyle = theme.bg;
    ctx.fillRect(0, 0, W, H);
    ctx.fillStyle = theme.header;
    ctx.fillRect(0, 0, W, 108);

    ctx.fillStyle = "#ffffff";
    ctx.font = "bold 30px Segoe UI, sans-serif";
    ctx.fillText(theme.title, 36, 54);
    ctx.font = "600 17px Segoe UI, sans-serif";
    ctx.fillStyle = "rgba(255,255,255,0.9)";
    ctx.fillText(`Inspected in AWS Cloud Quarantine by ${CFG.APP_NAME}`, 36, 85);

    ctx.fillStyle = "#ffffff";
    roundRect(ctx, W - 168, 20, 132, 68, 12);
    ctx.fill();
    ctx.fillStyle = theme.accent;
    ctx.font = "bold 31px Segoe UI, sans-serif";
    ctx.textAlign = "center";
    ctx.fillText(`${report.risk_score}/100`, W - 102, 55);
    ctx.font = "bold 12px Segoe UI, sans-serif";
    ctx.fillText("RISK SCORE", W - 102, 76);
    ctx.textAlign = "left";

    ctx.fillStyle = "#ffffff";
    roundRect(ctx, 36, 130, W - 72, 62, 10);
    ctx.fill();
    ctx.strokeStyle = "#e2e8f0";
    ctx.lineWidth = 1.5;
    ctx.stroke();

    ctx.fillStyle = "#64748b";
    ctx.font = "bold 12px Segoe UI, sans-serif";
    ctx.fillText("SCANNED FILE / LINK", 54, 153);
    ctx.fillStyle = "#0f172a";
    ctx.font = "bold 20px Segoe UI, sans-serif";
    ctx.fillText(truncate(report.filename, 56), 54, 179);

    ctx.fillStyle = "#0f172a";
    ctx.font = "bold 16px Segoe UI, sans-serif";
    ctx.fillText("Why this matters:", 36, 226);
    ctx.font = "18px Segoe UI, sans-serif";
    ctx.fillStyle = "#1e293b";
    let y = wrapText(ctx, report.summary_en || "", 36, 254, W - 72, 26, 4);

    const hi = report.translations && report.translations.hi;
    if (hi) {
      y += 12;
      ctx.fillStyle = theme.accent;
      ctx.font = "bold 16px Segoe UI, sans-serif";
      ctx.fillText("हिंदी चेतावनी (Share with Parents):", 36, y);
      ctx.fillStyle = "#0f172a";
      ctx.font = "18px Segoe UI, sans-serif";
      wrapText(ctx, hi, 36, y + 28, W - 72, 26, 3);
    }

    ctx.fillStyle = "#0f172a";
    ctx.fillRect(0, H - 62, W, 62);
    ctx.fillStyle = "#f8fafc";
    ctx.font = "bold 16.5px Segoe UI, sans-serif";
    ctx.fillText("Cyber Fraud Helpline: 1930   |   Report: sancharsaathi.gov.in (Chakshu)", 36, H - 24);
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
      ctx.fillText(truncate(line, 88), x, y);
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
    $("error-box").textContent = `⚠️ ${m}`;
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
