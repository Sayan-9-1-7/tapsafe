/**
 * TapSafe Frontend Logic (Vanilla JS)
 * Drives 3 input modes (File, WhatsApp Screenshot OCR via Amazon Rekognition, Link/Message),
 * live 4-stage pipeline console, interactive Android Phone Attack Replay, SVG Risk Gauge,
 * Amazon Polly voice alerts, bilingual WhatsApp Card PNG, and Dark/Light theme toggle.
 */

(function () {
  const CFG = window.TAPSAFE_CONFIG || { APP_NAME: "TapSafe", API_BASE_URL: "" };
  const API_BASE = (CFG.API_BASE_URL || "").replace(/\/$/, "");
  const GAUGE_CIRCUMFERENCE = 2 * Math.PI * 42;
  let currentReport = null;
  let currentLang = "en";
  let replayTimer = null;
  let replayScene = 0;
  let activeScanToken = 0;

  const $ = (id) => document.getElementById(id);

  function stopVoicePlayback() {
    const audioEl = $("polly-audio");
    if (audioEl) {
      audioEl.pause();
      try {
        audioEl.currentTime = 0;
      } catch {
        /* ignore if media not loaded */
      }
    }
    if ("speechSynthesis" in window) {
      window.speechSynthesis.cancel();
    }
  }

  async function safeReadJson(resp) {
    const raw = await resp.text();
    try {
      return JSON.parse(raw);
    } catch {
      return { error: raw ? raw.slice(0, 180) : `Server error (HTTP ${resp.status})` };
    }
  }

  // Branding
  $("app-name").textContent = CFG.APP_NAME;
  $("footer-brand").textContent = CFG.APP_NAME;
  document.title = `${CFG.APP_NAME} — Check WhatsApp Invites, Screenshots & Links Safely`;

  // Dark / Light Theme Toggle
  $("btn-theme").addEventListener("click", () => {
    const html = document.documentElement;
    const next = html.getAttribute("data-theme") === "dark" ? "light" : "dark";
    html.setAttribute("data-theme", next);
    $("icon-sun").classList.toggle("hidden", next === "light");
    $("icon-moon").classList.toggle("hidden", next === "dark");
  });

  // Top-level Views
  function switchView(viewName) {
    stopVoicePlayback();
    document.querySelectorAll(".nav-tab").forEach((b) => b.classList.toggle("active", b.dataset.view === viewName));
    document.querySelectorAll(".view").forEach((v) => v.classList.toggle("active", v.id === `view-${viewName}`));
    if (viewName === "radar") loadRadar();
    window.scrollTo({ top: 0, behavior: "smooth" });
  }
  document.querySelectorAll(".nav-tab").forEach((btn) => btn.addEventListener("click", () => switchView(btn.dataset.view)));
  $("brand-home").addEventListener("click", () => switchView("scanner"));
  $("btn-open-arch").addEventListener("click", () => switchView("architecture"));
  $("btn-back-scanner").addEventListener("click", () => switchView("scanner"));

  // Input Mode Tabs (File | Screenshot | Link)
  document.querySelectorAll(".mode-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".mode-btn").forEach((b) => b.classList.remove("active"));
      document.querySelectorAll(".input-panel").forEach((p) => p.classList.remove("active"));
      btn.classList.add("active");
      $(`panel-${btn.dataset.inputTab}`).classList.add("active");
      hideError();
    });
  });

  // Result Sub-Tabs
  function switchResultTab(tabName) {
    document.querySelectorAll(".rtab").forEach((b) => b.classList.toggle("active", b.dataset.rtab === tabName));
    document.querySelectorAll(".rpanel").forEach((p) => p.classList.toggle("active", p.id === `rpanel-${tabName}`));
  }
  document.querySelectorAll(".rtab").forEach((btn) => btn.addEventListener("click", () => switchResultTab(btn.dataset.rtab)));

  // Wire both Dropzones (File & WhatsApp Screenshot)
  function wireDropzone(zoneId, inputId) {
    const zone = $(zoneId);
    const input = $(inputId);
    zone.addEventListener("click", () => input.click());
    zone.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        input.click();
      }
    });
    zone.addEventListener("dragover", (e) => {
      e.preventDefault();
      zone.classList.add("dragover");
    });
    zone.addEventListener("dragleave", () => zone.classList.remove("dragover"));
    zone.addEventListener("drop", (e) => {
      e.preventDefault();
      zone.classList.remove("dragover");
      if (e.dataTransfer.files && e.dataTransfer.files[0]) scanFile(e.dataTransfer.files[0]);
    });
    input.addEventListener("change", () => {
      if (input.files && input.files[0]) {
        scanFile(input.files[0]);
        input.value = "";
      }
    });
  }
  wireDropzone("dropzone", "file-input");
  wireDropzone("shot-dropzone", "shot-input");

  // 1-Click Harmless Samples (APKs, PDF, & WhatsApp Screenshot PNG)
  document.querySelectorAll(".sample-card[data-demo]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const demoName = btn.dataset.demo;
      try {
        showPipeline(1, "Loading harmless sample…", demoName);
        const resp = await fetch(`demos/${encodeURIComponent(demoName)}`);
        if (!resp.ok) throw new Error(`Sample asset not found: ${demoName}`);
        const blob = await resp.blob();
        await scanFile(new File([blob], demoName, { type: "application/octet-stream" }));
      } catch (err) {
        hidePipeline();
        showError(err.message || "Could not load sample.");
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

  // Language Switcher
  document.querySelectorAll(".lang-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      stopVoicePlayback();
      currentLang = btn.dataset.lang;
      document.querySelectorAll(".lang-btn").forEach((b) => b.classList.remove("active"));
      btn.classList.add("active");
      updateLanguageView();
    });
  });

  // Phone Replay Manual Controls
  document.querySelectorAll(".pdot").forEach((btn) => {
    btn.addEventListener("click", () => {
      setReplayScene(Number(btn.dataset.gotoScene));
      restartReplayTimer();
    });
  });

  function setReplayScene(idx) {
    replayScene = idx % 3;
    document.querySelectorAll(".ps-scene").forEach((el) => {
      el.classList.toggle("active", Number(el.dataset.scene) === replayScene);
    });
    document.querySelectorAll(".pdot").forEach((el) => {
      el.classList.toggle("active", Number(el.dataset.gotoScene) === replayScene);
    });
  }

  function restartReplayTimer() {
    if (replayTimer) clearInterval(replayTimer);
    replayTimer = setInterval(() => setReplayScene(replayScene + 1), 3600);
  }

  function speakWithBrowser(lang) {
    const text = getTranslatedSummary(lang);
    if ("speechSynthesis" in window && text) {
      window.speechSynthesis.cancel();
      const u = new SpeechSynthesisUtterance(text);
      u.lang = lang === "hi" ? "hi-IN" : lang === "bn" ? "bn-IN" : "en-IN";
      u.rate = 0.95;
      window.speechSynthesis.speak(u);
      $("voice-source").textContent = "Playing spoken alert aloud";
    } else {
      $("voice-source").textContent = "Audio playback unavailable in this browser";
    }
  }

  // Voice Alert
  $("btn-play-voice").addEventListener("click", () => {
    if (!currentReport) return;
    stopVoicePlayback();
    const audioEl = $("polly-audio");
    const pollyUrl = currentReport.audio_urls && currentReport.audio_urls[currentLang];
    if (pollyUrl) {
      if (audioEl.src !== pollyUrl) audioEl.src = pollyUrl;
      audioEl.classList.remove("hidden");
      $("voice-source").textContent = "Playing Amazon Polly voice alert aloud";
      audioEl.play().catch(() => {
        audioEl.classList.add("hidden");
        speakWithBrowser(currentLang);
      });
      return;
    }
    audioEl.classList.add("hidden");
    speakWithBrowser(currentLang);
  });

  // Download & Copy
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
      `Target: ${currentReport.filename}`,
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
      `Target: ${currentReport.filename}`,
      `Result: ${currentReport.verdict} (${currentReport.risk_score}/100)`,
      `SHA-256: ${currentReport.sha256}`,
      currentReport.package_name ? `Package/Host: ${currentReport.package_name}` : "",
      (dex.targeted_upi_apps || []).length ? `Targeted UPI Apps: ${dex.targeted_upi_apps.join(", ")}` : "",
      (dex.telegram_bots || []).length ? `Telegram Bot C2: ${dex.telegram_bots.join(", ")}` : "",
      (currentReport.permissions || []).length ? `Permissions: ${currentReport.permissions.join(", ")}` : "",
      (currentReport.extracted_urls || []).length ? `Extracted URLs: ${currentReport.extracted_urls.join(", ")}` : "",
    ]
      .filter(Boolean)
      .join("\n");
    copyText(evidence, $("btn-copy-incident"), "Evidence Copied");
  });

  $("btn-refresh-radar").addEventListener("click", loadRadar);
  $("btn-clear-radar").addEventListener("click", async () => {
    if (!confirm("Clear all Recent Scam Alerts from DynamoDB?")) return;
    await deleteRadarItem({ clear_all: true });
  });

  $("radar-list").addEventListener("click", async (e) => {
    const btn = e.target.closest(".btn-del-item");
    if (!btn) return;
    const sk = btn.dataset.sk;
    if (!sk) return;
    btn.disabled = true;
    await deleteRadarItem({ radar_sk: sk });
  });

  async function deleteRadarItem(payload) {
    try {
      const resp = await fetch(`${API_BASE}/api/radar/delete`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      if (resp.ok) {
        await loadRadar();
      }
    } catch {
      /* ignore transient errors */
    }
  }

  // Live 4-Stage Pipeline Indicator
  function showPipeline(stage, title, sub) {
    $("progress-title").textContent = title;
    $("progress-sub").textContent = sub || "";
    $("progress-box").classList.remove("hidden");
    for (let i = 1; i <= 4; i++) {
      const el = $(`pstep-${i}`);
      el.classList.remove("active", "done");
      if (i < stage) el.classList.add("done");
      else if (i === stage) el.classList.add("active");
    }
  }
  function hidePipeline() { $("progress-box").classList.add("hidden"); }

  // Cloud Scan Flows
  async function scanFile(file) {
    hideError();
    if (file.size > 15 * 1024 * 1024) return showError("File exceeds the 15 MB size limit.");
    const token = ++activeScanToken;
    const isImage = /\.(png|jpe?g)$/i.test(file.name);

    try {
      showPipeline(1, "Uploading to locked S3 Quarantine…", `Issuing 5-minute upload pass for ${file.name}`);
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
      if (token !== activeScanToken) return;
      const presign = await safeReadJson(presignResp);
      if (!presignResp.ok) throw new Error(presign.error || "Could not start inspection.");

      let putResp;
      try {
        putResp = await fetch(presign.upload_url, {
          method: "PUT",
          headers: { "Content-Type": "application/octet-stream" },
          body: file,
        });
      } catch (e) {
        throw new Error(`Upload interrupted: ${e.message}`);
      }
      if (token !== activeScanToken) return;
      if (!putResp.ok) throw new Error(`Upload failed (HTTP ${putResp.status}).`);

      showPipeline(
        2,
        isImage ? "Reading WhatsApp screenshot with Amazon Rekognition…" : "Dissecting binary AXML & Dalvik DEX in Lambda…",
        "Zero code execution — strictly static inspection"
      );

      const report = await pollScanResult(presign.scan_id, isImage, token);
      if (token !== activeScanToken || !report) return;
      showPipeline(4, "Preparing multilingual voice & WhatsApp warning card…", "Complete!");
      setTimeout(() => {
        if (token !== activeScanToken) return;
        hidePipeline();
        renderReport(report);
        loadRadar();
      }, 220);
    } catch (err) {
      if (token !== activeScanToken) return;
      hidePipeline();
      showError(err.message || "Inspection failed.");
    }
  }

  async function pollScanResult(scanId, isImage, token) {
    for (let i = 0; i < 25; i++) {
      if (token !== activeScanToken) return null;
      if (i === 2) {
        showPipeline(
          3,
          isImage ? "Scoring scam patterns & links from OCR text…" : "Scoring permissions, UPI targets & C2 endpoints…",
          "Generating Hindi/Bengali translations & spoken MP3"
        );
      }
      const resp = await fetch(`${API_BASE}/api/result/${encodeURIComponent(scanId)}`);
      if (token !== activeScanToken) return null;
      if (resp.ok) {
        const data = await safeReadJson(resp);
        if (data.status === "COMPLETED") return data;
        if (data.status === "FAILED") throw new Error(data.error || "Cloud dissector failed.");
      }
      await new Promise((r) => setTimeout(r, 1500));
    }
    throw new Error("Timed out waiting for inspection. Please try again.");
  }

  async function scanUrl(text) {
    hideError();
    const token = ++activeScanToken;
    try {
      showPipeline(2, "Analyzing WhatsApp link & message…", "Checking spoofed domains, RDAP age, URLhaus & generating voice alert");
      const resp = await fetch(`${API_BASE}/api/scan-url`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ text }),
      });
      if (token !== activeScanToken) return;
      const data = await safeReadJson(resp);
      if (!resp.ok) throw new Error(data.error || "Link scan failed.");
      hidePipeline();
      renderReport(data);
      loadRadar();
    } catch (err) {
      if (token !== activeScanToken) return;
      hidePipeline();
      showError(err.message || "Could not scan link.");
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
        $("radar-list").innerHTML = `<p class="muted-copy">No scam alerts logged yet. Try one of the harmless demo samples!</p>`;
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
            <div class="radar-right">
              <span class="sev sev-${it.verdict === "DANGER" ? "critical" : "medium"}">${escapeHtml(it.risk_score)}/100</span>
              <button class="btn-del-item" type="button" data-sk="${escapeHtml(it.radar_sk || "")}" title="Delete this alert" aria-label="Delete alert">
                <svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">
                  <polyline points="3 6 5 6 21 6"/><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"/>
                  <path d="M10 11v6"/><path d="M14 11v6"/>
                </svg>
              </button>
            </div>
          </div>`
        )
        .join("");
    } catch {
      $("radar-list").innerHTML = `<p class="muted-copy">Recent alerts temporarily unavailable.</p>`;
    }
  }

  function renderReport(report) {
    stopVoicePlayback();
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
    $("wave-pill").textContent = report.verdict === "SAFE" ? `Checked ${hits}×` : `Reported ${hits}× across India`;

    if (report.parse_ms) {
      $("speed-pill").textContent = `Dissected in ${report.parse_ms} ms`;
      $("speed-pill").classList.remove("hidden");
    } else {
      $("speed-pill").classList.add("hidden");
    }

    const titles = {
      DANGER: "STOP — Do Not Install or Open This",
      SUSPICIOUS: "Be Careful — Confirm With the Sender First",
      SAFE: "Looks Safe — No Hidden Scam App Found",
    };
    $("verdict-headline").textContent = titles[report.verdict] || report.verdict;
    $("verdict-meta").textContent = report.filename || "";

    // Plain-Language Signals
    const dex = report.dex_analysis || {};
    const signals = [];
    if (report.is_disguised) signals.push("Disguised as a document, actually an Android app");
    if ((dex.telegram_bots || []).length) signals.push("Exfiltrates stolen OTPs via Telegram Bot");
    if ((dex.targeted_upi_apps || []).length) signals.push(`Targets ${dex.targeted_upi_apps.slice(0, 3).join(", ")}`);
    if ((report.intent_actions || []).includes("android.provider.Telephony.SMS_RECEIVED"))
      signals.push("Intercepts incoming bank SMS OTPs");
    if ((report.intent_actions || []).includes("android.app.action.DEVICE_ADMIN_ENABLED"))
      signals.push("Attempts to block uninstalling");
    if (report.detected_type === "WHATSAPP_SCREENSHOT" && (report.apk_mentions || []).length)
      signals.push(`OCR spotted ${report.apk_mentions[0]} in chat`);

    if (signals.length) {
      $("highlight-strip").classList.remove("hidden");
      $("highlight-strip").innerHTML = signals.map((s) => `<span class="sig-chip">${escapeHtml(s)}</span>`).join("");
    } else {
      $("highlight-strip").classList.add("hidden");
    }

    updateLanguageView();

    // 3-Step Story Cards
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

    // Populate Interactive Phone Replay (only for DANGER / SUSPICIOUS)
    const showPhone = report.verdict !== "SAFE";
    $("phone-replay-col").classList.toggle("hidden", !showPhone);
    $("overview-split").classList.toggle("full-width", !showPhone);

    if (showPhone) {
      const targetName =
        (report.apk_mentions && report.apk_mentions[0]) || report.filename || "Fake_Invite.pdf.apk";
      $("replay-fname").textContent = truncate(targetName, 34);

      const isPureUrl =
        report.input_type === "url" &&
        !/(?:\.apk|\.xapk|\.exe)(?:$|\?)/i.test(targetName);
      $("replay-doc-icon").textContent = isPureUrl ? "URL" : "PDF";
      $("replay-doc-sub").textContent = isPureUrl
        ? "Spoofed Phishing Website"
        : "Disguised Android Installer";
      $("replay-tap-pill").textContent = isPureUrl
        ? 'Tap Link → Fake Login Trap'
        : 'Tap "Install" → Trap Triggered';

      const firstPerm = (report.permissions || []).find((p) => p.includes("SMS") || p.includes("ACCESSIBILITY"));
      $("replay-perm-tag").textContent = firstPerm
        ? `${firstPerm.replace("android.permission.", "")} Active`
        : "Credential / OTP Trap Active";

      const c2 =
        (dex.telegram_bots && dex.telegram_bots[0]) ||
        (report.extracted_urls && report.extracted_urls[0]) ||
        "attacker-server.xyz/collect";
      $("replay-c2").textContent = truncate(c2, 40);

      const upis = (dex.targeted_upi_apps && dex.targeted_upi_apps.length)
        ? dex.targeted_upi_apps
        : ["PhonePe", "Google Pay", "Paytm", "Bank UPI"];
      $("replay-upi-pills").innerHTML = upis.slice(0, 4).map((u) => `<span>${escapeHtml(u)}</span>`).join("");

      setReplayScene(0);
      restartReplayTimer();
    } else if (replayTimer) {
      clearInterval(replayTimer);
      replayTimer = null;
    }

    // Technical Report Drawer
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

    if (report.ocr_text) {
      $("ocr-block").classList.remove("hidden");
      $("ocr-text").textContent = report.ocr_text;
    } else {
      $("ocr-block").classList.add("hidden");
    }

    const upiApps = dex.targeted_upi_apps || [];
    $("upi-targets-block").classList.toggle("hidden", upiApps.length === 0);
    $("upi-targets-list").innerHTML = upiApps.map((u) => `<span class="tag-pill">${escapeHtml(u)}</span>`).join("");

    const exfilRows = [];
    (dex.telegram_bots || []).forEach((b) => exfilRows.push({ sev: "critical", title: "Telegram Bot API Exfiltration", detail: b }));
    (dex.firebase_dbs || []).forEach((f) => exfilRows.push({ sev: "high", title: "Firebase External DB", detail: f }));
    (dex.api_hits || []).forEach((a) => exfilRows.push({ sev: "high", title: `${a.api} — ${a.title}`, detail: a.detail }));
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
      $("voice-source").textContent = "Choose language and tap Listen aloud";
    }
  }

  // Bilingual WhatsApp Warning Card PNG (1080x640)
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
    ctx.fillStyle = theme.band;
    ctx.fillRect(0, 0, W, 128);

    ctx.fillStyle = "#ffffff";
    ctx.font = "800 34px 'Plus Jakarta Sans', 'Segoe UI', sans-serif";
    ctx.fillText(theme.title, 44, 62);
    ctx.fillStyle = "rgba(255,255,255,0.88)";
    ctx.font = "500 18px 'Plus Jakarta Sans', 'Segoe UI', sans-serif";
    ctx.fillText(`Verified by ${CFG.APP_NAME}  •  Forward to protect family & elders`, 44, 98);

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

    ctx.fillStyle = theme.soft;
    roundRect(ctx, 44, 156, W - 88, 72, 14);
    ctx.fill();
    ctx.fillStyle = "#64748b";
    ctx.font = "700 12px 'Plus Jakarta Sans', 'Segoe UI', sans-serif";
    ctx.fillText("CHECKED FILE, SCREENSHOT OR LINK", 64, 182);
    ctx.fillStyle = "#0f172a";
    ctx.font = "700 21px 'JetBrains Mono', monospace";
    ctx.fillText(truncate(report.filename, 56), 64, 212);

    ctx.fillStyle = "#0f172a";
    ctx.font = "700 16px 'Plus Jakarta Sans', 'Segoe UI', sans-serif";
    ctx.fillText("Summary", 44, 268);
    ctx.fillStyle = "#334155";
    ctx.font = "500 20px 'Plus Jakarta Sans', 'Segoe UI', sans-serif";
    let y = wrapText(ctx, report.summary_en || "", 44, 298, W - 88, 30, 4);

    const hi = report.translations && report.translations.hi;
    if (hi) {
      y = Math.min(y + 12, H - 178);
      ctx.fillStyle = theme.accent;
      ctx.font = "700 16px 'Noto Sans Devanagari', 'Segoe UI', sans-serif";
      ctx.fillText("हिंदी चेतावनी (परिवार के साथ साझा करें)", 44, y);
      ctx.fillStyle = "#0f172a";
      ctx.font = "500 19px 'Noto Sans Devanagari', 'Segoe UI', sans-serif";
      wrapText(ctx, hi, 44, y + 30, W - 88, 28, 3);
    }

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
    const words = String(text).split(/\s+/).filter(Boolean);
    let line = "";
    let count = 0;
    let truncated = false;
    for (let i = 0; i < words.length; i++) {
      const w = words[i];
      const test = line ? `${line} ${w}` : w;
      if (ctx.measureText(test).width > maxW && line) {
        if (count >= maxL - 1) {
          truncated = true;
          break;
        }
        ctx.fillText(line, x, y);
        line = w;
        y += lh;
        count++;
      } else {
        line = test;
      }
    }
    if (line) {
      const finalLine = truncated ? `${truncate(line, 88)}…` : truncate(line, 92);
      ctx.fillText(finalLine, x, y);
      y += lh;
    }
    return y;
  }
  function truncate(s, n) {
    const str = String(s || "");
    return str.length > n ? str.slice(0, n - 1) + "…" : str;
  }
  function showError(m) {
    $("error-box").textContent = m;
    $("error-box").classList.remove("hidden");
  }
  function hideError() { $("error-box").classList.add("hidden"); }
  function copyText(text, btn, doneLabel) {
    const orig = btn.textContent;
    const markDone = () => {
      btn.textContent = doneLabel;
      setTimeout(() => (btn.textContent = orig), 2200);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(markDone).catch(() => fallbackCopy(text, markDone));
    } else {
      fallbackCopy(text, markDone);
    }
  }
  function fallbackCopy(text, onDone) {
    try {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      document.body.removeChild(ta);
      onDone();
    } catch {
      showError("Could not copy automatically — please copy manually.");
    }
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
