(() => {
  const apiKeyInput = document.getElementById("apiKeyInput");
  const authBtn = document.getElementById("authBtn");
  const authStatus = document.getElementById("authStatus");
  const filenameInput = document.getElementById("filenameInput");
  const velocityInput = document.getElementById("velocityInput");
  const payloadInput = document.getElementById("payloadInput");
  const filePicker = document.getElementById("filePicker");
  const scanBytesBtn = document.getElementById("scanBytesBtn");
  const runBurstBtn = document.getElementById("runBurstBtn");
  const refreshAlertsBtn = document.getElementById("refreshAlertsBtn");
  const canvas = document.getElementById("entropyCanvas");
  const ctx = canvas.getContext("2d");

  function bytesToBase64(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i += 1) {
      bin += String.fromCharCode(bytes[i]);
    }
    return btoa(bin);
  }

  function makePrngBytes(length, seed) {
    const out = new Uint8Array(length);
    let x = seed >>> 0;
    for (let i = 0; i < length; i += 1) {
      x = (x * 1664525 + 1013904223) >>> 0;
      out[i] = (x >>> 24) & 0xff;
    }
    return out;
  }

  function loadEncryptedPreset() {
    filenameInput.value = "q4_financials.pdf.locked";
    velocityInput.value = "4.5";
    payloadInput.value = bytesToBase64(makePrngBytes(1536, 0x9e3779b9));
  }

  function loadSpoofedPreset() {
    filenameInput.value = "backup_receipt.png";
    velocityInput.value = "1.2";
    payloadInput.value = bytesToBase64(makePrngBytes(1536, 0x517cc1b7));
  }

  function loadCleanPreset() {
    filenameInput.value = "service_config.json";
    velocityInput.value = "0.2";
    const sampleJson = JSON.stringify({
      service: "billing-worker",
      replicas: 3,
      region: "us-east-1",
      notes: "Normal deterministic JSON telemetry configuration file.",
    }).repeat(8);
    payloadInput.value = btoa(sampleJson);
  }

  function setStatus(msg, cls) {
    authStatus.textContent = msg;
    authStatus.className = "status-text " + (cls || "");
  }

  function drawHistogram(buckets, entropyVal, filename) {
    const w = canvas.width;
    const h = canvas.height;
    ctx.clearRect(0, 0, w, h);
    ctx.fillStyle = "#0b1017";
    ctx.fillRect(0, 0, w, h);

    if (!buckets || buckets.length === 0) return;
    const padL = 42;
    const padB = 34;
    const padT = 26;
    const padR = 16;
    const plotW = w - padL - padR;
    const plotH = h - padT - padB;
    const maxPct = Math.max(15, ...buckets.map((b) => b.pct));

    const baseY = padT + plotH * (1 - 6.25 / maxPct);
    ctx.strokeStyle = "#d29922";
    ctx.setLineDash([5, 4]);
    ctx.beginPath();
    ctx.moveTo(padL, baseY);
    ctx.lineTo(w - padR, baseY);
    ctx.stroke();
    ctx.setLineDash([]);

    const step = plotW / buckets.length;
    const barW = Math.max(10, step - 6);
    buckets.forEach((b, idx) => {
      const x = padL + idx * step + 3;
      const barH = (b.pct / maxPct) * plotH;
      const y = padT + plotH - barH;
      ctx.fillStyle = entropyVal >= 7.35 ? "#f85149" : "#2f81f7";
      ctx.fillRect(x, y, barW, barH);
      ctx.fillStyle = "#8b9bb0";
      ctx.font = "10px monospace";
      ctx.fillText(b.bucket.slice(0, 4), x, h - 12);
    });

    ctx.fillStyle = "#e6edf3";
    ctx.font = "12px sans-serif";
    ctx.fillText(`${filename} | Entropy=${entropyVal} bits/byte (Dashed=6.25% Uniform Ciphertext)`, padL, 16);
    document.getElementById("chartCaption").textContent =
      `Plotted ${buckets.length} nibble buckets across 0x00-0xFF for ${filename}.`;
  }

  function renderFinding(rep) {
    document.getElementById("scanResultBox").classList.remove("hidden");
    document.getElementById("resultTitle").textContent = `${rep.filename} (${rep.size_bytes} bytes, sha256:${rep.sha256_prefix})`;
    const sevEl = document.getElementById("resultSeverity");
    sevEl.textContent = rep.severity;
    sevEl.className = "sev-pill sev-" + rep.severity;
    document.getElementById("statEntropy").textContent = String(rep.entropy);
    document.getElementById("statChi2").textContent = String(rep.chi_square);
    document.getElementById("statAscii").textContent = String(rep.ascii_ratio);
    document.getElementById("statRisk").textContent = `${rep.risk_score} / 100`;
    document.getElementById("resultRules").textContent =
      "Triggered Rules: " + (rep.triggered_rules && rep.triggered_rules.length ? rep.triggered_rules.join(", ") : "NONE");
    document.getElementById("resultMismatch").textContent = rep.magic_mismatch || "";
    if (rep.histogram_16) {
      drawHistogram(rep.histogram_16, rep.entropy, rep.filename);
    }
  }

  async function apiFetch(url, options) {
    const res = await fetch(url, { credentials: "same-origin", ...options });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.detail || `HTTP ${res.status}`);
    }
    return data;
  }

  async function refreshAlerts() {
    try {
      const data = await apiFetch("/api/alerts");
      document.getElementById("velocityBadge").textContent = `${Number(data.current_velocity_eps).toFixed(2)} ev/s`;
      document.getElementById("openAlertsBadge").textContent = String(data.summary.open_alerts);
      document.getElementById("quarantinedBadge").textContent = String(data.summary.quarantined_alerts);

      const tbody = document.getElementById("alertsTableBody");
      tbody.textContent = "";
      if (!data.alerts.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 10;
        td.className = "empty-cell";
        td.textContent = "No alerts recorded yet.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      data.alerts.forEach((a) => {
        const tr = document.createElement("tr");
        const cells = [
          a.alert_id,
          a.filename,
          a.source_mode,
          String(a.entropy),
          `${a.velocity_eps}/s`,
          String(a.risk_score),
          a.severity,
          (a.triggered_rules || []).join(", ") || "NONE",
          a.status,
        ];
        cells.forEach((txt) => {
          const td = document.createElement("td");
          td.textContent = txt;
          tr.appendChild(td);
        });
        const actionTd = document.createElement("td");
        const qBtn = document.createElement("button");
        qBtn.type = "button";
        qBtn.className = "btn mini danger-outline";
        qBtn.textContent = "Quarantine";
        qBtn.addEventListener("click", () => updateStatus(a.alert_id, "QUARANTINED"));
        actionTd.appendChild(qBtn);
        tr.appendChild(actionTd);
        tbody.appendChild(tr);
      });
    } catch (err) {
      setStatus(err.message, "err");
    }
  }

  async function updateStatus(alertId, statusVal) {
    try {
      await apiFetch(`/api/alerts/${encodeURIComponent(alertId)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ status: statusVal }),
      });
      await refreshAlerts();
    } catch (err) {
      setStatus(err.message, "err");
    }
  }

  authBtn.addEventListener("click", async () => {
    try {
      await apiFetch("/api/session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ api_key: apiKeyInput.value.trim() }),
      });
      setStatus("Authenticated (HTTPOnly Session)", "ok");
      await refreshAlerts();
    } catch (err) {
      setStatus(err.message, "err");
    }
  });

  scanBytesBtn.addEventListener("click", async () => {
    try {
      const rep = await apiFetch("/api/scan/bytes", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          filename: filenameInput.value.trim(),
          content_base64: payloadInput.value.trim(),
          observed_velocity_eps: Number(velocityInput.value || 0),
        }),
      });
      renderFinding(rep);
      await refreshAlerts();
    } catch (err) {
      setStatus(err.message, "err");
    }
  });

  runBurstBtn.addEventListener("click", async () => {
    try {
      const artifacts = [];
      for (let i = 0; i < 12; i += 1) {
        artifacts.push({
          filename: `finance_ledger_${String(i).padStart(2, "0")}.pdf.locked`,
          content_base64: bytesToBase64(makePrngBytes(1024, 0x9e3779b9 + i)),
        });
      }
      const rep = await apiFetch("/api/scan/batch", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ artifacts }),
      });
      if (rep.sample_finding) {
        renderFinding(rep.sample_finding);
      }
      await refreshAlerts();
    } catch (err) {
      setStatus(err.message, "err");
    }
  });

  filePicker.addEventListener("change", () => {
    const file = filePicker.files && filePicker.files[0];
    if (!file) return;
    filenameInput.value = file.name;
    const reader = new FileReader();
    reader.onload = () => {
      if (reader.result instanceof ArrayBuffer) {
        payloadInput.value = bytesToBase64(new Uint8Array(reader.result));
      }
    };
    reader.readAsArrayBuffer(file);
  });

  document.getElementById("presetEncryptedBtn").addEventListener("click", loadEncryptedPreset);
  document.getElementById("presetSpoofedBtn").addEventListener("click", loadSpoofedPreset);
  document.getElementById("presetCleanBtn").addEventListener("click", loadCleanPreset);
  refreshAlertsBtn.addEventListener("click", refreshAlerts);

  loadEncryptedPreset();
})();
