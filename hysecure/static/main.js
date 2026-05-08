const statusBox = document.getElementById("status");
const statusText = document.getElementById("status-text");
const spinner = document.getElementById("spinner");
const embedBtn = document.getElementById("embed-btn");
const extractBtn = document.getElementById("extract-btn");
const similarityBtn = document.getElementById("similarity-btn");
const steganalysisBtn = document.getElementById("steganalysis-btn");
const analysisSummary = document.getElementById("analysis-summary");
const heatmapCanvas = document.getElementById("heatmap-canvas");

let histChart = null;
let deltaChart = null;

function setStatus(text, ok = true) {
  statusText.textContent = text;
  statusBox.className = `p-3 border rounded flex items-center gap-3 ${ok ? "bg-emerald-950 border-emerald-700" : "bg-rose-950 border-rose-700"}`;
}

function setBusy(isBusy, text = "Working...") {
  spinner.classList.toggle("hidden", !isBusy);
  embedBtn.disabled = isBusy;
  extractBtn.disabled = isBusy;
  if (similarityBtn) similarityBtn.disabled = isBusy;
  if (steganalysisBtn) steganalysisBtn.disabled = isBusy;
  if (isBusy) {
    statusText.textContent = text;
    statusBox.className = "p-3 border rounded bg-slate-900 border-slate-700 flex items-center gap-3";
  }
}

function b64ToBlob(b64, mime) {
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  return new Blob([bytes], { type: mime });
}

function drawHeatmapFromMetadata(meta) {
  const bs = meta.block_size;
  heatmapCanvas.width = meta.width;
  heatmapCanvas.height = meta.height;
  heatmapCanvas.classList.remove("hidden");
  const ctx = heatmapCanvas.getContext("2d");
  ctx.fillStyle = "#232323";
  ctx.fillRect(0, 0, meta.width, meta.height);

  const drawBlock = (y, x, color) => {
    ctx.fillStyle = color;
    ctx.fillRect(x, y, bs, bs);
  };
  for (const [y, x] of meta.lsb_blocks) drawBlock(y, x, "#00FFFF");
  for (const [y, x] of meta.dct_blocks) drawBlock(y, x, "#FF8C00");
  for (const [y, x] of meta.hybrid_blocks) {
    for (let by = 0; by < bs; by++) {
      for (let bx = 0; bx < bs; bx++) {
        ctx.fillStyle = (bx + by) % 2 === 0 ? "#FF8C00" : "#00FFFF";
        ctx.fillRect(x + bx, y + by, 1, 1);
      }
    }
  }
  for (const [y, x] of meta.header_blocks) drawBlock(y, x, "#FF00FF");
}

function fmt(value, digits = 6) {
  if (value === Infinity) return "Infinity";
  return Number(value).toFixed(digits);
}

function renderCards(items) {
  analysisSummary.innerHTML = items
    .map(
      (item) => `
      <div class="p-3 rounded border border-slate-700 bg-slate-950">
        <div class="text-slate-400">${item.label}</div>
        <div class="text-lg font-semibold ${item.color}">${item.value}</div>
        <div class="text-xs text-slate-500">${item.note}</div>
      </div>
    `,
    )
    .join("");
}

function destroyCharts() {
  if (histChart) histChart.destroy();
  if (deltaChart) deltaChart.destroy();
  histChart = null;
  deltaChart = null;
}

function drawStegCharts(metrics) {
  destroyCharts();
  const bins = metrics.intensity_bins;
  const original = metrics.hist_original;
  const stego = metrics.hist_stego;
  const delta = metrics.hist_abs_delta;

  const histCtx = document.getElementById("hist-chart");
  const deltaCtx = document.getElementById("delta-chart");

  histChart = new Chart(histCtx, {
    type: "line",
    data: {
      labels: bins,
      datasets: [
        { label: "Original", data: original, borderColor: "#06b6d4", pointRadius: 0, borderWidth: 1.5 },
        { label: "Stego", data: stego, borderColor: "#f43f5e", pointRadius: 0, borderWidth: 1.5 },
      ],
    },
    options: {
      responsive: true,
      scales: { x: { ticks: { color: "#94a3b8", maxTicksLimit: 16 } }, y: { ticks: { color: "#94a3b8" } } },
      plugins: { legend: { labels: { color: "#cbd5e1" } } },
    },
  });

  deltaChart = new Chart(deltaCtx, {
    type: "bar",
    data: {
      labels: bins,
      datasets: [{ label: "|Stego - Original|", data: delta, backgroundColor: "rgba(168,85,247,0.75)", borderWidth: 0 }],
    },
    options: {
      responsive: true,
      scales: { x: { ticks: { color: "#94a3b8", maxTicksLimit: 16 } }, y: { ticks: { color: "#94a3b8" } } },
      plugins: { legend: { labels: { color: "#cbd5e1" } } },
    },
  });
}

embedBtn.addEventListener("click", async () => {
  try {
    setBusy(true, "Embedding message into image...");
    const image = document.getElementById("embed-image").files[0];
    const message = document.getElementById("embed-message").value;
    const key = document.getElementById("embed-key").value;
    const seed = document.getElementById("embed-seed").value;
    if (!image || !message || !key || !seed) {
      setStatus("All sender fields are required.", false);
      setBusy(false);
      return;
    }
    const form = new FormData();
    form.append("image", image);
    form.append("message", message);
    form.append("key", key);
    form.append("seed", seed);
    const res = await fetch("/embed", { method: "POST", body: form });
    const data = await res.json();
    if (data.status !== "ok") {
      setStatus(data.message || "Embed failed.", false);
      setBusy(false);
      return;
    }
    const stegoBlob = b64ToBlob(data.stego_image_b64, "image/png");
    const heatmapBlob = b64ToBlob(data.heatmap_image_b64, "image/png");
    const pkBlob = b64ToBlob(data.private_key_pem_b64, "application/x-pem-file");
    const stegoUrl = URL.createObjectURL(stegoBlob);
    const heatmapUrl = URL.createObjectURL(heatmapBlob);
    const pkUrl = URL.createObjectURL(pkBlob);

    const a1 = document.createElement("a");
    a1.href = stegoUrl;
    a1.download = "stego.png";
    a1.click();

    const a2 = document.createElement("a");
    a2.href = pkUrl;
    a2.download = "private_key.pem";
    a2.click();

    const a3 = document.createElement("a");
    a3.href = heatmapUrl;
    a3.download = "embedding_heatmap.png";
    a3.click();

    drawHeatmapFromMetadata(data.heatmap_metadata);

    const warning = data.heatmap_metadata.warning ? ` ${data.heatmap_metadata.warning}` : "";
    setStatus(`Embed successful. Downloaded stego.png, private_key.pem, and embedding_heatmap.png.${warning}`);
    setBusy(false);
  } catch (err) {
    setStatus(`Embed error: ${err}`, false);
    setBusy(false);
  }
});

extractBtn.addEventListener("click", async () => {
  try {
    setBusy(true, "Extracting and verifying message...");
    const image = document.getElementById("extract-image").files[0];
    const keyFile = document.getElementById("extract-keyfile").files[0];
    const seed = document.getElementById("extract-seed").value;
    if (!image || !keyFile || !seed) {
      setStatus("All receiver fields are required.", false);
      setBusy(false);
      return;
    }
    const form = new FormData();
    form.append("image", image);
    form.append("key_file", keyFile);
    form.append("seed", seed);
    const res = await fetch("/extract", { method: "POST", body: form });
    const data = await res.json();
    if (data.status !== "ok") {
      setStatus(data.message || "Extract failed.", false);
      setBusy(false);
      return;
    }
    setStatus(`Extract successful. Message: ${data.message}`);
    setBusy(false);
  } catch (err) {
    setStatus(`Extract error: ${err}`, false);
    setBusy(false);
  }
});

similarityBtn.addEventListener("click", async () => {
  try {
    setBusy(true, "Running similarity metrics...");
    const original = document.getElementById("analysis-original").files[0];
    const stego = document.getElementById("analysis-stego").files[0];
    if (!original || !stego) {
      setStatus("Original and stego PNG are required for analysis.", false);
      setBusy(false);
      return;
    }
    const form = new FormData();
    form.append("original", original);
    form.append("stego", stego);
    const res = await fetch("/analyze/similarity", { method: "POST", body: form });
    const data = await res.json();
    if (data.status !== "ok") {
      setStatus(data.message || "Similarity analysis failed.", false);
      setBusy(false);
      return;
    }
    const m = data.metrics;
    renderCards([
      { label: "MSE", value: fmt(m.mse, 8), note: "Lower is better (0 is ideal).", color: "text-violet-300" },
      { label: "PSNR (dB)", value: fmt(m.psnr, 4), note: "Higher is better.", color: "text-cyan-300" },
      { label: "SSIM", value: fmt(m.ssim, 6), note: "Closer to 1 is better.", color: "text-emerald-300" },
      {
        label: "Changed Values",
        value: `${m.deviation_pixels} / ${m.total_values}`,
        note: `Deviation: ${fmt(m.deviation_percent, 6)}%`,
        color: "text-amber-300",
      },
    ]);
    setStatus("Similarity metrics completed.");
    setBusy(false);
  } catch (err) {
    setStatus(`Similarity analysis error: ${err}`, false);
    setBusy(false);
  }
});

steganalysisBtn.addEventListener("click", async () => {
  try {
    setBusy(true, "Running steganalysis and plotting...");
    const original = document.getElementById("analysis-original").files[0];
    const stego = document.getElementById("analysis-stego").files[0];
    if (!original || !stego) {
      setStatus("Original and stego PNG are required for analysis.", false);
      setBusy(false);
      return;
    }
    const form = new FormData();
    form.append("original", original);
    form.append("stego", stego);
    const res = await fetch("/analyze/steganalysis", { method: "POST", body: form });
    const data = await res.json();
    if (data.status !== "ok") {
      setStatus(data.message || "Steganalysis failed.", false);
      setBusy(false);
      return;
    }
    const m = data.metrics;
    renderCards([
      {
        label: "Entropy Difference",
        value: fmt(m.entropy_difference, 8),
        note: `Original: ${fmt(m.entropy_original, 8)}, Stego: ${fmt(m.entropy_stego, 8)}`,
        color: "text-amber-300",
      },
      {
        label: "Chi-Square Difference",
        value: fmt(m.chi_square_difference, 6),
        note: `Original: ${fmt(m.chi_square_original, 6)}, Stego: ${fmt(m.chi_square_stego, 6)}`,
        color: "text-pink-300",
      },
      {
        label: "Histogram L1 Distance",
        value: fmt(m.hist_l1_distance, 2),
        note: `Max single-bin shift: ${fmt(m.hist_max_bin_shift, 2)}`,
        color: "text-cyan-300",
      },
    ]);
    drawStegCharts(m);
    setStatus("Steganalysis completed with charts.");
    setBusy(false);
  } catch (err) {
    setStatus(`Steganalysis error: ${err}`, false);
    setBusy(false);
  }
});
