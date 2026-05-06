const statusBox = document.getElementById("status");
const statusText = document.getElementById("status-text");
const spinner = document.getElementById("spinner");
const embedBtn = document.getElementById("embed-btn");
const extractBtn = document.getElementById("extract-btn");

function setStatus(text, ok = true) {
  statusText.textContent = text;
  statusBox.className = `p-3 border rounded flex items-center gap-3 ${ok ? "bg-emerald-950 border-emerald-700" : "bg-rose-950 border-rose-700"}`;
}

function setBusy(isBusy, text = "Working...") {
  spinner.classList.toggle("hidden", !isBusy);
  embedBtn.disabled = isBusy;
  extractBtn.disabled = isBusy;
  if (isBusy) {
    statusText.textContent = text;
    statusBox.className = "p-3 border rounded bg-slate-900 border-slate-700 flex items-center gap-3";
  }
}

function b64ToBlob(b64, mime) {
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  return new Blob([bytes], { type: mime });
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
    const pkBlob = b64ToBlob(data.private_key_pem_b64, "application/x-pem-file");
    const stegoUrl = URL.createObjectURL(stegoBlob);
    const pkUrl = URL.createObjectURL(pkBlob);

    const a1 = document.createElement("a");
    a1.href = stegoUrl;
    a1.download = "stego.png";
    a1.click();

    const a2 = document.createElement("a");
    a2.href = pkUrl;
    a2.download = "private_key.pem";
    a2.click();

    setStatus("Embed successful. Downloaded stego.png and private_key.pem.");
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
