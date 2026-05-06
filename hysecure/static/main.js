const statusBox = document.getElementById("status");

function setStatus(text, ok = true) {
  statusBox.textContent = text;
  statusBox.className = `p-3 border rounded ${ok ? "bg-emerald-950 border-emerald-700" : "bg-rose-950 border-rose-700"}`;
}

function b64ToBlob(b64, mime) {
  const bytes = Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
  return new Blob([bytes], { type: mime });
}

document.getElementById("embed-btn").addEventListener("click", async () => {
  try {
    const image = document.getElementById("embed-image").files[0];
    const message = document.getElementById("embed-message").value;
    const key = document.getElementById("embed-key").value;
    const seed = document.getElementById("embed-seed").value;
    if (!image || !message || !key || !seed) {
      setStatus("All sender fields are required.", false);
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
  } catch (err) {
    setStatus(`Embed error: ${err}`, false);
  }
});

document.getElementById("extract-btn").addEventListener("click", async () => {
  try {
    const image = document.getElementById("extract-image").files[0];
    const keyFile = document.getElementById("extract-keyfile").files[0];
    const seed = document.getElementById("extract-seed").value;
    if (!image || !keyFile || !seed) {
      setStatus("All receiver fields are required.", false);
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
      return;
    }
    setStatus(`Extract successful. Message: ${data.message}`);
  } catch (err) {
    setStatus(`Extract error: ${err}`, false);
  }
});
