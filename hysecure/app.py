"""FastAPI application for HySecure"""

from __future__ import annotations

import base64

import cv2
import numpy as np
from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from .crypto_vault import build_crypto_payload, generate_rsa_keypair, unpack_and_decrypt_crypto_payload
from .ecc_handler import compute_nsym, rs_decode, rs_encode
from .engine import embed_payload, extract_payload
from .similarity import compute_similarity_metrics
from .steganalysis import compute_steganalysis
from .utils import ensure_rgb_uint8, validate_seed, validate_user_key

import logging

app = FastAPI(title="HySecure")
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

templates = Jinja2Templates(directory="hysecure/templates")
app.mount("/static", StaticFiles(directory="hysecure/static"), name="static")


def _err(message: str, code: int = 400) -> JSONResponse:
    return JSONResponse(status_code=code, content={"status": "error", "message": message})


@app.get("/", response_class=HTMLResponse)
def home(request: Request):
    return templates.TemplateResponse(request=request, name="index.html")


@app.post("/embed")
async def embed(image: UploadFile = File(...), message: str = Form(...), key: str = Form(...), seed: int = Form(...)):
    try:
        validate_user_key(key)
        validate_seed(seed)
        raw = await image.read()
        arr = np.frombuffer(raw, dtype=np.uint8)
        decoded = cv2.imdecode(arr, cv2.IMREAD_UNCHANGED)

        if decoded is None:
            return _err("Failed to decode image.")
        if len(decoded.shape) == 2:
            decoded = cv2.cvtColor(decoded, cv2.COLOR_GRAY2BGR)
        elif decoded.shape[2] == 4:
            decoded = cv2.cvtColor(decoded, cv2.COLOR_BGRA2BGR)
        elif decoded.shape[2] == 3:
            decoded = cv2.cvtColor(decoded, cv2.COLOR_BGR2RGB)

        decoded = ensure_rgb_uint8(decoded)
        if not image.filename or not image.filename.lower().endswith(".png"):
            return _err("Only PNG input is allowed.")
        private_key, public_key = generate_rsa_keypair()
        crypto_payload = build_crypto_payload(message.encode("utf-8"), key, public_key)
        nsym = compute_nsym(len(crypto_payload))
        protected = rs_encode(crypto_payload, nsym)
        stego = embed_payload(decoded, protected, nsym, seed)
        ok, encoded = cv2.imencode(".png", stego)
        if not ok:
            return _err("Failed to encode stego image.")
        return {
            "status": "ok",
            "stego_image_b64": base64.b64encode(encoded.tobytes()).decode("ascii"),
            "private_key_pem_b64": base64.b64encode(private_key).decode("ascii"),
        }
    except Exception as exc:
        #return _err(str(exc))
        logger.error(f"Error in endpoint: {str(exc)}", exc_info=True)
        return _err("An internal server error occurred. Please check your inputs.", code=500)


@app.post("/extract")
async def extract(image: UploadFile = File(...), key_file: UploadFile = File(...), seed: int = Form(...)):
    try:
        validate_seed(seed)
        if not image.filename or not image.filename.lower().endswith(".png"):
            return _err("Only PNG input is allowed.")
        raw = await image.read()
        arr = np.frombuffer(raw, dtype=np.uint8)
        decoded = cv2.imdecode(arr, cv2.IMREAD_UNCHANGED)
        if decoded is None:
            return _err("Failed to decode image.")
        decoded = ensure_rgb_uint8(decoded)

        private_key = await key_file.read()
        payload, rs_parity = extract_payload(decoded, seed)
        recovered_crypto = rs_decode(payload, rs_parity)
        message = unpack_and_decrypt_crypto_payload(recovered_crypto, private_key)
        return {"status": "ok", "message": message.decode("utf-8")}
    except Exception as exc:
        #return _err(str(exc))
        logger.error(f"Error in endpoint: {str(exc)}", exc_info=True)
        return _err("An internal server error occurred. Please check your inputs.", code=500)    


@app.post("/analyze/similarity")
async def analyze_similarity(original: UploadFile = File(...), stego: UploadFile = File(...)):
    try:
        if not original.filename or not original.filename.lower().endswith(".png") or not stego.filename or not stego.filename.lower().endswith(".png"):
            return _err("Only PNG input is allowed.")
        raw_original = await original.read()
        raw_stego = await stego.read()
        arr_original = np.frombuffer(raw_original, dtype=np.uint8)
        arr_stego = np.frombuffer(raw_stego, dtype=np.uint8)
        img_original = cv2.imdecode(arr_original, cv2.IMREAD_UNCHANGED)
        img_stego = cv2.imdecode(arr_stego, cv2.IMREAD_UNCHANGED)
 
        if img_original is None or img_stego is None:
            return _err("Failed to decode one or both images. They may be invalid or corrupted.")
        
        if len(img_original.shape) == 2:
            img_original = cv2.cvtColor(img_original, cv2.COLOR_GRAY2RGB)
        elif img_original.shape[2] == 4:
            img_original = cv2.cvtColor(img_original, cv2.COLOR_BGRA2RGB)
        elif img_original.shape[2] == 3:
            img_original = cv2.cvtColor(img_original, cv2.COLOR_BGR2RGB)
    
        if len(img_stego.shape) == 2:
            img_stego = cv2.cvtColor(img_stego, cv2.COLOR_GRAY2RGB)
        elif img_stego.shape[2] == 4:
            img_stego = cv2.cvtColor(img_stego, cv2.COLOR_BGRA2RGB)
        elif img_stego.shape[2] == 3:
            img_stego = cv2.cvtColor(img_stego, cv2.COLOR_BGR2RGB)
        
        img_original = ensure_rgb_uint8(img_original)
        img_stego = ensure_rgb_uint8(img_stego)
        metrics = compute_similarity_metrics(img_original, img_stego)
        return {"status": "ok", "metrics": metrics}
    except Exception as exc:
        #return _err(str(exc))
        logger.error(f"Error in endpoint: {str(exc)}", exc_info=True)
        return _err("An internal server error occurred. Please check your inputs.", code=500)


@app.post("/analyze/steganalysis")
async def analyze_steganalysis(original: UploadFile = File(...), stego: UploadFile = File(...)):
    try:
        if not original.filename or not original.filename.lower().endswith(".png") or not stego.filename or not stego.filename.lower().endswith(".png"):
            return _err("Only PNG input is allowed.")
        raw_original = await original.read()
        raw_stego = await stego.read()
        arr_original = np.frombuffer(raw_original, dtype=np.uint8)
        arr_stego = np.frombuffer(raw_stego, dtype=np.uint8)
        img_original = cv2.imdecode(arr_original, cv2.IMREAD_UNCHANGED)
        img_stego = cv2.imdecode(arr_stego, cv2.IMREAD_UNCHANGED)

        if img_original is None or img_stego is None:
            return _err("Failed to decode one or both images. They may be invalid or corrupted.")
        
        if len(img_original.shape) == 2:
            img_original = cv2.cvtColor(img_original, cv2.COLOR_GRAY2RGB)
        elif img_original.shape[2] == 4:
            img_original = cv2.cvtColor(img_original, cv2.COLOR_BGRA2RGB)
        elif img_original.shape[2] == 3:
            img_original = cv2.cvtColor(img_original, cv2.COLOR_BGR2RGB)
            
        if len(img_stego.shape) == 2:
            img_stego = cv2.cvtColor(img_stego, cv2.COLOR_GRAY2RGB)
        elif img_stego.shape[2] == 4:
            img_stego = cv2.cvtColor(img_stego, cv2.COLOR_BGRA2RGB)
        elif img_stego.shape[2] == 3:
            img_stego = cv2.cvtColor(img_stego, cv2.COLOR_BGR2RGB)
        img_original = ensure_rgb_uint8(img_original)
        img_stego = ensure_rgb_uint8(img_stego)

        metrics = compute_steganalysis(img_original, img_stego)
        return {"status": "ok", "metrics": metrics}
    except Exception as exc:
        #return _err(str(exc))
        logger.error(f"Error in endpoint: {str(exc)}", exc_info=True)
        return _err("An internal server error occurred. Please check your inputs.", code=500)
