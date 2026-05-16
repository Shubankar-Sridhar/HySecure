# HySecure

## Overview

HySecure is a hybrid steganography and cryptographic system for embedding confidential messages inside PNG images while providing error correction and analysis tooling. It exposes a simple web API (FastAPI) for embedding and extracting messages, and for analyzing image similarity and steganalysis metrics between original and stego images.

## Features

- Hybrid embedding using LSB and mid-frequency DCT modifications for a balance of capacity and robustness.
- AES-GCM + RSA key-wrapping for confidentiality: messages are symmetrically encrypted and the AES key is wrapped with an RSA keypair generated per embedding.
- Reed–Solomon forward error correction to tolerate noise or mild corruption.
- Web API endpoints to embed, extract, compute similarity metrics (MSE, PSNR, SSIM) and steganalysis statistics.
- Deterministic test pipeline to validate the end-to-end flow (`test_pipeline.py`).

## Quick start — run the web service

1. Create and activate a Python 3.10+ virtual environment.
2. Install dependencies:

```
pip install -r requirements.txt
```

3. Run the FastAPI server with Uvicorn:

```
uvicorn hysecure.app:app --host 0.0.0.0 --port 8000 --reload
```

4. Open your browser at `http://localhost:8000/` to access the minimal web UI.

## Web API — endpoints and how to use them

All endpoints expect PNG images. Fields are multipart/form-data where files are uploaded as file parts.

- POST `/embed` — embed a message into a PNG

  Required form fields:
  - `image` : PNG file to hide the message in
  - `message` : string message to embed
  - `key` : user-supplied secret passphrase (used to derive AES key)
  - `seed` : integer seed (deterministic block ordering)

  Response (JSON):
  - `status`: `ok` or `error`
  - `stego_image_b64`: base64-encoded PNG bytes of the stego image (when successful)
  - `private_key_pem_b64`: base64-encoded RSA private key in PEM format — keep this safe; it is required for extraction

  Example (curl):

  ```bash
  curl -X POST "http://localhost:8000/embed" \
    -F "image=@cover.png;type=image/png" \
    -F "message=Secret message" \
    -F "key=A1B2C3D4E5F6G7H8" \
    -F "seed=12345"
  ```

  Decode the returned `stego_image_b64` to a PNG locally (Linux/macOS example):

  ```bash
  echo "<stego_image_b64>" | base64 --decode > stego.png
  ```

- POST `/extract` — recover the embedded message

  Required form fields:
  - `image`: PNG file containing the stego (or a noisy variant)
  - `key_file`: upload the RSA private key PEM file returned by `/embed`
  - `seed`: the same integer seed used during embedding

  Response (JSON):
  - `status`: `ok` or `error`
  - `message`: the recovered plaintext message (on success)

  Example (curl):

  ```bash
  curl -X POST "http://localhost:8000/extract" \
    -F "image=@stego.png;type=image/png" \
    -F "key_file=@private.pem;type=application/x-pem-file" \
    -F "seed=12345"
  ```

- POST `/analyze/similarity` — image similarity metrics

  Required form fields:
  - `original`: original PNG
  - `stego`: stego PNG

  Response JSON includes `mse`, `psnr`, `ssim`, and deviation counts/percentages.

- POST `/analyze/steganalysis` — steganalysis statistics

  Required form fields:
  - `original`: original PNG
  - `stego`: stego PNG

  Response JSON includes:
  - entropies, chi-square pairwise scores, L1 histogram distance, max bin shift
  - full histograms and absolute histogram delta arrays

## Running the deterministic pipeline test

Run the included verification harness:

```
python test_pipeline.py
```

This creates a deterministic synthetic image, runs the full embed → noisy corrupt → extract flow and checks the recovered message.

## Technical details and tech stack

- Language: Python 3.10+
- Web framework: FastAPI
- Server: Uvicorn (recommended)
- Numeric & Image processing: NumPy, OpenCV (`cv2`)
- Crypto: PyCryptodome (AES-GCM, RSA/PKCS1_OAEP)
- Forward error correction: reedsolo (Reed–Solomon)
- Templates & static UI: Jinja2, served under `hysecure/templates` and `hysecure/static`

Core implementation files:

- [hysecure/app.py](hysecure/app.py#L1) — FastAPI routes and input validation
- [hysecure/crypto_vault.py](hysecure/crypto_vault.py#L1) — AES-GCM encryption, RSA wrapping/unwrapping, payload packing
- [hysecure/ecc_handler.py](hysecure/ecc_handler.py#L1) — Reed–Solomon encode/decode and parity computation
- [hysecure/engine.py](hysecure/engine.py#L1) — embedding/extraction engine (LSB + DCT hybrid, header format)
- [hysecure/similarity.py](hysecure/similarity.py#L1) — MSE / PSNR / SSIM and deviation metrics
- [hysecure/steganalysis.py](hysecure/steganalysis.py#L1) — histogram/entropy/chi-square analysis
- [test_pipeline.py](test_pipeline.py#L1) — end-to-end deterministic test

Configuration constants are in [hysecure/config.py](hysecure/config.py#L1). Key values include:

- `RSA_KEY_SIZE = 4096` — RSA key bits
- `AES_KEY_SIZE = 32` — derived AES-256 key size
- `GCM_NONCE_SIZE = 12` — AES-GCM nonce length
- `RS_REDUNDANCY = 0.15` — Reed–Solomon redundancy ratio used to compute parity symbols
- `DCT_QUANT_STEP = 12` — quantization step for mid-frequency DCT embedding

## Data flow pipeline — detailed explanation

This section describes the exact flow during embedding (sender), extraction (receiver), and analysis steps.

1) Sender (embedding) flow

  - Input: cover PNG image, plaintext message, `user_key` (passphrase), and `seed` (int).
  - Validation: the service validates `user_key` format and that the image is a PNG.
  - Key generation & crypto payload:
    - A fresh RSA keypair is generated per embed operation (`generate_rsa_keypair()` in `crypto_vault`).
    - The user-provided passphrase is turned into a 32-byte AES key by SHA-256 (`derive_aes_key`).
    - The plaintext message is encrypted with AES-GCM (`aes_gcm_encrypt`) producing `nonce`, `ciphertext`, and `tag`.
    - The AES key is wrapped with the freshly-generated RSA public key (`rsa_wrap_key`).
    - The crypto payload layout is: `wrapped_key || nonce || ciphertext || tag`.

  - Reed–Solomon protection:
    - The payload length determines `nsym = compute_nsym(len(payload))` where `nsym` = payload_size * `RS_REDUNDANCY` (minimum 1).
    - The payload is encoded with Reed–Solomon parity symbols (`rs_encode`) producing a protected byte sequence that tolerates errors.

  - Embedding into image (`embed_payload` in `engine`):
    - The engine computes local block entropies and splits image blocks into DCT candidate blocks (high entropy) and LSB candidate blocks (medium entropy).
    - Block lists are shuffled deterministically by the provided `seed` so embedding positions are reproducible if the seed is known.
    - A header containing version, payload length, and `rs_parity` is encoded into LSBs of a reserved set of pixels with repetition for robustness.
    - Payload bits are expanded (repetition) and embedded across two channels:
      - Mid-frequency DCT coefficients in selected blocks: bits modify the parity (LSB) of quantized mid-frequency coefficients.
      - LSB embedding in lower-entropy blocks: direct LSB modifications to pixel values.
    - The engine ensures capacity before embedding and returns the stego image as PNG bytes.

  - Output returned from `/embed`:
    - Base64 PNG bytes (`stego_image_b64`).
    - Base64-encoded private RSA key PEM (`private_key_pem_b64`) — necessary to unwrap AES key at the receiver.

2) Receiver (extraction) flow

  - Input: stego PNG (or mildly corrupted variant), RSA private key PEM (file), and `seed`.
  - Validation: PNG check and seed validation.
  - Extraction (`extract_payload` in `engine`):
    - Header is extracted using the reserved positions and repetition-collapsing; this yields payload length and `rs_parity`.
    - The same deterministic block ordering (seed) is used to locate payload-carrying blocks.
    - Bits are recovered from DCT and LSB blocks and collapsed according to repetition to rebuild the protected payload bytes.
  - Reed–Solomon decode (`rs_decode`):
    - The recovered protected payload and `rs_parity` are passed to `rs_decode` to correct errors and obtain the original crypto payload.
  - Crypto unpack & decrypt (`unpack_and_decrypt_crypto_payload`):
    - The wrapped AES key portion is separated (using RSA size information), unwrapped with the provided private RSA key (`rsa_unwrap_key`).
    - AES-GCM decrypt is performed using the nonce, ciphertext and tag to recover the original plaintext message.

3) Similarity analysis ( `/analyze/similarity` )

  - Validates images' dimensions and types.
  - Computes:
    - MSE (mean squared error) across RGB values.
    - PSNR derived from MSE.
    - A luminance-only SSIM implementation on grayscale for structural similarity.
    - Deviation counts (number of differing pixel values) and percent deviation.

4) Steganalysis ( `/analyze/steganalysis` )

  - Computes grayscale histograms for original and stego images (256 bins).
  - Computes entropy for each histogram and the entropy difference.
  - Computes a Westfeld-style pairwise chi-square across bin pairs `(2k, 2k+1)`.
  - Returns L1 histogram distance, max bin shift and full histogram arrays for deeper offline analysis.

## Security & operational notes

- The private RSA key returned by `/embed` is required to extract the message. Protect it as you would any private key.
- The user passphrase is converted to an AES key via SHA-256 — choose a strong passphrase.
- The system assumes PNG inputs; other formats may fail to decode or lose channels.
- Reed–Solomon redundancy trades capacity for robustness; `RS_REDUNDANCY` is configurable in `hysecure/config.py`.

## Where to look in the codebase

- API surface and input validation: [hysecure/app.py](hysecure/app.py#L1)
- Encryption and key wrapping: [hysecure/crypto_vault.py](hysecure/crypto_vault.py#L1)
- ECC: [hysecure/ecc_handler.py](hysecure/ecc_handler.py#L1)
- Embedding/extraction: [hysecure/engine.py](hysecure/engine.py#L1)
- Similarity & steganalysis utilities: [hysecure/similarity.py](hysecure/similarity.py#L1), [hysecure/steganalysis.py](hysecure/steganalysis.py#L1)

## License & Copyright

Copyright (c) 2026 Shubankar Sridhar. All rights reserved.

This repository and its contents are strictly for viewing and deployment demonstration purposes. No permission is granted to copy, modify, distribute, or reuse this code in any form without explicit written consent from the author.

