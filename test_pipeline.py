"""Mandatory test pipeline for HySecure v2."""

from __future__ import annotations

import numpy as np

from hysecure.crypto_vault import build_crypto_payload, generate_rsa_keypair, unpack_and_decrypt_crypto_payload
from hysecure.ecc_handler import compute_nsym, rs_decode, rs_encode
from hysecure.engine import embed_payload, extract_payload


def run_pipeline_test() -> None:
    rng = np.random.default_rng(7)
    image = rng.integers(0, 256, size=(512, 512, 3), dtype=np.uint8)
    message = "HySecure deterministic test message."
    key = "A1B2C3D4E5F6G7H8"
    seed = 123456

    private_key, public_key = generate_rsa_keypair()
    crypto_payload = build_crypto_payload(message.encode("utf-8"), key, public_key)
    nsym = compute_nsym(len(crypto_payload))
    protected = rs_encode(crypto_payload, nsym)
    stego = embed_payload(image, protected, nsym, seed)

    noisy = stego.copy()
    noise = rng.integers(0, 256, size=noisy.shape, dtype=np.uint8)
    mask = rng.random(size=noisy.shape) < 0.05
    noisy[mask] = noise[mask]

    extracted_payload, extracted_nsym = extract_payload(noisy, seed)
    corrected = rs_decode(extracted_payload, extracted_nsym)
    recovered = unpack_and_decrypt_crypto_payload(corrected, private_key).decode("utf-8")

    if recovered != message:
        raise AssertionError("Pipeline test failed: message mismatch.")
    print("PASS: Extracted message matches original.")


if __name__ == "__main__":
    run_pipeline_test()
