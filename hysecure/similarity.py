"""Similarity metrics between original and stego images."""

from __future__ import annotations

from typing import Dict

import cv2
import numpy as np


def _validate_pair(original: np.ndarray, stego: np.ndarray) -> None:
    if original.shape != stego.shape:
        raise ValueError("Original and stego image dimensions must match exactly.")
    if original.dtype != np.uint8 or stego.dtype != np.uint8:
        raise ValueError("Both images must be uint8.")
    if original.ndim != 3 or original.shape[2] != 3:
        raise ValueError("Both images must be 3-channel RGB.")


def mse(original: np.ndarray, stego: np.ndarray) -> float:
    diff = original.astype(np.float64) - stego.astype(np.float64)
    return float(np.mean(np.square(diff)))


def psnr(original: np.ndarray, stego: np.ndarray) -> float:
    m = mse(original, stego)
    if m == 0:
        return float("inf")
    max_pixel = 255.0
    return float(10.0 * np.log10((max_pixel * max_pixel) / m))


def ssim(original: np.ndarray, stego: np.ndarray) -> float:
    # Luminance-only SSIM over grayscale, deterministic and stable.
    gray_o = cv2.cvtColor(original, cv2.COLOR_BGR2GRAY).astype(np.float64)
    gray_s = cv2.cvtColor(stego, cv2.COLOR_BGR2GRAY).astype(np.float64)

    k1 = 0.01
    k2 = 0.03
    l = 255.0
    c1 = (k1 * l) ** 2
    c2 = (k2 * l) ** 2

    kernel = (11, 11)
    sigma = 1.5

    mu_o = cv2.GaussianBlur(gray_o, kernel, sigma)
    mu_s = cv2.GaussianBlur(gray_s, kernel, sigma)

    mu_o_sq = mu_o * mu_o
    mu_s_sq = mu_s * mu_s
    mu_os = mu_o * mu_s

    sigma_o_sq = cv2.GaussianBlur(gray_o * gray_o, kernel, sigma) - mu_o_sq
    sigma_s_sq = cv2.GaussianBlur(gray_s * gray_s, kernel, sigma) - mu_s_sq
    sigma_os = cv2.GaussianBlur(gray_o * gray_s, kernel, sigma) - mu_os

    numerator = (2.0 * mu_os + c1) * (2.0 * sigma_os + c2)
    denominator = (mu_o_sq + mu_s_sq + c1) * (sigma_o_sq + sigma_s_sq + c2)
    ssim_map = numerator / np.where(denominator == 0, 1e-12, denominator)
    return float(np.mean(ssim_map))


def compute_similarity_metrics(original: np.ndarray, stego: np.ndarray) -> Dict[str, float]:
    _validate_pair(original, stego)
    m = mse(original, stego)
    p = psnr(original, stego)
    s = ssim(original, stego)

    return {
        "mse": m,
        "psnr": p,
        "ssim": s,
        "deviation_pixels": int(np.count_nonzero(original != stego)),
        "total_values": int(original.size),
        "deviation_percent": float((np.count_nonzero(original != stego) / original.size) * 100.0),
    }
