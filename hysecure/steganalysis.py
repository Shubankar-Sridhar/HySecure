"""Steganalysis metrics and distributions for original vs stego images."""

from __future__ import annotations

from typing import Dict, List

import numpy as np


def _validate_pair(original: np.ndarray, stego: np.ndarray) -> None:
    if original.shape != stego.shape:
        raise ValueError("Original and stego image dimensions must match exactly.")
    if original.dtype != np.uint8 or stego.dtype != np.uint8:
        raise ValueError("Both images must be uint8.")
    if original.ndim != 3 or original.shape[2] != 3:
        raise ValueError("Both images must be 3-channel RGB.")


def _histogram_gray(image: np.ndarray) -> np.ndarray:
    gray = np.round(np.mean(image.astype(np.float64), axis=2)).astype(np.uint8)
    hist = np.bincount(gray.ravel(), minlength=256).astype(np.float64)
    return hist


def _entropy_from_hist(hist: np.ndarray) -> float:
    total = np.sum(hist)
    if total <= 0:
        return 0.0
    probs = hist / total
    nz = probs[probs > 0]
    return float(-np.sum(nz * np.log2(nz)))


def _chi_square_pairs(hist: np.ndarray) -> float:
    # Westfeld style pairwise chi-square on (2k,2k+1) bins.
    score = 0.0
    for i in range(0, 256, 2):
        o1 = hist[i]
        o2 = hist[i + 1]
        e = (o1 + o2) / 2.0
        if e > 0:
            score += ((o1 - e) ** 2) / e
            score += ((o2 - e) ** 2) / e
    return float(score)


def compute_steganalysis(original: np.ndarray, stego: np.ndarray) -> Dict[str, object]:
    _validate_pair(original, stego)
    hist_o = _histogram_gray(original)
    hist_s = _histogram_gray(stego)

    ent_o = _entropy_from_hist(hist_o)
    ent_s = _entropy_from_hist(hist_s)
    chi_o = _chi_square_pairs(hist_o)
    chi_s = _chi_square_pairs(hist_s)

    abs_hist_delta = np.abs(hist_s - hist_o)
    l1_hist_distance = float(np.sum(abs_hist_delta))
    max_bin_shift = float(np.max(abs_hist_delta))

    return {
        "entropy_original": ent_o,
        "entropy_stego": ent_s,
        "entropy_difference": float(ent_s - ent_o),
        "chi_square_original": chi_o,
        "chi_square_stego": chi_s,
        "chi_square_difference": float(chi_s - chi_o),
        "hist_l1_distance": l1_hist_distance,
        "hist_max_bin_shift": max_bin_shift,
        "hist_original": [float(v) for v in hist_o.tolist()],
        "hist_stego": [float(v) for v in hist_s.tolist()],
        "hist_abs_delta": [float(v) for v in abs_hist_delta.tolist()],
        "intensity_bins": list(range(256)),
    }
