"""Hybrid steganography engine for HySecure v2."""

from __future__ import annotations

import random
from typing import List, Sequence, Tuple

import cv2
import numpy as np

from .config import BLOCK_SIZE, DCT_QUANT_STEP, ENTROPY_SCALE, HEADER_SIZE_BITS
from .utils import bits_to_bytes, bits_to_int, bytes_to_bits, ensure_rgb_uint8, flatten_indices, int_to_bits

MID_FREQ_COORDS: Tuple[Tuple[int, int], ...] = (
    (1, 2),
    (2, 1),
    (2, 2),
    (1, 3),
    (3, 1),
    (2, 3),
    (3, 2),
    (4, 1),
)

VERSION = 1
BIT_REPETITION = 5
HEADER_REPETITION = 7


def load_png_rgb(path: str) -> np.ndarray:
    if not path.lower().endswith(".png"):
        raise ValueError("Only PNG input is allowed.")
    image = cv2.imread(path, cv2.IMREAD_UNCHANGED)
    if image is None:
        raise FileNotFoundError(f"Could not open or find the image at: {path}")
    image = ensure_rgb_uint8(image)
    return image


def save_png(path: str, image: np.ndarray) -> None:
    if not path.lower().endswith(".png"):
        raise ValueError("Output must be PNG.")
    if not cv2.imwrite(path, image):
        raise IOError("Failed to write PNG output.")


def _entropy_int_from_values(values: np.ndarray) -> int:
    hist = np.bincount(values.ravel(), minlength=256).astype(np.int64)
    total = int(hist.sum())
    if total == 0:
        return 0
    probs = hist[hist > 0] / total
    entropy = float(-np.sum(probs * np.log2(probs)))
    return int(entropy * ENTROPY_SCALE)


def _build_block_groups(image: np.ndarray, seed: int) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]], int, int]:
    h, w, _ = image.shape
    global_entropy = _entropy_int_from_values(image)
    t_high = int(global_entropy * 9 // 10)
    t_low = int(global_entropy * 5 // 10)

    dct_blocks: List[Tuple[int, int]] = []
    lsb_blocks: List[Tuple[int, int]] = []

    for y in range(0, h - (h % BLOCK_SIZE), BLOCK_SIZE):
        for x in range(0, w - (w % BLOCK_SIZE), BLOCK_SIZE):
            block = image[y : y + BLOCK_SIZE, x : x + BLOCK_SIZE, :]
            h_local = _entropy_int_from_values(block)
            if h_local > t_high:
                dct_blocks.append((y, x))
            elif h_local > t_low:
                lsb_blocks.append((y, x))

    rng = random.Random(seed)
    rng.shuffle(dct_blocks)
    rng.shuffle(lsb_blocks)
    return dct_blocks, lsb_blocks, t_low, t_high


def _all_blocks(image: np.ndarray, seed: int) -> List[Tuple[int, int]]:
    h, w, _ = image.shape
    reserved = _reserved_blocks(image.shape)
    blocks: List[Tuple[int, int]] = []
    for y in range(0, h - (h % BLOCK_SIZE), BLOCK_SIZE):
        for x in range(0, w - (w % BLOCK_SIZE), BLOCK_SIZE):
            if (y, x) in reserved:
                continue
            blocks.append((y, x))
    rng = random.Random(seed ^ 0x9E3779B9)
    rng.shuffle(blocks)
    return blocks


def _reserved_blocks(shape: Tuple[int, int, int]) -> set[Tuple[int, int]]:
    h, w, _ = shape
    required = HEADER_SIZE_BITS * HEADER_REPETITION
    positions = list(flatten_indices(h, w))
    reserved_positions = positions[:required]
    reserved_blocks: set[Tuple[int, int]] = set()
    for y, x, _ in reserved_positions:
        by = (y // BLOCK_SIZE) * BLOCK_SIZE
        bx = (x // BLOCK_SIZE) * BLOCK_SIZE
        reserved_blocks.add((by, bx))
    return reserved_blocks


def _header_bits(payload_length: int, rs_parity: int) -> List[int]:
    bits = []
    bits.extend(int_to_bits(VERSION, 8))
    bits.extend(int_to_bits(payload_length, 32))
    bits.extend(int_to_bits(rs_parity, 16))
    bits.extend(int_to_bits(0, 8))
    if len(bits) != HEADER_SIZE_BITS:
        raise RuntimeError("Header size mismatch.")
    return bits


def _parse_header(bits: Sequence[int]) -> Tuple[int, int, int, int]:
    if len(bits) != HEADER_SIZE_BITS:
        raise ValueError("Invalid header size.")
    version = bits_to_int(bits[0:8])
    payload_len = bits_to_int(bits[8:40])
    rs_parity = bits_to_int(bits[40:56])
    reserved = bits_to_int(bits[56:64])
    return version, payload_len, rs_parity, reserved


def _embed_header(image: np.ndarray, header_bits: Sequence[int]) -> None:
    h, w, _ = image.shape
    positions = list(flatten_indices(h, w))
    required = HEADER_SIZE_BITS * HEADER_REPETITION
    if len(positions) < required:
        raise ValueError("Image too small for header.")
    idx = 0
    for bit in header_bits:
        for _ in range(HEADER_REPETITION):
            y, x, c = positions[idx]
            image[y, x, c] = np.uint8((int(image[y, x, c]) & 0xFE) | int(bit))
            idx += 1


def _extract_header(image: np.ndarray) -> List[int]:
    h, w, _ = image.shape
    positions = list(flatten_indices(h, w))
    required = HEADER_SIZE_BITS * HEADER_REPETITION
    if len(positions) < required:
        raise ValueError("Image too small to carry header.")
    expanded = []
    for i in range(required):
        y, x, c = positions[i]
        expanded.append(int(image[y, x, c]) & 1)
    return _collapse_with_repetition(expanded, HEADER_REPETITION)


def _embed_in_lsb_block(image: np.ndarray, y: int, x: int, bits: Sequence[int], start: int) -> int:
    idx = start
    block = image[y : y + BLOCK_SIZE, x : x + BLOCK_SIZE, :]
    for by in range(BLOCK_SIZE):
        for bx in range(BLOCK_SIZE):
            for c in range(3):
                if idx >= len(bits):
                    return idx
                block[by, bx, c] = np.uint8((int(block[by, bx, c]) & 0xFE) | int(bits[idx]))
                idx += 1
    return idx


def _extract_from_lsb_block(image: np.ndarray, y: int, x: int, out_bits: List[int], max_bits: int) -> None:
    block = image[y : y + BLOCK_SIZE, x : x + BLOCK_SIZE, :]
    for by in range(BLOCK_SIZE):
        for bx in range(BLOCK_SIZE):
            for c in range(3):
                if len(out_bits) >= max_bits:
                    return
                out_bits.append(int(block[by, bx, c]) & 1)


def _embed_in_dct_block(image: np.ndarray, y: int, x: int, bits: Sequence[int], start: int) -> int:
    idx = start
    block = image[y : y + BLOCK_SIZE, x : x + BLOCK_SIZE, 0].astype(np.float32)
    coeff = cv2.dct(block)
    for py, px in MID_FREQ_COORDS:
        if idx >= len(bits):
            break
        quant = int(np.round(coeff[py, px] / DCT_QUANT_STEP))
        bit = int(bits[idx])
        if (quant & 1) != bit:
            quant = quant + 1 if quant >= 0 else quant - 1
        coeff[py, px] = float(quant * DCT_QUANT_STEP)
        idx += 1
    rebuilt = cv2.idct(coeff)
    image[y : y + BLOCK_SIZE, x : x + BLOCK_SIZE, 0] = np.clip(rebuilt, 0, 255).astype(np.uint8)
    return idx


def _extract_from_dct_block(image: np.ndarray, y: int, x: int, out_bits: List[int], max_bits: int) -> None:
    block = image[y : y + BLOCK_SIZE, x : x + BLOCK_SIZE, 0].astype(np.float32)
    coeff = cv2.dct(block)
    for py, px in MID_FREQ_COORDS:
        if len(out_bits) >= max_bits:
            return
        quant = int(np.round(coeff[py, px] / DCT_QUANT_STEP))
        out_bits.append(quant & 1)


def _available_capacity_bits(dct_blocks: Sequence[Tuple[int, int]], lsb_blocks: Sequence[Tuple[int, int]]) -> int:
    return len(dct_blocks) * len(MID_FREQ_COORDS) + len(lsb_blocks) * BLOCK_SIZE * BLOCK_SIZE * 3


def _expand_bits(bits: Sequence[int]) -> List[int]:
    out: List[int] = []
    for bit in bits:
        out.extend([int(bit)] * BIT_REPETITION)
    return out


def _collapse_bits(bits: Sequence[int]) -> List[int]:
    return _collapse_with_repetition(bits, BIT_REPETITION)


def _collapse_with_repetition(bits: Sequence[int], repetition: int) -> List[int]:
    if len(bits) % repetition != 0:
        raise ValueError("Collapsed bitstream size mismatch.")
    out: List[int] = []
    for i in range(0, len(bits), repetition):
        window = bits[i : i + repetition]
        ones = sum(window)
        out.append(1 if ones >= (repetition // 2 + 1) else 0)
    return out


def embed_payload(image: np.ndarray, payload_bytes: bytes, rs_parity: int, seed: int) -> np.ndarray:
    stego = image.copy()
    dct_blocks, lsb_blocks, _, _ = _build_block_groups(stego, seed)
    lsb_carrier_blocks = _all_blocks(stego, seed)
    payload_bits = bytes_to_bits(payload_bytes)
    protected_bits = _expand_bits(payload_bits)
    header_bits = _header_bits(payload_length=len(payload_bytes), rs_parity=rs_parity)
    total_bits_needed = len(protected_bits)
    total_bits_available = _available_capacity_bits(dct_blocks, lsb_carrier_blocks)
    if total_bits_needed > total_bits_available:
        raise ValueError("Capacity exceeded")

    _embed_header(stego, header_bits)
    index = 0
    for y, x in lsb_carrier_blocks:
        if index >= len(protected_bits):
            break
        index = _embed_in_lsb_block(stego, y, x, protected_bits, index)
    for y, x in dct_blocks:
        if index >= len(protected_bits):
            break
        index = _embed_in_dct_block(stego, y, x, protected_bits, index)

    if index != len(protected_bits):
        raise RuntimeError("Failed to embed all payload bits.")
    return stego


def extract_payload(image: np.ndarray, seed: int) -> Tuple[bytes, int]:
    header = _extract_header(image)
    version, payload_len, rs_parity, reserved = _parse_header(header)
    if version != VERSION:
        raise ValueError("Invalid header version.")
    if reserved != 0:
        raise ValueError("Invalid header reserved bits.")
    if payload_len <= 0:
        raise ValueError("Invalid payload length in header.")
    if rs_parity <= 0:
        raise ValueError("Invalid RS parity in header.")

    needed_bits = payload_len * 8
    needed_protected_bits = needed_bits * BIT_REPETITION
    dct_blocks, lsb_blocks, _, _ = _build_block_groups(image, seed)
    lsb_carrier_blocks = _all_blocks(image, seed)
    if needed_protected_bits > _available_capacity_bits(dct_blocks, lsb_carrier_blocks):
        raise ValueError("Header payload length exceeds capacity.")

    bits: List[int] = []
    for y, x in lsb_carrier_blocks:
        if len(bits) >= needed_protected_bits:
            break
        _extract_from_lsb_block(image, y, x, bits, needed_protected_bits)
    for y, x in dct_blocks:
        if len(bits) >= needed_protected_bits:
            break
        _extract_from_dct_block(image, y, x, bits, needed_protected_bits)

    if len(bits) != needed_protected_bits:
        raise ValueError("Failed to extract full payload.")
    return bits_to_bytes(_collapse_bits(bits)), rs_parity
