"""Utility helpers for deterministic bit and validation operations."""

from __future__ import annotations

from typing import Iterable, List, Sequence, Tuple

import numpy as np


def validate_user_key(user_key: str) -> None:
    if not isinstance(user_key, str):
        raise TypeError("Key must be a string.")
    if len(user_key) != 16:
        raise ValueError("Key must be exactly 16 characters.")


def validate_seed(seed: int) -> None:
    if not isinstance(seed, int):
        raise TypeError("Seed must be an integer.")


def bytes_to_bits(data: bytes) -> List[int]:
    bits: List[int] = []
    for byte in data:
        for shift in range(7, -1, -1):
            bits.append((byte >> shift) & 1)
    return bits


def bits_to_bytes(bits: Sequence[int]) -> bytes:
    if len(bits) % 8 != 0:
        raise ValueError("Bit length must be a multiple of 8.")
    out = bytearray()
    for i in range(0, len(bits), 8):
        value = 0
        for bit in bits[i : i + 8]:
            value = (value << 1) | int(bit)
        out.append(value)
    return bytes(out)


def int_to_bits(value: int, width: int) -> List[int]:
    if value < 0:
        raise ValueError("Value must be non-negative.")
    if value >= (1 << width):
        raise ValueError(f"Value does not fit in {width} bits.")
    return [(value >> shift) & 1 for shift in range(width - 1, -1, -1)]


def bits_to_int(bits: Sequence[int]) -> int:
    value = 0
    for bit in bits:
        value = (value << 1) | int(bit)
    return value


def ensure_rgb_uint8(image: np.ndarray) -> np.ndarray:
    if image is None:
        raise ValueError("Image could not be loaded.")
    if not isinstance(image, np.ndarray):
        raise TypeError("Image must be a numpy array.")
    if image.dtype != np.uint8:
        raise ValueError("Image dtype must be uint8.")
    if image.ndim != 3 or image.shape[2] != 3:
        raise ValueError("Image must be RGB with 3 channels.")
    return image


def flatten_indices(height: int, width: int) -> Iterable[Tuple[int, int, int]]:
    for y in range(height):
        for x in range(width):
            for c in range(3):
                yield (y, x, c)
