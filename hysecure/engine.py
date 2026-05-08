"""Hybrid steganography engine for HySecure v2."""

from __future__ import annotations

import random
from typing import Dict, List, Sequence, Tuple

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

LABEL_NONE = 0
LABEL_LSB = 1
LABEL_DCT = 2
LABEL_HEADER_VERSION = 10
LABEL_HEADER_LENGTH = 11
LABEL_HEADER_RS = 12
LABEL_HEADER_RESERVED = 13


def load_png_rgb(path: str) -> np.ndarray:
    if not path.lower().endswith(".png"):
        raise ValueError("Only PNG input is allowed.")
    image = cv2.imread(path, cv2.IMREAD_UNCHANGED)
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


def _build_gold_silver_blocks(image: np.ndarray, seed: int, min_gold_blocks: int) -> Tuple[List[Tuple[int, int]], List[Tuple[int, int]]]:
    h, w, _ = image.shape
    global_entropy = _entropy_int_from_values(image)
    t_high = int(global_entropy * 9 // 10)
    t_low = int(global_entropy * 5 // 10)

    gold: List[Tuple[int, int]] = []
    silver_with_score: List[Tuple[int, Tuple[int, int]]] = []
    for y in range(0, h - (h % BLOCK_SIZE), BLOCK_SIZE):
        for x in range(0, w - (w % BLOCK_SIZE), BLOCK_SIZE):
            block = image[y : y + BLOCK_SIZE, x : x + BLOCK_SIZE, :]
            ent = _entropy_int_from_values(block)
            if ent > t_high:
                gold.append((y, x))
            elif ent > t_low:
                silver_with_score.append((ent, (y, x)))

    if len(gold) < min_gold_blocks and silver_with_score:
        silver_with_score.sort(key=lambda v: v[0], reverse=True)
        needed = min_gold_blocks - len(gold)
        promote = [coord for _, coord in silver_with_score[:needed]]
        gold.extend(promote)
        promoted_set = set(promote)
        silver_with_score = [item for item in silver_with_score if item[1] not in promoted_set]

    silver = [coord for _, coord in silver_with_score]
    rng = random.Random(seed)
    rng.shuffle(gold)
    rng.shuffle(silver)
    return gold, silver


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


def _header_label_for_bit_index(bit_idx: int) -> int:
    if bit_idx < 8:
        return LABEL_HEADER_VERSION
    if bit_idx < 40:
        return LABEL_HEADER_LENGTH
    if bit_idx < 56:
        return LABEL_HEADER_RS
    return LABEL_HEADER_RESERVED


def _embed_header_with_labels(image: np.ndarray, header_bits: Sequence[int], labels: np.ndarray, gradients: np.ndarray) -> None:
    h, w, _ = image.shape
    positions = list(flatten_indices(h, w))
    required = HEADER_SIZE_BITS * HEADER_REPETITION
    if len(positions) < required:
        raise ValueError("Image too small for header.")
    idx = 0
    for bit_idx, bit in enumerate(header_bits):
        component_label = _header_label_for_bit_index(bit_idx)
        # Gradient encodes bit progress inside each header component.
        if component_label == LABEL_HEADER_VERSION:
            local_idx = bit_idx
            span = 8
        elif component_label == LABEL_HEADER_LENGTH:
            local_idx = bit_idx - 8
            span = 32
        elif component_label == LABEL_HEADER_RS:
            local_idx = bit_idx - 40
            span = 16
        else:
            local_idx = bit_idx - 56
            span = 8
        gradient = (local_idx + 1) / float(span)
        for _ in range(HEADER_REPETITION):
            y, x, c = positions[idx]
            image[y, x, c] = np.uint8((int(image[y, x, c]) & 0xFE) | int(bit))
            labels[y, x] = component_label
            gradients[y, x] = gradient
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


def _embed_in_lsb_block_with_labels(
    image: np.ndarray,
    y: int,
    x: int,
    bits: Sequence[int],
    start: int,
    labels: np.ndarray,
) -> int:
    idx = start
    block = image[y : y + BLOCK_SIZE, x : x + BLOCK_SIZE, :]
    for by in range(BLOCK_SIZE):
        for bx in range(BLOCK_SIZE):
            if idx >= len(bits):
                return idx
            wrote = False
            for c in range(3):
                if idx >= len(bits):
                    break
                block[by, bx, c] = np.uint8((int(block[by, bx, c]) & 0xFE) | int(bits[idx]))
                idx += 1
                wrote = True
            if wrote and labels[y + by, x + bx] == LABEL_NONE:
                labels[y + by, x + bx] = LABEL_LSB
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


def _embed_in_dct_block_with_labels(
    image: np.ndarray,
    y: int,
    x: int,
    bits: Sequence[int],
    start: int,
    labels: np.ndarray,
) -> int:
    idx = _embed_in_dct_block(image, y, x, bits, start)
    if idx > start:
        block_labels = labels[y : y + BLOCK_SIZE, x : x + BLOCK_SIZE]
        block_labels[block_labels == LABEL_NONE] = LABEL_DCT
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


def _make_dct_carriers(blocks: Sequence[Tuple[int, int]]) -> List[Tuple[int, int, int, int]]:
    carriers: List[Tuple[int, int, int, int]] = []
    for y, x in blocks:
        for py, px in MID_FREQ_COORDS:
            carriers.append((y, x, py, px))
    return carriers


def _make_lsb_carriers(blocks: Sequence[Tuple[int, int]]) -> List[Tuple[int, int, int]]:
    carriers: List[Tuple[int, int, int]] = []
    for y, x in blocks:
        for by in range(BLOCK_SIZE):
            for bx in range(BLOCK_SIZE):
                for c in range(3):
                    carriers.append((y + by, x + bx, c))
    return carriers


def _embed_dct_bit_at_carrier(image: np.ndarray, carrier: Tuple[int, int, int, int], bit: int) -> None:
    y, x, py, px = carrier
    block = image[y : y + BLOCK_SIZE, x : x + BLOCK_SIZE, 0].astype(np.float32)
    coeff = cv2.dct(block)
    quant = int(np.round(coeff[py, px] / DCT_QUANT_STEP))
    if (quant & 1) != int(bit):
        quant = quant + 1 if quant >= 0 else quant - 1
    coeff[py, px] = float(quant * DCT_QUANT_STEP)
    rebuilt = cv2.idct(coeff)
    image[y : y + BLOCK_SIZE, x : x + BLOCK_SIZE, 0] = np.clip(rebuilt, 0, 255).astype(np.uint8)


def _extract_dct_bit_at_carrier(image: np.ndarray, carrier: Tuple[int, int, int, int]) -> int:
    y, x, py, px = carrier
    block = image[y : y + BLOCK_SIZE, x : x + BLOCK_SIZE, 0].astype(np.float32)
    coeff = cv2.dct(block)
    quant = int(np.round(coeff[py, px] / DCT_QUANT_STEP))
    return quant & 1


def _compute_domain_assignment(total_bits: int, data_len_bytes: int, rs_parity: int, dct_capacity: int, lsb_capacity: int) -> Tuple[List[str], str]:
    if dct_capacity + lsb_capacity < total_bits:
        raise ValueError("Capacity exceeded")
    if dct_capacity == 0:
        return (["lsb"] * total_bits, "Low Robustness: GOLD capacity is zero. Fallback to 100% LSB.")

    target_dct = total_bits // 2
    target_dct = min(target_dct, dct_capacity)
    target_lsb = total_bits - target_dct
    if target_lsb > lsb_capacity:
        extra = target_lsb - lsb_capacity
        target_dct += extra
        target_lsb = lsb_capacity
    if target_dct > dct_capacity:
        raise ValueError("Insufficient GOLD capacity for payload schedule.")

    assignment: List[str] = [""] * total_bits
    dct_used = 0
    lsb_used = 0

    # 1) Prioritize RS parity symbols into GOLD domain.
    parity_bits = rs_parity * 8
    if parity_bits > 0:
        for idx in range(total_bits - parity_bits, total_bits):
            if dct_used < target_dct:
                assignment[idx] = "dct"
                dct_used += 1

    # 2) Split GCM tag bits 50-50 when possible.
    if data_len_bytes >= 16:
        tag_start = (data_len_bytes - 16) * 8
        tag_end = data_len_bytes * 8
        turn_dct = True
        for idx in range(tag_start, min(tag_end, total_bits)):
            if assignment[idx]:
                continue
            if turn_dct and dct_used < target_dct:
                assignment[idx] = "dct"
                dct_used += 1
            elif lsb_used < target_lsb:
                assignment[idx] = "lsb"
                lsb_used += 1
            elif dct_used < target_dct:
                assignment[idx] = "dct"
                dct_used += 1
            turn_dct = not turn_dct

    # 3) Fill remaining DCT quota from unassigned indices.
    for idx in range(total_bits):
        if dct_used >= target_dct:
            break
        if not assignment[idx]:
            assignment[idx] = "dct"
            dct_used += 1

    # 4) Assign remaining bits to LSB.
    for idx in range(total_bits):
        if not assignment[idx]:
            if lsb_used >= target_lsb:
                raise ValueError("LSB capacity exhausted during schedule construction.")
            assignment[idx] = "lsb"
            lsb_used += 1

    warning = ""
    if target_dct * 2 != total_bits:
        warning = f"Adaptive ratio applied: DCT={target_dct}, LSB={target_lsb}."
    return assignment, warning


def _interleaved_modes(dct_count: int, lsb_count: int) -> List[str]:
    modes: List[str] = []
    i = 0
    j = 0
    while i < dct_count or j < lsb_count:
        if i < dct_count:
            modes.append("dct")
            i += 1
        if j < lsb_count:
            modes.append("lsb")
            j += 1
    return modes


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
    stego, _, _ = embed_payload_with_heatmap(image=image, payload_bytes=payload_bytes, rs_parity=rs_parity, seed=seed)
    return stego


def _render_heatmap_with_legend(metadata: Dict[str, object]) -> np.ndarray:
    h = int(metadata["height"])
    w = int(metadata["width"])
    block_size = int(metadata["block_size"])
    canvas = np.zeros((h, w, 3), dtype=np.uint8)
    canvas[:, :] = (35, 35, 35)

    def fill_block(y: int, x: int, color: Tuple[int, int, int]) -> None:
        canvas[y : y + block_size, x : x + block_size] = color

    header_blocks = {(int(y), int(x)) for y, x in metadata["header_blocks"]}
    dct_blocks = {(int(y), int(x)) for y, x in metadata["dct_blocks"]}
    lsb_blocks = {(int(y), int(x)) for y, x in metadata["lsb_blocks"]}
    hybrid_blocks = {(int(y), int(x)) for y, x in metadata["hybrid_blocks"]}

    for y, x in lsb_blocks - hybrid_blocks:
        fill_block(y, x, (255, 255, 0))  # Cyan in BGR
    for y, x in dct_blocks - hybrid_blocks:
        fill_block(y, x, (0, 140, 255))  # Orange in BGR
    for y, x in hybrid_blocks:
        for by in range(block_size):
            for bx in range(block_size):
                if (by + bx) % 2 == 0:
                    canvas[y + by, x + bx] = (0, 140, 255)
                else:
                    canvas[y + by, x + bx] = (255, 255, 0)
    for y, x in header_blocks:
        fill_block(y, x, (255, 0, 255))  # Magenta in BGR

    legend_items = [
        ("Header (Magenta)", (255, 0, 255)),
        ("DCT Bits (Orange)", (0, 140, 255)),
        ("LSB Bits (Cyan)", (255, 255, 0)),
        ("Hybrid DCT+LSB (Checker)", (160, 160, 160)),
        ("None", (35, 35, 35)),
    ]

    box_x, box_y = 12, 12
    row_h = 24
    box_w = 300
    box_h = 20 + row_h * len(legend_items)
    cv2.rectangle(canvas, (box_x, box_y), (box_x + box_w, box_y + box_h), (20, 20, 20), -1)
    cv2.rectangle(canvas, (box_x, box_y), (box_x + box_w, box_y + box_h), (190, 190, 190), 1)
    cv2.putText(canvas, "Interleaved Heatmap Legend", (box_x + 10, box_y + 15), cv2.FONT_HERSHEY_SIMPLEX, 0.45, (240, 240, 240), 1, cv2.LINE_AA)
    y = box_y + 28
    for name, color in legend_items:
        if "Checker" in name:
            cv2.rectangle(canvas, (box_x + 10, y - 10), (box_x + 26, y + 6), (0, 140, 255), -1)
            for ky in range(y - 10, y + 6):
                for kx in range(box_x + 10, box_x + 26):
                    if (kx + ky) % 2:
                        canvas[ky, kx] = (255, 255, 0)
        else:
            cv2.rectangle(canvas, (box_x + 10, y - 10), (box_x + 26, y + 6), color, -1)
        cv2.rectangle(canvas, (box_x + 10, y - 10), (box_x + 26, y + 6), (220, 220, 220), 1)
        cv2.putText(canvas, name, (box_x + 34, y + 3), cv2.FONT_HERSHEY_SIMPLEX, 0.43, (235, 235, 235), 1, cv2.LINE_AA)
        y += row_h
    return canvas


def _build_heatmap_metadata(
    image: np.ndarray,
    header_carriers: Sequence[Tuple[int, int, int, int]],
    dct_payload_carriers: Sequence[Tuple[int, int, int, int]],
    lsb_payload_carriers: Sequence[Tuple[int, int, int]],
    warning: str,
) -> Dict[str, object]:
    header_blocks = sorted({(y, x) for y, x, _, _ in header_carriers})
    dct_blocks = sorted({(y, x) for y, x, _, _ in dct_payload_carriers})
    lsb_blocks = sorted({((y // BLOCK_SIZE) * BLOCK_SIZE, (x // BLOCK_SIZE) * BLOCK_SIZE) for y, x, _ in lsb_payload_carriers})
    hybrid = sorted(set(dct_blocks).intersection(set(lsb_blocks)))
    return {
        "height": int(image.shape[0]),
        "width": int(image.shape[1]),
        "block_size": BLOCK_SIZE,
        "header_blocks": [[y, x] for y, x in header_blocks],
        "dct_blocks": [[y, x] for y, x in dct_blocks],
        "lsb_blocks": [[y, x] for y, x in lsb_blocks],
        "hybrid_blocks": [[y, x] for y, x in hybrid],
        "warning": warning,
    }


def embed_payload_with_heatmap(
    image: np.ndarray,
    payload_bytes: bytes,
    rs_parity: int,
    seed: int,
) -> Tuple[np.ndarray, np.ndarray, Dict[str, object]]:
    stego = image.copy()
    required_header_carriers = HEADER_SIZE_BITS * HEADER_REPETITION
    min_gold_blocks = int(np.ceil(required_header_carriers / len(MID_FREQ_COORDS)))
    gold_blocks, silver_blocks = _build_gold_silver_blocks(stego, seed, min_gold_blocks=min_gold_blocks)
    dct_carriers = _make_dct_carriers(gold_blocks)
    lsb_carriers = _make_lsb_carriers(silver_blocks)

    header_bits = _header_bits(payload_length=len(payload_bytes), rs_parity=rs_parity)
    if len(dct_carriers) < required_header_carriers:
        raise ValueError("Insufficient GOLD capacity for DCT-only header.")

    header_carriers = dct_carriers[:required_header_carriers]
    dct_payload_carriers = dct_carriers[required_header_carriers:]
    for i, bit in enumerate(header_bits):
        for r in range(HEADER_REPETITION):
            carrier_idx = i + (r * HEADER_SIZE_BITS)
            _embed_dct_bit_at_carrier(stego, header_carriers[carrier_idx], bit)

    payload_bits = bytes_to_bits(payload_bytes)
    assignment, warning = _compute_domain_assignment(
        total_bits=len(payload_bits),
        data_len_bytes=len(payload_bytes) - rs_parity,
        rs_parity=rs_parity,
        dct_capacity=len(dct_payload_carriers),
        lsb_capacity=len(lsb_carriers),
    )

    dct_indices = [i for i, mode in enumerate(assignment) if mode == "dct"]
    lsb_indices = [i for i, mode in enumerate(assignment) if mode == "lsb"]

    modes = _interleaved_modes(len(dct_indices), len(lsb_indices))
    d_pos = 0
    l_pos = 0
    used_dct_carriers: List[Tuple[int, int, int, int]] = []
    used_lsb_carriers: List[Tuple[int, int, int]] = []
    for mode in modes:
        if mode == "dct":
            bit_idx = dct_indices[d_pos]
            carrier = dct_payload_carriers[d_pos]
            _embed_dct_bit_at_carrier(stego, carrier, payload_bits[bit_idx])
            used_dct_carriers.append(carrier)
            d_pos += 1
        else:
            bit_idx = lsb_indices[l_pos]
            y, x, c = lsb_carriers[l_pos]
            stego[y, x, c] = np.uint8((int(stego[y, x, c]) & 0xFE) | int(payload_bits[bit_idx]))
            used_lsb_carriers.append((y, x, c))
            l_pos += 1

    metadata = _build_heatmap_metadata(stego, header_carriers, used_dct_carriers, used_lsb_carriers, warning)
    heatmap = _render_heatmap_with_legend(metadata)
    return stego, heatmap, metadata


def extract_payload(image: np.ndarray, seed: int) -> Tuple[bytes, int]:
    required_header_carriers = HEADER_SIZE_BITS * HEADER_REPETITION
    min_gold_blocks = int(np.ceil(required_header_carriers / len(MID_FREQ_COORDS)))
    gold_blocks, silver_blocks = _build_gold_silver_blocks(image, seed, min_gold_blocks=min_gold_blocks)
    dct_carriers = _make_dct_carriers(gold_blocks)
    lsb_carriers = _make_lsb_carriers(silver_blocks)
    if len(dct_carriers) < required_header_carriers:
        raise ValueError("Insufficient GOLD capacity for DCT-only header extraction.")
    header_carriers = dct_carriers[:required_header_carriers]
    expanded_header: List[int] = []
    for i in range(HEADER_SIZE_BITS):
        for r in range(HEADER_REPETITION):
            carrier_idx = i + (r * HEADER_SIZE_BITS)
            expanded_header.append(_extract_dct_bit_at_carrier(image, header_carriers[carrier_idx]))
    header = _collapse_with_repetition(expanded_header, HEADER_REPETITION)
    version, payload_len, rs_parity, reserved = _parse_header(header)
    if version != VERSION:
        raise ValueError("Invalid header version.")
    if reserved != 0:
        raise ValueError("Invalid header reserved bits.")
    if payload_len <= 0:
        raise ValueError("Invalid payload length in header.")
    if rs_parity <= 0:
        raise ValueError("Invalid RS parity in header.")

    total_bits = payload_len * 8
    dct_payload_carriers = dct_carriers[required_header_carriers:]
    assignment, _ = _compute_domain_assignment(
        total_bits=total_bits,
        data_len_bytes=payload_len - rs_parity,
        rs_parity=rs_parity,
        dct_capacity=len(dct_payload_carriers),
        lsb_capacity=len(lsb_carriers),
    )
    dct_indices = [i for i, mode in enumerate(assignment) if mode == "dct"]
    lsb_indices = [i for i, mode in enumerate(assignment) if mode == "lsb"]
    if len(dct_indices) > len(dct_payload_carriers) or len(lsb_indices) > len(lsb_carriers):
        raise ValueError("Header payload length exceeds capacity.")

    recovered_bits = [0] * total_bits
    modes = _interleaved_modes(len(dct_indices), len(lsb_indices))
    d_pos = 0
    l_pos = 0
    for mode in modes:
        if mode == "dct":
            bit_idx = dct_indices[d_pos]
            recovered_bits[bit_idx] = _extract_dct_bit_at_carrier(image, dct_payload_carriers[d_pos])
            d_pos += 1
        else:
            bit_idx = lsb_indices[l_pos]
            y, x, c = lsb_carriers[l_pos]
            recovered_bits[bit_idx] = int(image[y, x, c]) & 1
            l_pos += 1
    return bits_to_bytes(recovered_bits), rs_parity
