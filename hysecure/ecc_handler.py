"""Reed-Solomon ECC handling for HySecure v2."""

from __future__ import annotations

from reedsolo import RSCodec, ReedSolomonError

from .config import RS_REDUNDANCY


def compute_nsym(payload_size: int) -> int:
    nsym = int(payload_size * RS_REDUNDANCY)
    return max(1, nsym)


def rs_encode(data: bytes, nsym: int) -> bytes:
    if nsym <= 0:
        raise ValueError("RS parity symbols must be > 0.")
    return bytes(RSCodec(nsym).encode(data))


def rs_decode(data: bytes, nsym: int) -> bytes:
    if nsym <= 0:
        raise ValueError("RS parity symbols must be > 0.")
    codec = RSCodec(nsym)
    try:
        decoded, _, _ = codec.decode(data)
        return bytes(decoded)
    except ReedSolomonError as exc:
        raise ValueError("RS decoding failed.") from exc
