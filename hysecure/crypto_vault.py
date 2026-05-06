"""Cryptographic primitives for HySecure v2."""

from __future__ import annotations

from hashlib import sha256
from typing import Tuple

from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from .config import AES_KEY_SIZE, GCM_NONCE_SIZE, RSA_KEY_SIZE
from .utils import validate_user_key


def derive_aes_key(user_key: str) -> bytes:
    validate_user_key(user_key)
    key = sha256(user_key.encode("utf-8")).digest()
    if len(key) != AES_KEY_SIZE:
        raise RuntimeError("Derived AES key length is invalid.")
    return key


def generate_rsa_keypair() -> Tuple[bytes, bytes]:
    key = RSA.generate(RSA_KEY_SIZE)
    private_key_pem = key.export_key(format="PEM")
    public_key_pem = key.publickey().export_key(format="PEM")
    return private_key_pem, public_key_pem


def aes_gcm_encrypt(plaintext: bytes, aes_key: bytes) -> Tuple[bytes, bytes, bytes]:
    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=get_random_bytes(GCM_NONCE_SIZE))
    ciphertext, tag = cipher.encrypt_and_digest(plaintext)
    return cipher.nonce, ciphertext, tag


def aes_gcm_decrypt(ciphertext: bytes, nonce: bytes, tag: bytes, aes_key: bytes) -> bytes:
    try:
        cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
        return cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise ValueError("GCM authentication failed.") from exc


def rsa_wrap_key(aes_key: bytes, public_key_pem: bytes) -> bytes:
    public_key = RSA.import_key(public_key_pem)
    cipher_rsa = PKCS1_OAEP.new(public_key, hashAlgo=SHA256)
    return cipher_rsa.encrypt(aes_key)


def rsa_unwrap_key(wrapped_key: bytes, private_key_pem: bytes) -> bytes:
    private_key = RSA.import_key(private_key_pem)
    cipher_rsa = PKCS1_OAEP.new(private_key, hashAlgo=SHA256)
    try:
        return cipher_rsa.decrypt(wrapped_key)
    except ValueError as exc:
        raise ValueError("RSA key unwrap failed.") from exc


def build_crypto_payload(message: bytes, user_key: str, public_key_pem: bytes) -> bytes:
    aes_key = derive_aes_key(user_key)
    nonce, ciphertext, tag = aes_gcm_encrypt(message, aes_key)
    wrapped_key = rsa_wrap_key(aes_key, public_key_pem)
    return wrapped_key + nonce + ciphertext + tag


def unpack_and_decrypt_crypto_payload(payload: bytes, private_key_pem: bytes) -> bytes:
    private_key = RSA.import_key(private_key_pem)
    wrapped_size = private_key.size_in_bytes()
    min_size = wrapped_size + GCM_NONCE_SIZE + 16
    if len(payload) < min_size:
        raise ValueError("Payload too short for crypto structure.")

    wrapped_key = payload[:wrapped_size]
    nonce = payload[wrapped_size : wrapped_size + GCM_NONCE_SIZE]
    tag = payload[-16:]
    ciphertext = payload[wrapped_size + GCM_NONCE_SIZE : -16]

    unwrapped_key = rsa_unwrap_key(wrapped_key, private_key_pem)
    return aes_gcm_decrypt(ciphertext=ciphertext, nonce=nonce, tag=tag, aes_key=unwrapped_key)
