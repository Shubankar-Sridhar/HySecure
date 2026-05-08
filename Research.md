# HySecure v2: Deterministic, Fault-Tolerant Hybrid Cryptographic–Steganographic System

## Abstract

This document presents a research-style technical description of HySecure v2, a layered covert-communication architecture that integrates authenticated encryption, asymmetric key encapsulation, error-correcting coding, adaptive hybrid steganography, and statistical post-analysis. The system is engineered around three core properties: security (confidentiality plus integrity), reliability (bounded-noise recovery), and deterministic execution (stable decision paths and explicit failure semantics). The sender pipeline encrypts plaintext using AES-256-GCM, wraps the symmetric key with RSA-OAEP-4096, protects payload robustness through Reed-Solomon coding and repetition coding, then embeds the resulting bitstream into RGB PNG images using entropy-adaptive LSB and DCT carriers. The receiver reconstructs deterministic carrier order, performs robust extraction, RS decoding, key unwrapping, and authenticated decryption. Two independent analysis tracks quantify visual similarity and steganalysis signatures using MSE, PSNR, SSIM, entropy deltas, histogram deviations, and chi-square pair statistics. The result is a high-assurance practical system with explicit fail-closed behavior and research-grade observability.

## Keywords

Hybrid steganography, authenticated encryption, AES-GCM, RSA-OAEP, Reed-Solomon, entropy-guided embedding, deterministic extraction, steganalysis, similarity metrics.

---

## 1. Introduction

Steganography and cryptography solve different but complementary security problems. Cryptography protects the message even if intercepted, while steganography attempts to hide the fact that communication exists. In realistic channels, however, neither alone is sufficient for high-assurance covert transport:

- cryptography does not repair transmission corruption,
- steganography without authentication may output corrupted plaintext,
- ad hoc embedding logic may behave non-deterministically at floating-point thresholds.

HySecure v2 is built as a layered architecture explicitly addressing those limitations. It combines cryptographic authenticity, robust error correction, and adaptive embedding while enforcing strict stop-on-failure rules.

### 1.1 Problem Statement

Design a covert communication system that:

1. never outputs unauthenticated plaintext,
2. remains recoverable under bounded random noise,
3. avoids silent or ambiguous decode behavior,
4. provides interpretable quality and detectability diagnostics.

### 1.2 Contribution Summary

The system contributes:

- deterministic entropy-routed hybrid embedding (LSB + DCT),
- authenticated encryption plus asymmetric key wrapping,
- ECC and repetition protection over embedded payload,
- strict metadata header protocol and validation,
- independent visual and steganalysis modules with charted metrics.

---

## 2. Related Design Rationale

### 2.1 Why Layered Security Instead of Single Technique

Single-layer systems fail under multi-objective requirements:

- pure LSB: high capacity, weak statistical robustness,
- pure transform embedding: better robustness, lower capacity flexibility,
- encryption-only: no covert channel,
- ECC-only: no secrecy/authentication.

A compositional design provides orthogonal protections:

- secrecy/authenticity from AEAD,
- key isolation from asymmetric wrapping,
- corruption resilience from coding theory,
- stealth/capacity balance from adaptive steganography.

### 2.2 Determinism as a First-Class Requirement

Many systems overlook reproducibility. HySecure v2 avoids unstable control flow by:

- integer-scaled entropy comparisons,
- seeded shuffling,
- fixed-width header fields,
- explicit bit-ordering and packing conventions.

---

## 3. System Model and Threat Model

### 3.1 System Model

Sender inputs:

- cover image (PNG, RGB, uint8),
- plaintext message,
- user key,
- deterministic seed.

Receiver inputs:

- stego image,
- private key,
- same seed.

Independent analysis inputs:

- original and stego images.

### 3.2 Threat Model

Adversary may:

- intercept stego images,
- inject random or malicious perturbations,
- attempt extraction with incorrect keys/seed,
- supply malformed payloads.

Desired guarantees:

- confidentiality under interception,
- authenticity against tampering,
- bounded correction under noise,
- fail-closed behavior outside valid decode region.

---

## 4. Sender-Side Methodology

## 4.1 Input Validation

Strict checks enforce:

- image type and dimensional constraints,
- key structure constraints,
- seed type constraints.

Invalid inputs terminate processing immediately.

## 4.2 Deterministic Symmetric Key Derivation

User key is hashed using SHA-256:

\[
K_{AES} = SHA256(K_{user})
\]

Reasoning:

- fixed 256-bit key material,
- deterministic mapping,
- avoids weak manual key stretching schemes.

## 4.3 Authenticated Encryption

Message is encrypted using AES-256-GCM:

\[
(N, C, T) = GCM\_Enc(K_{AES}, M)
\]

where:

- \(N\): nonce (12 bytes),
- \(C\): ciphertext,
- \(T\): authentication tag (16 bytes).

Design choice:

- AEAD provides confidentiality and integrity simultaneously.

## 4.4 Asymmetric Key Encapsulation

The AES key is wrapped using RSA-4096 OAEP with SHA-256:

\[
W = RSA\_OAEP\_Enc(PK, K_{AES})
\]

Serialized cryptographic payload:

\[
P_{crypto} = W \parallel N \parallel C \parallel T
\]

Rationale:

- private-key possession gates symmetric key recovery,
- OAEP prevents deterministic/raw-RSA pitfalls.

## 4.5 Error-Correcting Encoding

Parity symbols:

\[
n_{sym} = \lfloor |P_{crypto}| \cdot r \rfloor,\quad r=0.15
\]

Then:

\[
P_{rs} = RS\_Encode(P_{crypto}, n_{sym})
\]

Reed-Solomon selection is justified by deterministic symbol-level correction and explicit decode-failure signaling.

## 4.6 Header Protocol

A fixed 64-bit metadata header carries:

- version (8 bits),
- payload length (32 bits),
- RS parity count (16 bits),
- reserved (8 bits).

Purpose:

- exact extraction length,
- correct ECC parameterization,
- protocol sanity checks.

## 4.7 Entropy-Guided Carrier Selection

Image is split into 8x8 blocks (partial edges ignored). For each block:

\[
H = -\sum_i p_i \log_2 p_i
\]

Then scaled:

\[
H_{int} = \lfloor H \cdot 10^6 \rfloor
\]

Global thresholds:

\[
T_{high}=0.9H_{global},\quad T_{low}=0.5H_{global}
\]

Routing:

- \(H_l > T_{high}\): DCT carrier,
- \(T_{low} < H_l \le T_{high}\): LSB carrier,
- otherwise discarded.

### Floating-Point Handling Justification

Float is used only to compute entropy; decisions are integer-based post-scaling. This removes edge-instability in threshold comparisons across environments.

## 4.8 Deterministic Block Scheduling

Carrier lists are shuffled by seeded PRNG. This achieves:

- pseudo-random embedding spread,
- reproducible extraction order with same seed.

## 4.9 Capacity Validation

Before embedding, required bit budget is compared against carrier capacity. Overflow triggers explicit failure to prevent partial writes.

## 4.10 Bitstream Protection and Encoding Semantics

### Bit Ordering

Byte-to-bit conversion is MSB-first. Reverse packing uses strict 8-bit grouping.

### Repetition Coding

- payload bits are repeated fixed times for majority-decoding robustness,
- header bits use stronger repetition due to metadata criticality.

This is a transport-protection layer, distinct from RS symbol coding.

## 4.11 Embedding Paths

### LSB Path

- one LSB replacement per pixel-channel value,
- sequential fill in scheduled blocks.

### DCT Path

Per selected block:

1. forward DCT,
2. mid-frequency coefficient selection,
3. quantization by fixed step \(Q\),
4. parity modulation to represent bit,
5. inverse DCT,
6. clip and cast to uint8.

Reasoning:

- mid-band frequencies balance invisibility and resilience,
- clipping guarantees valid image value domain.

---

## 5. Receiver-Side Methodology

## 5.1 Header Recovery

Receiver first extracts repeated header bits from fixed positions, majority-decodes, parses fields, and validates them.

Any invalid metadata causes immediate stop.

## 5.2 Deterministic Carrier Reconstruction

Receiver recomputes:

- entropy map,
- threshold classes,
- seeded order.

This replays sender scheduling logic deterministically.

## 5.3 Bitstream Extraction and Decoding

From carriers, receiver reads repeated-protection stream, majority-decodes to logical bits, and repacks bytes.

## 5.4 RS Decoding

\[
\hat{P}_{crypto} = RS\_Decode(\hat{P}_{rs}, n_{sym})
\]

If decode fails, process stops. Partial recovery is rejected by design.

## 5.5 Key Recovery and Authenticated Decryption

1. parse wrapped key, nonce, ciphertext, tag,
2. RSA unwrap AES key,
3. AES-GCM decrypt-and-verify.

If GCM verification fails, plaintext is not released.

This is core fail-closed behavior.

---

## 6. Similarity Evaluation Methodology

Given original image \(I\) and stego image \(K\):

## 6.1 MSE

\[
MSE = \frac{1}{N}\sum_{i=1}^{N}(I_i-K_i)^2
\]

Lower values indicate less distortion.

## 6.2 PSNR

\[
PSNR = 10\log_{10}\left(\frac{255^2}{MSE}\right)
\]

Higher values indicate better fidelity.

## 6.3 SSIM

\[
SSIM(x,y)=\frac{(2\mu_x\mu_y + C_1)(2\sigma_{xy}+C_2)}{(\mu_x^2+\mu_y^2+C_1)(\sigma_x^2+\sigma_y^2+C_2)}
\]

Closer to 1 implies stronger structural similarity.

## 6.4 Deviation Metrics

Computed in addition:

- changed value count,
- total compared values,
- percentage deviation.

---

## 7. Steganalysis Methodology

## 7.1 Histogram Analysis

Compute grayscale histograms for original and stego:

- binwise counts (0..255),
- absolute binwise delta,
- L1 distance,
- maximum bin shift.

## 7.2 Entropy Shift

\[
H=-\sum_i p(i)\log_2 p(i)
\]

Evaluate \(H_{stego} - H_{orig}\).

## 7.3 Chi-Square Pair Metric

Using adjacent bin pairs:

\[
\chi^2=\sum_k \frac{(O_k-E_k)^2}{E_k},\quad E_k=\frac{O_{2k}+O_{2k+1}}{2}
\]

This metric is sensitive to pair-equalization tendencies associated with LSB perturbation patterns.

## 7.4 Visualization Layer

Research-style outputs:

- overlay histogram plot (original vs stego),
- absolute deviation bar plot,
- summary cards with deltas and directional interpretation.

---

## 8. Header, Padding, and Encoding Clarifications

## 8.1 Header

Header is fixed-length and always extracted first. It is protected by repetition coding and reserved-space embedding order.

## 8.2 Padding

There is no custom plaintext block padding layer because AES-GCM does not require one for variable lengths.

Padding-like overhead sources are:

- OAEP internal padding (cryptographic encapsulation),
- RS parity symbols,
- repetition coding expansion.

## 8.3 Encoding Schemes

- byte/bit conversion is deterministic MSB-first,
- integer field widths are fixed and validated,
- non-multiple-of-8 bit reconstruction is invalid and rejected.

---

## 9. Failure Semantics and Safety

The system aborts on:

- invalid metadata,
- extraction-length mismatch,
- RS decode failure,
- key unwrap failure,
- GCM authentication failure.

No silent fallback, no corrupted plaintext display, no partial output acceptance.

---

## 10. Security, Reliability, and Efficiency Discussion

## 10.1 Security

- confidentiality from AES-256,
- authenticity from GCM tags,
- key isolation through RSA private-key dependency.

## 10.2 Reliability

- RS coding repairs bounded symbol corruption,
- repetition coding reduces raw extraction BER,
- deterministic scheduling minimizes sync divergence.

## 10.3 Efficiency

- selective transform usage controls compute cost,
- spatial channel contributes capacity,
- practical latency suitable for interactive web operation.

---

## 11. Trade-Off Analysis

- Increased redundancy improves reliability but reduces net payload.
- Stronger cryptographic encapsulation adds overhead.
- Hybrid embedding improves balance but increases implementation complexity.
- Strict fail-closed operation favors integrity over permissive recovery.

These are deliberate, security-first trade-offs.

---

## 12. Reproducibility Notes

Reproducibility depends on:

- identical input image bytes,
- identical seed,
- same protocol constants and thresholds,
- consistent image mode/type handling.

Deterministic entropy-int comparisons and fixed bit-packing rules are central to reproducible behavior.

---

## 13. Conclusion

HySecure v2 demonstrates a coherent high-assurance design where cryptography, coding theory, and steganography are integrated rather than loosely chained. The architecture enforces authenticated recovery, bounded-noise resilience, deterministic control flow, and rich diagnostic observability. Its strongest practical property is fail-closed extraction: plaintext is released only after all cryptographic and structural validations pass.

---

## 14. Future Work

Potential extensions:

- advanced steganalysis detectors (RS, SPA, ML-based),
- adaptive redundancy per local channel confidence,
- batch benchmark suite with dataset-scale reproducible experiments,
- exportable analysis reports for publication appendices.
