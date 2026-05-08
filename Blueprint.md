# HySecure v2 Blueprint

This document is the complete system blueprint for HySecure v2: what it does, why it does it that way, and how each stage operates internally.

---

## 1) System Goal

HySecure v2 is a layered secure covert-communication system that combines:

- Cryptography (confidentiality + authenticity)
- Error-correction (bounded noise recovery)
- Hybrid steganography (LSB + DCT embedding)
- Deterministic orchestration (same input context, same logical decisions)
- Analysis tooling (similarity and steganalysis metrics + visualizations)

It is designed around three hard properties:

1. **Security**: attacker should not learn message content and tampering should be detected.
2. **Reliability**: message should survive moderate channel corruption.
3. **Determinism and explicit failure**: no silent corruption, no guesswork recovery.

---

## 2) High-Level Architecture

The system has four operational domains:

1. **Sender pipeline**
   - validates input
   - encrypts plaintext
   - wraps key
   - adds ECC
   - embeds payload into image
2. **Receiver pipeline**
   - extracts payload from image
   - repairs bitstream via ECC
   - unwraps key
   - verifies and decrypts
3. **Similarity analysis**
   - MSE, PSNR, SSIM + deviation statistics
4. **Steganalysis**
   - histogram comparison
   - chi-square pair attack metric
   - entropy deltas
   - chart-based diagnostic view

The analysis section is operationally independent from sender/receiver; it reads original and stego images and computes metrics without changing message flow.

---

## 3) Security and Reliability Layers (Why Multiple Layers)

### Why not only cryptography?

Cryptography protects message meaning but not transport fragility. If embedded bits get corrupted by noise, decryption may fail.

### Why not only steganography?

Steganography hides data location but does not guarantee cryptographic secrecy or authenticity.

### Why not only ECC?

ECC repairs bounded random corruption but cannot guarantee confidentiality or authenticity.

### Why the layered stack?

The stack gives defense in depth:

- AES-GCM protects confidentiality and integrity.
- RSA-OAEP protects symmetric key transport.
- Reed-Solomon repairs bounded symbol damage.
- Repetition coding boosts resilience of critical embedded bits.
- LSB + DCT split balances capacity and robustness.

---

## 4) Sender Data Flow (Detailed)

## 4.1 Inputs

Sender supplies:

- cover image (PNG, RGB, uint8)
- plaintext message
- user key (fixed-length text key)
- deterministic seed

Validation rejects anything outside constraints (bad format, wrong key length, non-integer seed, etc.).

## 4.2 Symmetric Key Derivation

User key is hashed with SHA-256 to produce a 256-bit AES key.

Reason:

- fixed key length for AES-256
- deterministic mapping
- avoids weak ad-hoc key expansion

## 4.3 Authenticated Encryption

Plaintext is encrypted with AES-256-GCM:

- random nonce (12 bytes)
- ciphertext
- authentication tag (16 bytes)

Why GCM:

- encryption + authentication in one primitive
- integrity check integrated with decryption
- highly standardized and production-grade

## 4.4 Asymmetric Key Wrapping

The AES key is wrapped using RSA-4096 with OAEP (SHA-256).

Why:

- receiver can recover AES key using private key only
- OAEP gives semantic security for RSA encryption under standard assumptions
- 4096-bit key gives conservative security margin

## 4.5 Crypto Payload Layout

Binary payload before ECC:

`[ wrapped_key | nonce | ciphertext | tag ]`

This is a strict serialized format with fixed-size and variable-size regions:

- wrapped key size determined by RSA modulus size
- nonce fixed (12B)
- tag fixed (16B)
- ciphertext length depends on message size

## 4.6 ECC Encoding

Reed-Solomon parity symbols:

- `nsym = int(payload_size * redundancy_ratio)` with floor behavior
- enforced lower bound so parity is never zero

Then encode:

- `RSCodec(nsym).encode(data)`

Why Reed-Solomon:

- symbol-level correction, robust to random/burst-like corruption
- deterministic decode behavior with explicit failure exceptions

## 4.7 Header Construction

Fixed metadata header (64 bits):

- version (8)
- payload length in bytes (32)
- RS parity count (16)
- reserved field (8)

Why header exists:

- receiver needs exact bit length and ECC parameters before extraction/decode
- version field supports protocol evolution
- reserved field allows future extension and sanity checking

## 4.8 Entropy-Driven Block Classification

Image is partitioned in 8x8 blocks; incomplete edge blocks are ignored.

For each block and global image:

1. histogram with 256 bins
2. probabilities from counts
3. Shannon entropy:
   - `H = -sum(p_i * log2(p_i))` over non-zero probabilities

### Floating-point handling strategy

Entropy is converted to integer scale:

- `H_int = int(H * 1_000_000)`

All threshold comparisons use integer domain.

Reason:

- avoids platform drift in float boundary comparisons
- deterministic gating for DCT vs LSB vs discard

Global thresholds:

- `T_high = int(global_entropy * 0.9)`
- `T_low  = int(global_entropy * 0.5)`

Block routing:

- if local entropy > `T_high` -> transform-domain candidate
- else if local entropy > `T_low` -> LSB-domain candidate
- else -> discarded

## 4.9 Deterministic Scheduling

Carrier block lists are shuffled using seeded PRNG.

Why:

- pseudo-random placement avoids naive linear artifacts
- same seed reproduces same order at extraction
- deterministic reproducibility from same inputs

## 4.10 Capacity Check

Before embedding:

- compute total required bits
- compute available carrier bits
- fail if required > available

This prevents partial embedding and non-recoverable outputs.

## 4.11 Embedded Bitstream Protection

Two robustness mechanisms are used before writing payload bits:

1. **Payload repetition coding**
   - each logical bit is repeated fixed number of times
   - receiver applies majority vote
2. **Header repetition coding**
   - stronger repetition for metadata due to criticality

Why:

- complements Reed-Solomon by reducing raw extraction bit error
- especially important for header integrity under noisy channels

## 4.12 Embedding Process

### Header embedding

- embedded first at fixed pixel-channel positions
- corresponding regions are protected from payload overwrite

### LSB embedding path

- one least significant bit replacement per channel value
- sequential write in selected blocks

### DCT embedding path

For selected blocks:

1. apply DCT to block
2. choose mid-frequency coefficient coordinates
3. quantize coefficient by fixed step `Q`
4. encode target bit in parity of quantized value
5. inverse DCT
6. clip to `[0, 255]` and cast to uint8

Why mid frequencies:

- less visible than low frequencies
- more stable than extreme high frequencies

Why clipping and uint8 re-cast:

- guarantees valid image value range
- avoids overflow/underflow artifacts

## 4.13 Sender Outputs

- stego PNG
- receiver private key (for key unwrap/decryption stage)

---

## 5) Receiver Data Flow (Detailed)

## 5.1 Inputs

- stego PNG
- private key
- seed

Validation mirrors sender-side format constraints.

## 5.2 Header Recovery

1. read fixed header carrier positions
2. majority-decode repeated bits
3. parse fields (version, length, parity, reserved)
4. validate each field

Failure at this stage aborts entire pipeline.

## 5.3 Carrier Reconstruction

Receiver repeats sender’s deterministic image analysis:

- same 8x8 partitioning
- same entropy formula and integer scaling
- same threshold logic
- same seeded shuffle rules

Result: same extraction order.

## 5.4 Payload Bit Extraction

- extract repeated-protection stream from carriers
- majority-decode to logical bitstream
- pack bits into bytes using deterministic 8-bit grouping

## 5.5 ECC Decoding

- run Reed-Solomon decode with header-provided parity count
- if decode fails, stop immediately

No partial plaintext attempt is allowed.

## 5.6 Crypto Unpack and Key Recovery

Recovered bytes are parsed into:

- wrapped key
- nonce
- ciphertext
- GCM tag

Then:

- RSA-OAEP decrypt of wrapped key using private key
- if unwrap fails, abort

## 5.7 Authenticated Decryption

AES-GCM decrypt-and-verify is performed.

If tag is invalid:

- message is considered tampered/corrupt
- system aborts
- no plaintext is returned

This is crucial: no unauthenticated decryption output is ever accepted.

---

## 6) Similarity Analysis Blueprint

This section evaluates visual/statistical distortion between original and stego images.

## 6.1 MSE (Mean Squared Error)

Formula:

- average squared intensity difference over all compared values

Interpretation:

- lower is better
- zero means perfect equality

## 6.2 PSNR (Peak Signal-to-Noise Ratio)

Formula:

- logarithmic ratio of peak intensity power to MSE

Interpretation:

- higher is better
- tends to infinity when MSE is zero

## 6.3 SSIM (Structural Similarity Index)

Measures luminance, contrast, and structure similarity in local windows.

Interpretation:

- range near `[-1, 1]` in generalized form
- practical image comparisons usually near `[0, 1]`
- closer to 1 means structurally more similar

## 6.4 Deviation Counters

Also computed:

- count of changed pixel-channel values
- total compared values
- percentage deviation

Why useful:

- gives concrete embedding footprint magnitude beyond abstract quality scores

---

## 7) Steganalysis Blueprint

This section checks statistical traces that steganography may leave.

## 7.1 Histogram Analysis

Compute grayscale histogram (0..255 bins) for original and stego.

Outputs:

- original histogram
- stego histogram
- absolute bin-wise difference
- L1 histogram distance
- max single-bin shift

Why:

- stego methods (especially LSB patterns) can reshape distribution subtly

## 7.2 Entropy Difference

Compute Shannon entropy from histogram probabilities for both images.

Output:

- original entropy
- stego entropy
- difference

Interpretation:

- very large shifts may indicate stronger distribution perturbation

## 7.3 Chi-Square Pair Metric

Pair adjacent bins `(2k, 2k+1)`:

- expected count is pair average
- score sums squared deviation normalized by expectation

Why:

- classical LSB-oriented steganalysis heuristic
- detects pair equalization tendencies

## 7.4 Visualization

Research-grade frontend graphs include:

- line overlay: original vs stego histogram
- bar plot: absolute histogram deviations

This makes metric interpretation immediate rather than purely numeric.

---

## 8) Encoding, Bit Packing, and Padding Semantics

## 8.1 Bit Ordering

Byte-to-bit conversion uses MSB-first order (bit 7 to bit 0).

Reason:

- deterministic portable reconstruction
- avoids endian ambiguity in bitstream serialization

## 8.2 Bit-to-Byte Reconstruction

Bit groups of 8 are folded back into bytes via left-shift accumulation.

Validation:

- bit count must be multiple of 8, otherwise fail

## 8.3 Header Field Packing

Integer fields are packed into fixed widths:

- version 8 bits
- payload length 32 bits
- parity 16 bits
- reserved 8 bits

Any value exceeding its width causes validation failure.

## 8.4 Padding Discussion

No custom plaintext padding is introduced in this system layer because:

- AES-GCM is stream-like and does not require block padding for arbitrary message lengths.

Where “padding-like overhead” appears:

- RSA-OAEP internal padding (handled by cryptographic library)
- ECC parity expansion
- bit repetition expansion

These are intentional redundancy/protection schemes, not plaintext alignment padding.

---

## 9) Determinism and Numeric Stability

Determinism is enforced by:

- fixed formulas
- integer entropy comparisons
- explicit seeded shuffling
- strict bit ordering rules
- fixed header schema

Potential non-deterministic sources and mitigations:

- floating-point threshold edge behavior -> mitigated by integer scaling
- random block order -> controlled through seed
- hidden implicit coercions -> explicit dtype and range checks

---

## 10) Failure Model and Safety Rules

The pipeline is fail-closed. It aborts on:

- invalid file/mode/dtype
- invalid key or seed
- header mismatch/invalid fields
- capacity overflow before embed
- RS decode failure
- RSA unwrap failure
- GCM authentication failure

No stage returns “best effort plaintext.”
No silent fallback decoding.
No auto-correction outside defined coding/auth schemes.

---

## 11) Why These Algorithm Choices Are Coherent

### AES-256-GCM

- modern AEAD
- provides confidentiality and integrity together
- avoids MAC-misuse pitfalls of separate constructions

### RSA-4096 OAEP (SHA-256)

- standardized secure key encapsulation pattern
- OAEP protects raw RSA encryption from deterministic weaknesses

### Reed-Solomon

- excellent for symbol corruption channels
- deterministic decode success/fail behavior

### LSB + DCT Hybrid

- LSB gives capacity and simplicity
- DCT gives frequency-domain embedding resilience
- entropy-based routing chooses suitable embedding context

### Integer entropy scaling

- reproducible comparison gates
- robust against tiny float differences at threshold boundaries

### Repetition coding for embedded stream

- simple, deterministic, effective against random flips
- protects especially critical metadata and bitstream transport

---

## 12) Frontend and UX Blueprint

The UI contains three independent operational sections:

1. Sender
2. Receiver
3. Analysis (similarity + steganalysis)

UX principles:

- clear progress indicators during long-running requests
- explicit success/error messages
- hover/active feedback on controls
- mathematically formatted formula cards
- colorful charts with readable legends/scales

No-reload interactions are implemented through asynchronous requests.

---

## 13) Practical Interpretation Guide

When evaluating a run:

- **High PSNR + high SSIM + low MSE** -> good visual preservation
- **Small entropy/chi-square/hist deltas** -> lower statistical disturbance
- **Successful extraction under moderate noise** -> reliability validated
- **Authentication failures on tampered data** -> security behaving correctly

---

## 14) Constraints and Trade-Offs

- More redundancy improves recovery but reduces net payload capacity.
- Stronger cryptographic wrappers add overhead and runtime.
- DCT operations improve robustness but increase complexity.
- Strict fail-closed behavior improves security but may reduce permissive recovery in borderline corruption scenarios.

These are intentional design trade-offs aligned with high-assurance goals.

---

## 15) Extension Directions

Potential future enhancements:

- adaptive ECC/repetition based on measured channel quality
- advanced steganalysis suite (RS analysis, SPA, machine-learning detectors)
- richer report export (PDF with plots and formulas)
- batch benchmarking across image datasets with reproducible experiment seeds

---

## 16) Quick End-to-End Summary

Sender:

1. validate
2. derive key
3. AEAD encrypt
4. RSA wrap key
5. ECC encode
6. build header
7. entropy classify
8. capacity check
9. embed header + payload (LSB/DCT)
10. output stego + private key

Receiver:

1. validate
2. extract and validate header
3. reconstruct carrier order
4. extract and decode bitstream
5. ECC repair
6. unwrap key
7. verify + decrypt
8. return plaintext or explicit failure

Analysis:

1. compute similarity metrics
2. compute steganalysis metrics
3. display values, deltas, formulas, and charts

---

This blueprint is intended to be exhaustive and implementation-aligned, while still readable as a system design artifact for reports, reviews, and future extensions.
