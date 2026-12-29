# ADR-0001: Ed25519-signed manifests

- Status: Accepted, for v1 devices. [ADR-0004](0004-offline-root-of-trust.md) covers v2
- Date: 2026-12-01

## Context
Devices must verify authenticity and integrity of firmware with limited resources.

## Decision
Sign a small canonical JSON manifest (product, version, SHA-256, size, compatibility) with
Ed25519. Devices verify the signature, then hash the image.

## Alternatives
RSA-2048/3072 (larger keys and signatures, slower on MCUs), ECDSA P-256 (needs a good
random nonce per signature; deterministic variants exist), signing the whole image
(forces streaming verification of the full binary before parsing metadata).

## Consequences
32-byte public key, 64-byte signatures, fast verification, widely available in embedded
crypto libraries (Monocypher, TweetNaCl, mbedTLS 3.x, wolfSSL).
