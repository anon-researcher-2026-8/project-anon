// OliveFS -- cryptographic primitives, implemented against the standard
// library only (no OpenSSL, no Crypto++).
//
// Two primitives are needed, matching Section 2.2 of the paper:
//
//   * BLAKE2b, instantiating the random oracle used for deterministic leaf
//     computation   leaf = hash(K || fname || c).
//   * AES-128 in counter mode, encrypting each bucket slot under a nonce that
//     is freshly drawn on every write-back.
//
// Both are self-contained: BLAKE2b follows RFC 7693, AES-128 follows FIPS 197.
// Randomness comes from std::random_device seeded through the standard
// <random> facilities.

#pragma once

#include "params.h"

namespace olivefs {

// ---------------------------------------------------------------------------
// BLAKE2b (RFC 7693)
// ---------------------------------------------------------------------------

// Computes BLAKE2b over `len` bytes of `data`.
//
// `key` is an optional secret prepended to every query (the paper's K); when
// null, an unkeyed digest is produced. Output length is `outlen` bytes, at
// most 64.
Bytes blake2b(const unsigned char* data, std::size_t len,
              const unsigned char* key = nullptr, std::size_t key_len = 0,
              std::size_t outlen = 64);

// Convenience overload for contiguous byte ranges.
Bytes blake2b(const Bytes& data, const unsigned char* key = nullptr,
              std::size_t key_len = 0, std::size_t outlen = 64);

// ---------------------------------------------------------------------------
// AES-128 (FIPS 197) and counter mode
// ---------------------------------------------------------------------------

// Encrypts one 16-byte block under a 128-bit key.
void aes128EncryptBlock(const unsigned char key[16],
                        const unsigned char in[16],
                        unsigned char out[16]);

// AES-128-CTR. The counter block is nonce[0..11] || counter (4 bytes,
// big-endian), so a single freshly drawn nonce covers 2^32 blocks -- far more
// than a slot needs. Because CTR is a stream mode, the same call encrypts and
// decrypts, and the ciphertext is exactly as long as the input.
void aes128Ctr(const unsigned char key[16], const unsigned char nonce[kNonceSize],
               const unsigned char* in, unsigned char* out, std::size_t len);

// ---------------------------------------------------------------------------
// Randomness
// ---------------------------------------------------------------------------

// Fills `n` bytes from a random_device-seeded generator. Used for the secret
// key, for slot nonces, and for the fresh random value at which an entry's
// access counter starts.
void randomBytes(unsigned char* out, std::size_t n);

// Draws a 256-bit secret key.
Key randomKey();

// Draws a fresh 16-byte slot nonce.
std::array<unsigned char, kNonceSize> randomNonce();

}  // namespace olivefs
