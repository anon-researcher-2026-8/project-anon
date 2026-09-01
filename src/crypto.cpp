// OliveFS -- implementation of the primitives declared in crypto.h.
// See that header for the role each one plays in the construction.

#include "crypto.h"

#include <algorithm>
#include <cstring>
#include <random>

namespace olivefs {
namespace {

// ---------------------------------------------------------------------------
// BLAKE2b internals
// ---------------------------------------------------------------------------

constexpr std::uint64_t kIV[8] = {
    0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL, 0x3c6ef372fe94f82bULL,
    0xa54ff53a5f1d36f1ULL, 0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
    0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL};

constexpr unsigned char kSigma[12][16] = {
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
    {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
    {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
    {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
    {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
    {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
    {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
    {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
    {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
    {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
    {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3}};

inline std::uint64_t rotr64(std::uint64_t x, unsigned n) {
    return (x >> n) | (x << (64 - n));
}

inline std::uint64_t load64(const unsigned char* p) {
    std::uint64_t v = 0;
    for (int i = 7; i >= 0; --i) v = (v << 8) | static_cast<std::uint64_t>(p[i]);
    return v;
}

inline void store64(unsigned char* p, std::uint64_t v) {
    for (int i = 0; i < 8; ++i) p[i] = static_cast<unsigned char>(v >> (8 * i));
}

// The mixing function G, inlined as a macro-free helper for clarity.
#define B2B_G(r, i, a, b, c, d)                                     \
    do {                                                            \
        a = a + b + m[kSigma[r][2 * (i)]];                          \
        d = rotr64(d ^ a, 32);                                      \
        c = c + d;                                                  \
        b = rotr64(b ^ c, 24);                                      \
        a = a + b + m[kSigma[r][2 * (i) + 1]];                      \
        d = rotr64(d ^ a, 16);                                      \
        c = c + d;                                                  \
        b = rotr64(b ^ c, 63);                                      \
    } while (0)

void blake2bCompress(std::uint64_t h[8], const unsigned char block[128],
                     std::uint64_t t, bool final) {
    std::uint64_t m[16];
    for (int i = 0; i < 16; ++i) m[i] = load64(block + 8 * i);

    std::uint64_t v[16];
    for (int i = 0; i < 8; ++i) {
        v[i] = h[i];
        v[i + 8] = kIV[i];
    }
    v[12] ^= t;
    if (final) v[14] ^= ~0ULL;

    for (int r = 0; r < 12; ++r) {
        B2B_G(r, 0, v[0], v[4], v[8], v[12]);
        B2B_G(r, 1, v[1], v[5], v[9], v[13]);
        B2B_G(r, 2, v[2], v[6], v[10], v[14]);
        B2B_G(r, 3, v[3], v[7], v[11], v[15]);
        B2B_G(r, 4, v[0], v[5], v[10], v[15]);
        B2B_G(r, 5, v[1], v[6], v[11], v[12]);
        B2B_G(r, 6, v[2], v[7], v[8], v[13]);
        B2B_G(r, 7, v[3], v[4], v[9], v[14]);
    }

    for (int i = 0; i < 8; ++i) h[i] ^= v[i] ^ v[i + 8];
}
#undef B2B_G

// ---------------------------------------------------------------------------
// AES-128 internals
// ---------------------------------------------------------------------------

constexpr unsigned char kSbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b,
    0xfe, 0xd7, 0xab, 0x76, 0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0,
    0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0, 0xb7, 0xfd, 0x93, 0x26,
    0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2,
    0xeb, 0x27, 0xb2, 0x75, 0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0,
    0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84, 0x53, 0xd1, 0x00, 0xed,
    0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f,
    0x50, 0x3c, 0x9f, 0xa8, 0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5,
    0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2, 0xcd, 0x0c, 0x13, 0xec,
    0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14,
    0xde, 0x5e, 0x0b, 0xdb, 0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c,
    0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79, 0xe7, 0xc8, 0x37, 0x6d,
    0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f,
    0x4b, 0xbd, 0x8b, 0x8a, 0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e,
    0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e, 0xe1, 0xf8, 0x98, 0x11,
    0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f,
    0xb0, 0x54, 0xbb, 0x16};

// Multiplication in GF(2^8) by 2 and 3, used by MixColumns.
inline unsigned char xtime(unsigned char x) {
    return static_cast<unsigned char>((x << 1) ^ ((x >> 7) * 0x1b));
}

void keyExpansion(const unsigned char key[16], unsigned char rk[11][16]) {
    std::memcpy(rk[0], key, 16);
    static constexpr unsigned char kRcon[10] = {0x01, 0x02, 0x04, 0x08, 0x10,
                                                0x20, 0x40, 0x80, 0x1b, 0x36};
    for (int r = 1; r <= 10; ++r) {
        unsigned char t[4];
        // RotWord + SubWord on the last word of the previous round key.
        t[0] = kSbox[rk[r - 1][13]];
        t[1] = kSbox[rk[r - 1][14]];
        t[2] = kSbox[rk[r - 1][15]];
        t[3] = kSbox[rk[r - 1][12]];
        t[0] ^= kRcon[r - 1];
        for (int i = 0; i < 4; ++i) rk[r][i] = rk[r - 1][i] ^ t[i];
        for (int i = 4; i < 16; ++i) rk[r][i] = rk[r - 1][i] ^ rk[r][i - 4];
    }
}

}  // namespace

// ---------------------------------------------------------------------------
// BLAKE2b
// ---------------------------------------------------------------------------

Bytes blake2b(const unsigned char* data, std::size_t len,
              const unsigned char* key, std::size_t key_len,
              std::size_t outlen) {
    if (outlen == 0 || outlen > 64) outlen = 64;
    if (key == nullptr) key_len = 0;

    std::uint64_t h[8];
    // Parameter block: digest length, key length, fanout 1, depth 1.
    std::uint64_t param = 0x01010000ULL |
                          (static_cast<std::uint64_t>(key_len) << 8) |
                          static_cast<std::uint64_t>(outlen);
    for (int i = 0; i < 8; ++i) h[i] = kIV[i];
    h[0] ^= param;

    unsigned char block[128];
    std::size_t block_len = 0;
    std::uint64_t t = 0;

    auto absorb = [&](const unsigned char* p, std::size_t n) {
        while (n > 0) {
            std::size_t take = std::min(n, 128 - block_len);
            std::memcpy(block + block_len, p, take);
            block_len += take;
            p += take;
            n -= take;
            if (block_len == 128) {
                t += 128;
                blake2bCompress(h, block, t, false);
                block_len = 0;
            }
        }
    };

    // A keyed hash absorbs the key, zero-padded to a full block, first.
    if (key_len > 0) {
        std::memset(block, 0, 128);
        std::memcpy(block, key, std::min<std::size_t>(key_len, 128));
        block_len = 128;
        t += 128;
        blake2bCompress(h, block, t, false);
        block_len = 0;
    }

    absorb(data, len);

    // Pad the remainder and compress with the finalisation flag set.
    std::memset(block + block_len, 0, 128 - block_len);
    t += static_cast<std::uint64_t>(block_len);
    blake2bCompress(h, block, t, true);

    Bytes out(64);
    for (int i = 0; i < 8; ++i) store64(out.data() + 8 * i, h[i]);
    out.resize(outlen);
    return out;
}

Bytes blake2b(const Bytes& data, const unsigned char* key, std::size_t key_len,
              std::size_t outlen) {
    return blake2b(data.data(), data.size(), key, key_len, outlen);
}

// ---------------------------------------------------------------------------
// AES-128
// ---------------------------------------------------------------------------

void aes128EncryptBlock(const unsigned char key[16], const unsigned char in[16],
                        unsigned char out[16]) {
    unsigned char rk[11][16];
    keyExpansion(key, rk);

    unsigned char s[16];
    for (int i = 0; i < 16; ++i) s[i] = in[i] ^ rk[0][i];

    for (int round = 1; round <= 10; ++round) {
        // SubBytes
        for (int i = 0; i < 16; ++i) s[i] = kSbox[s[i]];
        // ShiftRows (state is column-major: s[r + 4c] is row r, column c)
        {
            unsigned char t[16];
            for (int r = 0; r < 4; ++r)
                for (int c = 0; c < 4; ++c) t[r + 4 * c] = s[r + 4 * ((c + r) % 4)];
            std::memcpy(s, t, 16);
        }
        // MixColumns, omitted in the final round
        if (round != 10) {
            unsigned char t[16];
            for (int c = 0; c < 4; ++c) {
                unsigned char* a = s + 4 * c;
                t[4 * c + 0] = static_cast<unsigned char>(
                    xtime(a[0]) ^ (xtime(a[1]) ^ a[1]) ^ a[2] ^ a[3]);
                t[4 * c + 1] = static_cast<unsigned char>(
                    a[0] ^ xtime(a[1]) ^ (xtime(a[2]) ^ a[2]) ^ a[3]);
                t[4 * c + 2] = static_cast<unsigned char>(
                    a[0] ^ a[1] ^ xtime(a[2]) ^ (xtime(a[3]) ^ a[3]));
                t[4 * c + 3] = static_cast<unsigned char>(
                    (xtime(a[0]) ^ a[0]) ^ a[1] ^ a[2] ^ xtime(a[3]));
            }
            std::memcpy(s, t, 16);
        }
        // AddRoundKey
        for (int i = 0; i < 16; ++i) s[i] ^= rk[round][i];
    }
    std::memcpy(out, s, 16);
}

void aes128Ctr(const unsigned char key[16],
               const unsigned char nonce[kNonceSize], const unsigned char* in,
               unsigned char* out, std::size_t len) {
    // Counter block = nonce[0..11] || 32-bit big-endian counter.
    unsigned char ctr[16];
    std::memcpy(ctr, nonce, 12);
    std::uint32_t counter = 0;

    std::size_t offset = 0;
    while (offset < len) {
        ctr[12] = static_cast<unsigned char>(counter >> 24);
        ctr[13] = static_cast<unsigned char>(counter >> 16);
        ctr[14] = static_cast<unsigned char>(counter >> 8);
        ctr[15] = static_cast<unsigned char>(counter);

        unsigned char keystream[16];
        aes128EncryptBlock(key, ctr, keystream);

        std::size_t n = std::min<std::size_t>(16, len - offset);
        for (std::size_t i = 0; i < n; ++i)
            out[offset + i] = static_cast<unsigned char>(in[offset + i] ^ keystream[i]);

        offset += n;
        ++counter;
    }
}

// ---------------------------------------------------------------------------
// Randomness
// ---------------------------------------------------------------------------

void randomBytes(unsigned char* out, std::size_t n) {
    static std::mt19937_64 rng{std::random_device{}()};
    std::uniform_int_distribution<int> dist(0, 255);
    for (std::size_t i = 0; i < n; ++i)
        out[i] = static_cast<unsigned char>(dist(rng));
}

Key randomKey() {
    Key k{};
    randomBytes(k.data(), k.size());
    return k;
}

std::array<unsigned char, kNonceSize> randomNonce() {
    std::array<unsigned char, kNonceSize> n{};
    randomBytes(n.data(), n.size());
    return n;
}

}  // namespace olivefs
