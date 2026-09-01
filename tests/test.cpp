// OliveFS -- correctness tests.
//
// Two things are checked here. First, the two primitives are verified against
// published test vectors, because a self-contained implementation is only
// trustworthy if it reproduces known answers. Second, the file system is
// exercised against a reference model held in ordinary STL containers: every
// operation is issued to OliveFS and to the model, and the two are required to
// agree after each step.
//
// The tree is small (L = 9, i.e. 256 leaves) because the point is correctness,
// not scale; bench.cpp measures cost.

#include "../src/crypto.h"
#include "../src/olivefs.h"

#include <iostream>
#include <map>
#include <random>
#include <string>

namespace {

int g_failures = 0;

void check(bool cond, const std::string& what, int line) {
    if (cond) return;
    std::cout << "  FAIL (line " << line << "): " << what << "\n";
    ++g_failures;
}

#define CHECK(cond) check((cond), #cond, __LINE__)

std::string toHex(const olivefs::Bytes& b) {
    static const char* digits = "0123456789abcdef";
    std::string s;
    for (unsigned char c : b) {
        s.push_back(digits[c >> 4]);
        s.push_back(digits[c & 0xf]);
    }
    return s;
}

// ---------------------------------------------------------------------------
// Primitive test vectors
// ---------------------------------------------------------------------------

void testAesVector() {
    std::cout << "[1] AES-128 against the FIPS 197 vector\n";
    // FIPS 197 Appendix C.1:
    //   key        000102030405060708090a0b0c0d0e0f
    //   plaintext  00112233445566778899aabbccddeeff
    //   ciphertext 69c4e0d86a7b0430d8cdb78070b4c55a
    unsigned char key[16];
    for (int i = 0; i < 16; ++i) key[i] = static_cast<unsigned char>(i);
    unsigned char in[16];
    for (int i = 0; i < 16; ++i) in[i] = static_cast<unsigned char>(i * 0x11);
    unsigned char out[16];
    olivefs::aes128EncryptBlock(key, in, out);

    olivefs::Bytes got(out, out + 16);
    CHECK(toHex(got) == "69c4e0d86a7b0430d8cdb78070b4c55a");
    std::cout << "    ciphertext = " << toHex(got) << "\n";

    // CTR must be an involution: encrypting twice returns the plaintext.
    unsigned char nonce[olivefs::kNonceSize];
    for (int i = 0; i < olivefs::kNonceSize; ++i)
        nonce[i] = static_cast<unsigned char>(i);
    olivefs::Bytes msg(200);
    for (std::size_t i = 0; i < msg.size(); ++i) msg[i] = static_cast<unsigned char>(i);
    olivefs::Bytes cipher(msg.size()), back(msg.size());
    olivefs::aes128Ctr(key, nonce, msg.data(), cipher.data(), msg.size());
    olivefs::aes128Ctr(key, nonce, cipher.data(), back.data(), cipher.size());
    CHECK(back == msg);
    // And the ciphertext must not resemble the plaintext.
    CHECK(cipher != msg);
}

void testBlake2bVector() {
    std::cout << "[2] BLAKE2b against the RFC 7693 vector\n";
    // BLAKE2b-512("abc") from the RFC's appendix.
    std::string abc = "abc";
    auto digest = olivefs::blake2b(
        reinterpret_cast<const unsigned char*>(abc.data()), abc.size());
    const std::string expected =
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
        "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923";
    CHECK(toHex(digest) == expected);
    std::cout << "    blake2b(\"abc\") = " << toHex(digest).substr(0, 32) << "...\n";

    // Keyed hashing must differ from unkeyed, and be deterministic.
    olivefs::Key k{};
    for (std::size_t i = 0; i < k.size(); ++i) k[i] = static_cast<unsigned char>(i);
    auto keyed = olivefs::blake2b(
        reinterpret_cast<const unsigned char*>(abc.data()), abc.size(), k.data(),
        k.size());
    auto keyed_again = olivefs::blake2b(
        reinterpret_cast<const unsigned char*>(abc.data()), abc.size(), k.data(),
        k.size());
    CHECK(keyed != digest);
    CHECK(keyed == keyed_again);
}

// ---------------------------------------------------------------------------
// File system behaviour
// ---------------------------------------------------------------------------

void testRoundTrip() {
    std::cout << "[3] put / get round trip\n";
    olivefs::OramTree tree(9);
    olivefs::Key key = olivefs::randomKey();
    olivefs::Client client(tree, key);

    olivefs::Bytes payload(olivefs::kBlockSize, 0);
    const std::string text = "the quick brown fox";
    std::copy(text.begin(), text.end(), payload.begin());

    CHECK(client.put("a", payload));
    auto got = client.get("a");
    CHECK(got.has_value());
    if (got) CHECK(*got == payload);

    // Overwrite.
    olivefs::Bytes payload2 = payload;
    payload2[0] = 'T';
    CHECK(client.put("a", payload2));
    auto got2 = client.get("a");
    CHECK(got2.has_value() && *got2 == payload2);

    // A name that was never written reads back as absent.
    CHECK(!client.get("zzz").has_value());
}

void testDeleteAndRevive() {
    std::cout << "[4] delete, revive, and counter continuation\n";
    olivefs::OramTree tree(9);
    olivefs::Key key = olivefs::randomKey();
    olivefs::Client client(tree, key);

    olivefs::Bytes payload(olivefs::kBlockSize, 0);
    payload[0] = 'x';

    CHECK(client.put("f", payload));
    CHECK(client.ls().size() == 1);
    CHECK(client.del("f"));
    CHECK(client.ls().empty());
    CHECK(!client.get("f").has_value());

    // Re-creating the same name must succeed and must serve the new content.
    olivefs::Bytes payload2(olivefs::kBlockSize, 0);
    payload2[0] = 'y';
    CHECK(client.put("f", payload2));
    auto got = client.get("f");
    CHECK(got.has_value() && *got == payload2);
}

void testDirectories() {
    std::cout << "[5] mkdir / cd / ls and navigation cost\n";
    olivefs::OramTree tree(9);
    olivefs::Key key = olivefs::randomKey();
    olivefs::Client client(tree, key);

    olivefs::Bytes payload(olivefs::kBlockSize, 0);
    payload[0] = 'd';

    CHECK(client.mkdir("sub"));
    CHECK(client.cd("sub"));
    CHECK(client.cwd() == "/sub");
    CHECK(client.put("in", payload));

    auto listing = client.ls();
    CHECK(listing.size() == 1 && listing[0] == "in");

    // Back to the root: the root block is cached, so this costs no round trip.
    std::uint64_t before = tree.roundTrips();
    client.cdRoot();
    CHECK(tree.roundTrips() == before);
    CHECK(client.cwd() == "/");

    // Re-entering reads the directory block again: exactly one round trip.
    before = tree.roundTrips();
    CHECK(client.cd("sub"));
    CHECK(tree.roundTrips() == before + 1);
    auto again = client.get("in");
    CHECK(again.has_value() && *again == payload);

    // cdPath from the root to depth 2 costs two round trips.
    client.cdRoot();
    CHECK(client.mkdir("s2"));
    client.cdRoot();
    CHECK(client.cd("s2"));
    CHECK(client.mkdir("s3"));
    client.cdRoot();
    before = tree.roundTrips();
    CHECK(client.cdPath("/s2/s3"));
    CHECK(tree.roundTrips() == before + 2);
    CHECK(client.cwd() == "/s2/s3");
}

// A reference model: path -> content, so that OliveFS can be checked against
// something that has nothing to do with ORAM.
void testRandomWorkload() {
    std::cout << "[6] randomised workload against a reference model\n";
    olivefs::OramTree tree(11);  // 1024 leaves
    olivefs::Key key = olivefs::randomKey();
    olivefs::Client client(tree, key);

    std::map<std::string, olivefs::Bytes> model;
    std::mt19937 rng(20260822);

    const int kRounds = 400;
    for (int round = 0; round < kRounds; ++round) {
        // Work in the root directory for simplicity; names are short because
        // the 32-bit alias holds about four characters (Section 3.2).
        int op = static_cast<int>(rng() % 100);
        std::string name = "f" + std::to_string(rng() % 48);

        if (op < 55) {  // put
            olivefs::Bytes payload(olivefs::kBlockSize, 0);
            for (std::size_t i = 0; i < 16; ++i)
                payload[i] = static_cast<unsigned char>(rng() & 0xff);
            payload[16] = static_cast<unsigned char>(round & 0xff);
            if (!client.put(name, payload)) continue;
            model[name] = payload;
        } else if (op < 85) {  // get
            auto got = client.get(name);
            auto it = model.find(name);
            if (it == model.end()) {
                CHECK(!got.has_value());
            } else {
                CHECK(got.has_value());
                if (got) CHECK(*got == it->second);
            }
        } else {  // delete
            if (client.del(name)) model.erase(name);
        }
    }

    // Final sweep: every live name must still read back correctly.
    for (const auto& [name, expected] : model) {
        auto got = client.get(name);
        CHECK(got.has_value());
        if (got) CHECK(*got == expected);
    }
    std::cout << "    " << model.size() << " live files verified; "
              << client.accesses() << " accesses, peak stash "
              << client.maxStashSeen() << "\n";
}

void testStaysWithinBound() {
    std::cout << "[7] stash stays well inside the O(lambda) bound\n";
    olivefs::OramTree tree(11);
    olivefs::Key key = olivefs::randomKey();
    olivefs::Client client(tree, key);

    olivefs::Bytes payload(olivefs::kBlockSize, 0);
    for (int i = 0; i < 40; ++i) client.put("f" + std::to_string(i), payload);
    for (int round = 0; round < 3000; ++round) {
        std::string name = "f" + std::to_string(round % 40);
        client.get(name);
    }
    std::cout << "    peak stash = " << client.maxStashSeen()
              << ", mean = " << client.meanStash()
              << " (bound = " << olivefs::kStashCapacity << ")\n";
    CHECK(client.maxStashSeen() < olivefs::kStashCapacity);
}

void testSingleRoundTrip() {
    std::cout << "[8] every file operation is one round trip\n";
    olivefs::OramTree tree(9);
    olivefs::Key key = olivefs::randomKey();
    olivefs::Client client(tree, key);

    olivefs::Bytes payload(olivefs::kBlockSize, 0);
    CHECK(client.put("a", payload));

    // Each access is one path read and one path write, which the server counts
    // as a single round trip.
    std::uint64_t before = tree.roundTrips();
    client.get("a");
    CHECK(tree.roundTrips() == before + 1);
    before = tree.roundTrips();
    client.put("a", payload);
    CHECK(tree.roundTrips() == before + 1);
    before = tree.roundTrips();
    client.del("a");
    CHECK(tree.roundTrips() == before + 1);
}

}  // namespace

int main() {
    // Unbuffered, so that a crash still shows how far the run got.
    std::cout << std::unitbuf;
    std::cout << "OliveFS correctness tests\n";
    std::cout << "=========================\n\n";

    testAesVector();
    testBlake2bVector();
    testRoundTrip();
    testDeleteAndRevive();
    testDirectories();
    testRandomWorkload();
    testStaysWithinBound();
    testSingleRoundTrip();

    std::cout << "\n";
    if (g_failures == 0) {
        std::cout << "All checks passed.\n";
        return 0;
    }
    std::cout << g_failures << " check(s) FAILED.\n";
    return 1;
}
