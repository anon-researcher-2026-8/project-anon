// Vault -- correctness tests.
//
// Two things are checked here. First, the two primitives are verified against
// published test vectors, because a self-contained implementation is only
// trustworthy if it reproduces known answers. Second, the file system is
// exercised against a reference model held in ordinary STL containers: every
// operation is issued to Vault and to the model, and the two are required to
// agree after each step.
//
// The tree is small (L = 9, i.e. 256 leaves) because the point is correctness,
// not scale; bench.cpp measures cost. A recording tree additionally logs the
// leaf of every path read and write, so the tests assert the two properties the
// construction rests on: one access reads and writes a single path, and a
// revived name never reuses the leaf identifier its deletion was served from.

#include "../src/crypto.h"
#include "../src/vault.h"

#include <cstdio>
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

// Records the path of every access, for the protocol-shape assertions.
struct RecordingTree : vault::OramTree {
    using OramTree::OramTree;
    std::vector<vault::Leaf> reads;
    std::vector<vault::Leaf> writes;

    std::vector<vault::Slot> readPath(vault::Leaf leaf) override {
        reads.push_back(leaf);
        return OramTree::readPath(leaf);
    }
    void writePath(vault::Leaf leaf, const std::vector<vault::Slot>& slots) override {
        writes.push_back(leaf);
        OramTree::writePath(leaf, slots);
    }
};

std::string toHex(const vault::Bytes& b) {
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
    vault::aes128EncryptBlock(key, in, out);

    vault::Bytes got(out, out + 16);
    CHECK(toHex(got) == "69c4e0d86a7b0430d8cdb78070b4c55a");
    std::cout << "    ciphertext = " << toHex(got) << "\n";

    // CTR must be an involution: encrypting twice returns the plaintext.
    unsigned char nonce[vault::kNonceSize];
    for (int i = 0; i < vault::kNonceSize; ++i)
        nonce[i] = static_cast<unsigned char>(i);
    vault::Bytes msg(200);
    for (std::size_t i = 0; i < msg.size(); ++i) msg[i] = static_cast<unsigned char>(i);
    vault::Bytes cipher(msg.size()), back(msg.size());
    vault::aes128Ctr(key, nonce, msg.data(), cipher.data(), msg.size());
    vault::aes128Ctr(key, nonce, cipher.data(), back.data(), cipher.size());
    CHECK(back == msg);
    // And the ciphertext must not resemble the plaintext.
    CHECK(cipher != msg);
}

void testBlake2bVector() {
    std::cout << "[2] BLAKE2b against the RFC 7693 vector\n";
    // BLAKE2b-512("abc") from the RFC's appendix.
    std::string abc = "abc";
    auto digest = vault::blake2b(
        reinterpret_cast<const unsigned char*>(abc.data()), abc.size());
    const std::string expected =
        "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1"
        "7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923";
    CHECK(toHex(digest) == expected);
    std::cout << "    blake2b(\"abc\") = " << toHex(digest).substr(0, 32) << "...\n";

    // Keyed hashing must differ from unkeyed, and be deterministic.
    vault::Key k{};
    for (std::size_t i = 0; i < k.size(); ++i) k[i] = static_cast<unsigned char>(i);
    auto keyed = vault::blake2b(
        reinterpret_cast<const unsigned char*>(abc.data()), abc.size(), k.data(),
        k.size());
    auto keyed_again = vault::blake2b(
        reinterpret_cast<const unsigned char*>(abc.data()), abc.size(), k.data(),
        k.size());
    CHECK(keyed != digest);
    CHECK(keyed == keyed_again);
}

// ---------------------------------------------------------------------------
// File system behaviour
// ---------------------------------------------------------------------------

void testRoundTrip() {
    std::cout << "[3] put / get\n";
    vault::OramTree tree(9);
    vault::Key key = vault::randomKey();
    vault::Client client(tree, key);

    vault::Bytes payload(vault::kBlockSize, 0);
    const std::string text = "the quick brown fox";
    std::copy(text.begin(), text.end(), payload.begin());

    CHECK(client.put("a", payload));
    auto got = client.get("a");
    CHECK(got.has_value());
    if (got) CHECK(*got == payload);

    // Overwrite.
    vault::Bytes payload2 = payload;
    payload2[0] = 'T';
    CHECK(client.put("a", payload2));
    auto got2 = client.get("a");
    CHECK(got2.has_value() && *got2 == payload2);

    // A name that was never written reads back as absent.
    CHECK(!client.get("zzz").has_value());
}

void testDeleteAndRevive() {
    std::cout << "[4] delete, revive, and counter continuation\n";
    RecordingTree tree(9);
    vault::Key key = vault::randomKey();
    vault::Client client(tree, key);

    vault::Bytes payload(vault::kBlockSize, 0);
    payload[0] = 'x';

    CHECK(client.put("f", payload));
    CHECK(client.ls().size() == 1);
    CHECK(client.del("f"));
    CHECK(client.ls().empty());
    CHECK(client.isDeleted("f"));
    CHECK(!client.get("f").has_value());

    // The deletion retained the counter, and was served from hash(K||fname||c).
    auto c_del = client.counterOf("f");
    CHECK(c_del.has_value());
    CHECK(!tree.reads.empty());
    CHECK(tree.reads.back() == client.computeLeaf("/f", *c_del));

    // Re-creating the same name advances the retained counter once before the
    // first access, so the revival is served from c_del + 1 rather than from
    // the deletion's own leaf identifier.
    vault::Bytes payload2(vault::kBlockSize, 0);
    payload2[0] = 'y';
    CHECK(client.put("f", payload2));
    CHECK(tree.reads.back() == client.computeLeaf("/f", *c_del + 1));
    CHECK(tree.reads.back() != tree.reads[tree.reads.size() - 2] ||
          client.computeLeaf("/f", *c_del + 1) != client.computeLeaf("/f", *c_del));
    auto got = client.get("f");
    CHECK(got.has_value() && *got == payload2);
}

void testHighWaterMark() {
    std::cout << "[9] persistent high-water mark and 63-bit counters\n";
    vault::OramTree tree(9);
    vault::Key key = vault::randomKey();
    vault::Client client(tree, key);

    vault::Bytes payload(vault::kBlockSize, 0);
    CHECK(client.highWaterMark() == 0);
    CHECK(client.put("a", payload));
    auto ca = client.counterOf("a");
    CHECK(ca.has_value() && *ca == 2);   // allocated at 1, advanced to 2
    CHECK(client.highWaterMark() == 2);
    CHECK(client.put("b", payload));
    auto cb = client.counterOf("b");
    // Every allocation and every non-delete access moves the mark, so the
    // second name is allocated strictly above everything issued so far.
    CHECK(cb.has_value() && *cb == 4);
    CHECK(client.highWaterMark() == 4);

    // A deletion retains its counter and does not advance the mark.
    CHECK(client.del("a"));
    CHECK(client.counterOf("a") == ca);
    CHECK(client.highWaterMark() == 4);

    // The 63-bit field survives the packed directory encoding without loss,
    // and the deleted flag is independent of the counter bits.
    vault::DirEntry e;
    e.name = vault::encodeName("wide", false);
    const vault::Counter big = (vault::Counter{1} << 62) + 12345;
    e.setCounter(big);
    e.setDeleted(true);
    CHECK(e.counter() == big);
    CHECK(e.isDeleted());
    e.setDeleted(false);
    CHECK(e.counter() == big && !e.isDeleted());

    vault::Block dir;
    dir.dummy = false;
    dir.fname = "/";
    vault::encodeDirectory(dir, {e});
    auto back = vault::decodeDirectory(dir);
    CHECK(back.size() == 1);
    if (back.size() == 1) CHECK(back[0].counter() == big);
    CHECK(vault::kCounterBits == 63);
    CHECK(vault::kEntrySize == 12);
    CHECK(vault::kDirFanout == 85);
    CHECK(vault::kStashCapacity == 128);
    CHECK(vault::kResidentBlocks == 130);
}

void testInitialization() {
    std::cout << "[10] initialization fills every slot with an encrypted dummy\n";
    vault::OramTree tree(9);
    vault::Key key = vault::randomKey();
    vault::Client client(tree, key);
    // After construction no slot may remain in the all-zero "never written"
    // state: the initial server view is already uniform ciphertext.
    std::size_t empty = 0, total = 0;
    for (vault::Leaf leaf = 0; leaf < tree.numLeaves(); leaf += 17) {
        for (const auto& s : tree.readPath(leaf)) {
            ++total;
            if (s.isEmpty()) ++empty;
        }
    }
    std::cout << "    " << total << " slots inspected, " << empty << " empty\n";
    CHECK(total > 0);
    CHECK(empty == 0);
}

void testDirectoryFanout() {
    std::cout << "[11] directory capacity F = 85 and slot recycling\n";
    vault::OramTree tree(11);
    vault::Key key = vault::randomKey();
    vault::Client client(tree, key);

    vault::Bytes payload(vault::kBlockSize, 0);
    // Names are four-character handles: f000 .. f084 are F = 85 live entries.
    for (int i = 0; i < 85; ++i) {
        char name[8];
        std::snprintf(name, sizeof(name), "f%03d", i);
        CHECK(client.put(name, payload));
    }
    CHECK(client.ls().size() == 85);
    // The next entry overflows the single directory block.
    CHECK(!client.put("f085", payload));

    // Deleting one entry frees a slot, and recycling it allocates the new name
    // above the high-water mark rather than reusing the old counter.
    CHECK(client.del("f000"));
    auto mark_before = client.highWaterMark();
    CHECK(client.put("g001", payload));
    auto recycled = client.counterOf("g001");
    CHECK(recycled.has_value());
    CHECK(client.highWaterMark() > mark_before);
    auto again = client.get("g001");
    CHECK(again.has_value() && *again == payload);

    // Deleting a subdirectory is outside the six-command interface. A slot is
    // freed first, since the directory still holds its full F entries.
    CHECK(!client.del("g002"));
    CHECK(client.del("g001"));
    CHECK(client.mkdir("sub"));
    CHECK(!client.del("sub"));
    CHECK(client.ls().size() == 85);
}

void testOnePathPerAccess() {
    std::cout << "[12] one access reads and writes back a single path\n";
    RecordingTree tree(9);
    vault::Key key = vault::randomKey();
    vault::Client client(tree, key);

    vault::Bytes payload(vault::kBlockSize, 0);
    CHECK(client.put("a", payload));
    client.mkdir("d");

    auto checkOne = [&](const char* label, auto&& fn) {
        std::size_t r0 = tree.reads.size(), w0 = tree.writes.size();
        fn();
        CHECK(tree.reads.size() == r0 + 1);
        CHECK(tree.writes.size() == w0 + 1);
        // The write-back goes to the path just read: the new leaf identifier
        // derived during the access selects no path for this access.
        CHECK(tree.reads.back() == tree.writes.back());
        (void)label;
    };
    checkOne("put", [&] { client.put("a", payload); });
    checkOne("get", [&] { client.get("a"); });
    checkOne("delete", [&] { client.del("a"); });
    checkOne("cd", [&] { client.cd("d"); });

    // ls is local and cdRoot is served from the cached root block.
    std::size_t r0 = tree.reads.size();
    client.ls();
    client.cdRoot();
    client.cdRoot();
    CHECK(tree.reads.size() == r0);
}

void testDirectories() {
    std::cout << "[5] mkdir / cd / ls and navigation cost\n";
    vault::OramTree tree(9);
    vault::Key key = vault::randomKey();
    vault::Client client(tree, key);

    vault::Bytes payload(vault::kBlockSize, 0);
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

// A reference model: path -> content, so that Vault can be checked against
// something that has nothing to do with ORAM.
void testRandomWorkload() {
    std::cout << "[6] randomised workload against a reference model\n";
    vault::OramTree tree(11);  // 1024 leaves
    vault::Key key = vault::randomKey();
    vault::Client client(tree, key);

    std::map<std::string, vault::Bytes> model;
    std::mt19937 rng(20260822);

    const int kRounds = 400;
    for (int round = 0; round < kRounds; ++round) {
        // Work in the root directory for simplicity; names are short because
        // the 32-bit alias holds about four characters (Section 3.2).
        int op = static_cast<int>(rng() % 100);
        std::string name = "f" + std::to_string(rng() % 48);

        if (op < 55) {  // put
            vault::Bytes payload(vault::kBlockSize, 0);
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
    vault::OramTree tree(11);
    vault::Key key = vault::randomKey();
    vault::Client client(tree, key);

    vault::Bytes payload(vault::kBlockSize, 0);
    for (int i = 0; i < 40; ++i) client.put("f" + std::to_string(i), payload);
    for (int round = 0; round < 3000; ++round) {
        std::string name = "f" + std::to_string(round % 40);
        client.get(name);
    }
    std::cout << "    peak stash = " << client.maxStashSeen()
              << ", mean = " << client.meanStash()
              << " (bound = " << vault::kStashCapacity << ")\n";
    CHECK(client.maxStashSeen() < vault::kStashCapacity);
}

void testSingleRoundTrip() {
    std::cout << "[8] every command is one ORAM access\n";
    vault::OramTree tree(9);
    vault::Key key = vault::randomKey();
    vault::Client client(tree, key);

    vault::Bytes payload(vault::kBlockSize, 0);
    CHECK(client.put("a", payload));

    // Each access is one path read plus the write-back of that same path.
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
    std::cout << "Vault correctness tests\n";
    std::cout << "=========================\n\n";

    testAesVector();
    testBlake2bVector();
    testRoundTrip();
    testDeleteAndRevive();
    testDirectories();
    testRandomWorkload();
    testStaysWithinBound();
    testSingleRoundTrip();
    testHighWaterMark();
    testInitialization();
    testDirectoryFanout();
    testOnePathPerAccess();

    std::cout << "\n";
    if (g_failures == 0) {
        std::cout << "All checks passed.\n";
        return 0;
    }
    std::cout << g_failures << " check(s) FAILED.\n";
    return 1;
}
