// OliveFS -- client implementation: Algorithm 1 (one round-trip access), the
// Path ORAM eviction rule adopted unchanged, and the six commands.
//
// Notation follows the paper. `fname` is a block's absolute path and doubles as
// its server-side key; `name` is the short alias that indexes the entry inside
// the cached working-directory metadata block.

#include "olivefs.h"

#include "crypto.h"

#include <algorithm>
#include <cstring>

namespace olivefs {
namespace {

constexpr std::size_t kLeafFieldOffset = kKeySize + kBlockSize;

Bytes serializeBlock(const Block& b) {
    Bytes plain(kSlotPlaintextSize, 0);
    std::size_t n = std::min(b.fname.size(), kKeySize - 1);
    std::memcpy(plain.data(), b.fname.data(), n);
    std::memcpy(plain.data() + kKeySize, b.value.data(), kBlockSize);
    for (int i = 0; i < 8; ++i)
        plain[kLeafFieldOffset + static_cast<std::size_t>(i)] =
            static_cast<unsigned char>((b.leaf >> (8 * i)) & 0xff);
    return plain;
}

Block deserializeBlock(const Bytes& plain) {
    Block b;
    std::size_t len = 0;
    while (len < kKeySize && plain[len] != 0) ++len;
    b.fname.assign(reinterpret_cast<const char*>(plain.data()), len);
    b.dummy = b.fname.empty();
    std::memcpy(b.value.data(), plain.data() + kKeySize, kBlockSize);
    b.leaf = 0;
    for (int i = 7; i >= 0; --i)
        b.leaf = (b.leaf << 8) | plain[kLeafFieldOffset + static_cast<std::size_t>(i)];
    return b;
}

// The leaf field occupies 8 bytes; we read the low 64 bits back as above.
std::uint32_t freshCounter() {
    unsigned char buf[4];
    randomBytes(buf, 4);
    std::uint32_t v = 0;
    for (int i = 0; i < 4; ++i) v |= static_cast<std::uint32_t>(buf[i]) << (8 * i);
    return v & kCounterMask;  // 31 bits, as in Section 3.2
}

// Builds the absolute path of a child of `parent`.
std::string childPath(const std::string& parent, const std::string& name) {
    if (parent == "/") return "/" + name;
    return parent + "/" + name;
}

}  // namespace

// ---------------------------------------------------------------------------
// Directory block helpers
// ---------------------------------------------------------------------------

std::uint32_t encodeName(const std::string& short_name, bool is_directory) {
    std::uint32_t v = is_directory ? kTypeDirectory : kTypeFile;
    // Up to four 7-bit characters, packed above the type flag.
    for (std::size_t i = 0; i < 4 && i < short_name.size(); ++i) {
        unsigned char ch = static_cast<unsigned char>(short_name[i]) & 0x7f;
        v |= static_cast<std::uint32_t>(ch) << (1 + 7 * i);
    }
    return v;
}

std::string decodeName(std::uint32_t name_field) {
    std::string s;
    for (int i = 0; i < 4; ++i) {
        unsigned char ch = static_cast<unsigned char>((name_field >> (1 + 7 * i)) & 0x7f);
        if (ch == 0) break;
        s.push_back(static_cast<char>(ch));
    }
    return s;
}

std::vector<DirEntry> decodeDirectory(const Block& dir) {
    std::vector<DirEntry> out;
    out.reserve(kDirFanout);
    for (std::size_t i = 0; i < kDirFanout; ++i) {
        const unsigned char* p = dir.value.data() + i * kEntrySize;
        DirEntry e;
        e.name = static_cast<std::uint32_t>(p[0]) |
                 (static_cast<std::uint32_t>(p[1]) << 8) |
                 (static_cast<std::uint32_t>(p[2]) << 16) |
                 (static_cast<std::uint32_t>(p[3]) << 24);
        e.count = static_cast<std::uint32_t>(p[4]) |
                  (static_cast<std::uint32_t>(p[5]) << 8) |
                  (static_cast<std::uint32_t>(p[6]) << 16) |
                  (static_cast<std::uint32_t>(p[7]) << 24);
        // An unused slot is all zeros: no name and no counter.
        if (e.name != 0 || e.count != 0) out.push_back(e);
    }
    return out;
}

void encodeDirectory(Block& dir, const std::vector<DirEntry>& entries) {
    dir.value.fill(0);
    for (std::size_t i = 0; i < entries.size() && i < kDirFanout; ++i) {
        unsigned char* p = dir.value.data() + i * kEntrySize;
        const DirEntry& e = entries[i];
        for (int b = 0; b < 4; ++b) {
            p[b] = static_cast<unsigned char>((e.name >> (8 * b)) & 0xff);
            p[4 + b] = static_cast<unsigned char>((e.count >> (8 * b)) & 0xff);
        }
    }
}

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

Client::Client(PathStore& store, const Key& key) : store_(store), key_(key) {
    // The root directory is created at initialization and permanently cached
    // (Section 3.3). It is never uploaded or evicted, so it exists purely as
    // client state -- its counters never need to be recovered from the server.
    root_dir_.dummy = false;
    root_dir_.fname = "/";
    root_dir_.value.fill(0);
    root_dir_.leaf = 0;
    cwd_dir_ = root_dir_;
    cwd_path_ = "/";
}

Leaf Client::computeLeaf(const std::string& fname, std::uint32_t counter) const {
    Bytes msg;
    msg.reserve(key_.size() + fname.size() + 4);
    msg.insert(msg.end(), key_.begin(), key_.end());
    msg.insert(msg.end(), fname.begin(), fname.end());
    for (int i = 0; i < 4; ++i)
        msg.push_back(static_cast<unsigned char>((counter >> (8 * i)) & 0xff));

    Bytes digest = blake2b(msg);
    Leaf leaf = 0;
    for (int i = 0; i < 8; ++i) leaf = (leaf << 8) | digest[static_cast<std::size_t>(i)];
    return leaf % store_.numLeaves();
}

// ---------------------------------------------------------------------------
// Slot encryption
// ---------------------------------------------------------------------------

Slot Client::encryptBlock(const Block& b) const {
    Bytes plain = serializeBlock(b);
    Slot s;
    auto nonce = randomNonce();
    std::memcpy(s.bytes.data(), nonce.data(), kNonceSize);
    // AES-128 key: the first 16 bytes of K. A fresh nonce per write-back is
    // what makes ciphertext replacement statistical rather than computational.
    unsigned char aes_key[16];
    std::memcpy(aes_key, key_.data(), 16);
    aes128Ctr(aes_key, nonce.data(), plain.data(),
              s.bytes.data() + kNonceSize, plain.size());
    return s;
}

bool Client::decryptSlot(const Slot& s, Block& out) const {
    unsigned char aes_key[16];
    std::memcpy(aes_key, key_.data(), 16);
    unsigned char nonce[kNonceSize];
    std::memcpy(nonce, s.bytes.data(), kNonceSize);
    Bytes plain(kSlotPlaintextSize);
    aes128Ctr(aes_key, nonce, s.bytes.data() + kNonceSize, plain.data(),
              plain.size());
    out = deserializeBlock(plain);
    return true;
}

// ---------------------------------------------------------------------------
// Path read and eviction
// ---------------------------------------------------------------------------

void Client::readPathIntoStash(Leaf leaf) {
    auto slots = store_.readPath(leaf);
    for (const Slot& s : slots) {
        if (s.isEmpty()) continue;  // never written by any client
        Block b;
        decryptSlot(s, b);
        if (b.dummy) continue;  // padding, nothing to keep
        stash_.push_back(std::move(b));
    }
}

void Client::evictPath(Leaf accessed_leaf) {
    const std::size_t levels = store_.levels();
    std::vector<Slot> slots(levels * kSlotsPerBucket);
    std::vector<bool> filled(slots.size(), false);

    // Standard Path ORAM eviction, unchanged (Section 4.3): scan the path
    // leaf-to-root, and at each node fill empty slots with stash blocks whose
    // own leaf path passes through that node -- placing each block as deep as
    // the intersection of the two paths allows.
    for (std::size_t level = levels; level-- > 0;) {
        for (auto it = stash_.begin(); it != stash_.end();) {
            // A block may go into any bucket its own leaf path shares with the
            // accessed path, i.e. any level at or above the deepest shared
            // one. Scanning from the leaf upward therefore places each block
            // as deep as it can go.
            std::size_t target = store_.deepestSharedLevel(accessed_leaf, it->leaf);
            if (target < level) {
                ++it;
                continue;
            }
            bool placed = false;
            for (std::size_t s = 0; s < kSlotsPerBucket; ++s) {
                std::size_t idx = level * kSlotsPerBucket + s;
                if (!filled[idx]) {
                    slots[idx] = encryptBlock(*it);
                    filled[idx] = true;
                    placed = true;
                    break;
                }
            }
            if (placed) {
                it = stash_.erase(it);
            } else {
                ++it;  // node full: the block stays for a later access
            }
        }
    }

    // Every slot that received no block is overwritten with a freshly
    // re-encrypted dummy, so the server sees a full path of uniform slots.
    for (std::size_t i = 0; i < slots.size(); ++i) {
        if (filled[i]) continue;
        Block dummy;
        dummy.dummy = true;
        dummy.fname.clear();
        dummy.value.fill(0);
        dummy.leaf = store_.randomLeaf();
        slots[i] = encryptBlock(dummy);
    }

    store_.writePath(accessed_leaf, slots);
}

// ---------------------------------------------------------------------------
// Algorithm 1
// ---------------------------------------------------------------------------

bool Client::access(const std::string& fname, const std::string& short_name,
                    Mode mode, const Bytes* data, Bytes* out, Block* fetched) {
    // Line 1: the counter comes from the cached working-directory metadata.
    // `entries` lives for the whole call, so `entry` stays valid through the
    // write-back at the end.
    std::vector<DirEntry> entries = decodeDirectory(cwd_dir_);
    int slot = -1;
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (decodeName(entries[i].name) == short_name.substr(0, 4)) {
            slot = static_cast<int>(i);
            break;
        }
    }
    if (slot < 0) {
        last_error_ = "no entry for '" + short_name + "'";
        return false;
    }
    DirEntry& entry = entries[static_cast<std::size_t>(slot)];
    if (entry.isDeleted() && mode != Mode::Write) {
        last_error_ = "'" + short_name + "' is deleted";
        return false;
    }

    std::uint32_t c = entry.counter();

    // Line 2: the old leaf is a deterministic function of (K, fname, c).
    Leaf leaf_old = computeLeaf(fname, c);

    // Line 3: one path read, one round trip, decrypted into the stash.
    readPathIntoStash(leaf_old);

    // Line 4: locate the block, or create it on a write to a fresh name.
    Block* target = nullptr;
    for (Block& b : stash_) {
        if (!b.dummy && b.fname == fname) {
            target = &b;
            break;
        }
    }
    if (target == nullptr) {
        if (mode != Mode::Write) {
            last_error_ = "block '" + fname + "' not found";
            return false;
        }
        Block fresh;
        fresh.dummy = false;
        fresh.fname = fname;
        fresh.value.fill(0);
        fresh.leaf = leaf_old;
        stash_.push_back(fresh);
        target = &stash_.back();
    }

    // Line 5: read or write the payload inside the stash.
    if (mode == Mode::Read) {
        if (out) out->assign(target->value.begin(), target->value.end());
    } else if (mode == Mode::Write) {
        if (data) {
            if (data->size() > kBlockSize) {
                last_error_ = "payload exceeds one block";
                return false;
            }
            target->value.fill(0);
            std::copy(data->begin(), data->end(), target->value.begin());
        }
    }

    if (mode == Mode::Drop) {
        // delete: the remap of lines 6-7 is omitted and the block is dropped,
        // so the eviction refills its slot with a fresh dummy. The counter is
        // deliberately left untouched (Section 4.4).
        for (auto it = stash_.begin(); it != stash_.end(); ++it) {
            if (&(*it) == target) {
                stash_.erase(it);
                break;
            }
        }
        entry.setDeleted(true);
    } else {
        // Lines 6-7: advance the counter and remap the block to the new leaf.
        c = (c + 1) & kCounterMask;
        target->leaf = computeLeaf(fname, c);
        if (fetched) *fetched = *target;
    }

    // Line 8: one path write, same round trip.
    evictPath(leaf_old);

    // Line 9: the counter is updated in the locally cached metadata only. The
    // server never sees a directory entry, only encrypted blocks.
    if (mode == Mode::Drop) {
        entry.setDeleted(true);
    } else {
        entry.setCounter(c);
    }
    encodeDirectory(cwd_dir_, entries);

    ++accesses_;
    stash_sum_ += stash_.size();
    max_stash_ = std::max(max_stash_, stash_.size());
    return true;
}

// ---------------------------------------------------------------------------
// The six commands
// ---------------------------------------------------------------------------

bool Client::put(const std::string& name, const Bytes& data) {
    auto entries = decodeDirectory(cwd_dir_);
    bool found = false;
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (decodeName(entries[i].name) != name.substr(0, 4)) continue;
        found = true;
        if (entries[i].isDeleted()) {
            // Reviving a deleted name: clear the flag and continue the very
            // same counter, so the recreated file's leaf sequence can never
            // coincide with its predecessor's.
            entries[i].setDeleted(false);
            encodeDirectory(cwd_dir_, entries);
        }
        break;
    }
    if (!found) {
        // A new entry. If the directory is full, recycle a deleted slot: the
        // name changes, so every oracle input changes and a fresh random
        // counter is safe.
        DirEntry e;
        e.name = encodeName(name, false);
        e.count = freshCounter();
        if (entries.size() >= kDirFanout) {
            int recyclable = -1;
            for (std::size_t i = 0; i < entries.size(); ++i) {
                if (entries[i].isDeleted()) {
                    recyclable = static_cast<int>(i);
                    break;
                }
            }
            if (recyclable < 0) {
                last_error_ = "directory full (F=" + std::to_string(kDirFanout) + ")";
                return false;
            }
            entries[static_cast<std::size_t>(recyclable)] = e;
        } else {
            entries.push_back(e);
        }
        encodeDirectory(cwd_dir_, entries);
    }
    return access(childPath(cwd_path_, name), name, Mode::Write, &data, nullptr,
                  nullptr);
}

std::optional<Bytes> Client::get(const std::string& name) {
    Bytes out;
    if (!access(childPath(cwd_path_, name), name, Mode::Read, nullptr, &out,
                nullptr)) {
        return std::nullopt;
    }
    return out;
}

bool Client::del(const std::string& name) {
    return access(childPath(cwd_path_, name), name, Mode::Drop, nullptr, nullptr,
                  nullptr);
}

bool Client::mkdir(const std::string& name) {
    auto entries = decodeDirectory(cwd_dir_);
    bool found = false;
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (decodeName(entries[i].name) == name.substr(0, 4)) {
            found = true;
            if (entries[i].isDeleted()) {
                entries[i].setDeleted(false);
                encodeDirectory(cwd_dir_, entries);
            }
            break;
        }
    }
    if (!found) {
        DirEntry e;
        e.name = encodeName(name, true);
        e.count = freshCounter();
        if (entries.size() >= kDirFanout) {
            int recyclable = -1;
            for (std::size_t i = 0; i < entries.size(); ++i) {
                if (entries[i].isDeleted()) {
                    recyclable = static_cast<int>(i);
                    break;
                }
            }
            if (recyclable < 0) {
                last_error_ = "directory full (F=" + std::to_string(kDirFanout) + ")";
                return false;
            }
            entries[static_cast<std::size_t>(recyclable)] = e;
        } else {
            entries.push_back(e);
        }
        encodeDirectory(cwd_dir_, entries);
    }
    // A directory is stored as one block of the same size; its payload is an
    // empty entry list.
    Bytes empty_dir(kBlockSize, 0);
    return access(childPath(cwd_path_, name), name, Mode::Write, &empty_dir,
                  nullptr, nullptr);
}

std::vector<std::string> Client::ls() const {
    std::vector<std::string> out;
    for (const DirEntry& e : decodeDirectory(cwd_dir_)) {
        if (e.isDeleted()) continue;  // Section 4.4: ls skips deleted entries
        std::string n = decodeName(e.name);
        if (n.empty()) continue;
        out.push_back(e.isDirectory() ? n + "/" : n);
    }
    return out;
}

bool Client::cd(const std::string& name) {
    auto entries = decodeDirectory(cwd_dir_);
    int slot = -1;
    for (std::size_t i = 0; i < entries.size(); ++i) {
        if (decodeName(entries[i].name) == name.substr(0, 4)) {
            slot = static_cast<int>(i);
            break;
        }
    }
    if (slot < 0 || entries[static_cast<std::size_t>(slot)].isDeleted() ||
        !entries[static_cast<std::size_t>(slot)].isDirectory()) {
        last_error_ = "'" + name + "' is not a directory here";
        return false;
    }

    std::uint32_t c = entries[static_cast<std::size_t>(slot)].counter();
    std::string fname = childPath(cwd_path_, name);
    Leaf leaf_old = computeLeaf(fname, c);

    readPathIntoStash(leaf_old);

    // Take a copy: the block itself stays in the stash and is written back by
    // the eviction, while the copy becomes the new working-directory context.
    Block* target = nullptr;
    for (Block& b : stash_) {
        if (!b.dummy && b.fname == fname) {
            target = &b;
            break;
        }
    }
    if (target == nullptr) {
        last_error_ = "directory block '" + fname + "' not found";
        return false;
    }
    Block new_cwd = *target;

    // Remap, as in any other access.
    c = (c + 1) & kCounterMask;
    target->leaf = computeLeaf(fname, c);

    // Update the parent's counter for this entry, then hand the parent block
    // to the stash for opportunistic eviction (Section 3.3). The root is the
    // exception: it is permanently cached and never evicted.
    entries[static_cast<std::size_t>(slot)].setCounter(c);
    encodeDirectory(cwd_dir_, entries);

    if (cwd_path_ == "/") {
        root_dir_ = cwd_dir_;
    } else {
        stash_.push_back(cwd_dir_);
    }

    evictPath(leaf_old);

    cwd_dir_ = new_cwd;
    cwd_path_ = fname;

    ++accesses_;
    stash_sum_ += stash_.size();
    max_stash_ = std::max(max_stash_, stash_.size());
    return true;
}

void Client::cdRoot() {
    if (cwd_path_ == "/") return;
    // The old working-directory block re-enters the stash and is written back
    // by the next eviction.
    stash_.push_back(cwd_dir_);
    cwd_dir_ = root_dir_;
    cwd_path_ = "/";
}

bool Client::cdPath(const std::string& absolute) {
    if (absolute.empty() || absolute[0] != '/') {
        last_error_ = "path must be absolute";
        return false;
    }
    cdRoot();
    if (absolute == "/") return true;

    // Navigation starts from the root and descends one level at a time, so
    // reaching depth d costs d round trips (Section 4.2).
    std::size_t pos = 1;
    while (pos < absolute.size()) {
        std::size_t next = absolute.find('/', pos);
        std::string part = (next == std::string::npos)
                               ? absolute.substr(pos)
                               : absolute.substr(pos, next - pos);
        if (!part.empty() && !cd(part)) return false;
        if (next == std::string::npos) break;
        pos = next + 1;
    }
    return true;
}

}  // namespace olivefs
