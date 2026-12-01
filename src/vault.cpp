// Vault -- client implementation: Algorithm 1 (one ORAM access), the Path
// ORAM eviction rule adopted unchanged, and the six commands.
//
// Notation follows the paper. `fname` is a block's absolute path and doubles as
// its server-side key; `name` is the short handle that indexes the entry inside
// the loaded working-directory block.

#include "vault.h"

#include "crypto.h"

#include <algorithm>
#include <cstring>

namespace vault {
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
        e.count = 0;
        for (int b = 0; b < 8; ++b)
            e.count |= static_cast<std::uint64_t>(p[4 + static_cast<std::size_t>(b)])
                       << (8 * b);  // little-endian, as encodeDirectory writes it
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
        for (int b = 0; b < 4; ++b)
            p[b] = static_cast<unsigned char>((e.name >> (8 * b)) & 0xff);
        for (int b = 0; b < 8; ++b)
            p[4 + b] = static_cast<unsigned char>((e.count >> (8 * b)) & 0xff);
    }
}

// ---------------------------------------------------------------------------
// Construction
// ---------------------------------------------------------------------------

Client::Client(PathStore& store, const Key& key) : store_(store), key_(key) {
    // Section 3: the tree is pre-allocated at its full capacity and every slot
    // starts life as a freshly encrypted dummy, so the initial server view is
    // already uniform ciphertext.
    store_.initializeTree([this](Leaf leaf) { return encryptDummy(leaf); });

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

// The identifier is the low log2(N) bits of hash(K || fname || c): N is a power
// of two, so truncation to the low-order bits is unbiased. c is serialised as
// eight bytes, so the 63-bit counter enters the hash input without truncation.
Leaf Client::computeLeaf(const std::string& fname, Counter counter) const {
    Bytes msg;
    msg.reserve(key_.size() + fname.size() + 8);
    msg.insert(msg.end(), key_.begin(), key_.end());
    msg.insert(msg.end(), fname.begin(), fname.end());
    for (int i = 0; i < 8; ++i)
        msg.push_back(static_cast<unsigned char>((counter >> (8 * i)) & 0xff));

    Bytes digest = blake2b(msg);
    Leaf leaf = 0;
    for (int i = 0; i < 8; ++i) leaf = (leaf << 8) | digest[static_cast<std::size_t>(i)];
    return leaf & static_cast<Leaf>(store_.numLeaves() - 1);
}

// ---------------------------------------------------------------------------
// Slot encryption
// ---------------------------------------------------------------------------

Slot Client::encryptBlock(const Block& b) const {
    Bytes plain = serializeBlock(b);
    Slot s;
    auto nonce = randomNonce();
    std::memcpy(s.bytes.data(), nonce.data(), kNonceSize);
    // AES-128-CTR with key material derived from K and a fresh nonce per
    // write-back, which is what makes ciphertext replacement statistical
    // rather than computational (assumption A2).
    unsigned char aes_key[16];
    std::memcpy(aes_key, key_.data(), 16);
    aes128Ctr(aes_key, nonce.data(), plain.data(),
              s.bytes.data() + kNonceSize, plain.size());
    return s;
}

Slot Client::encryptDummy(Leaf leaf) const {
    Block dummy;
    dummy.dummy = true;
    dummy.fname.clear();
    dummy.value.fill(0);
    dummy.leaf = leaf;
    return encryptBlock(dummy);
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
        if (s.isEmpty()) continue;  // tolerated for a store that was not initialised
        Block b;
        decryptSlot(s, b);
        if (b.dummy) continue;  // padding, nothing to keep
        // The correctness invariant holds a block in a single copy: it is in
        // the stash or on its leaf path. If a copy is already resident, the
        // resident one is newer (a path copy dates from before the last
        // remap), so an incoming duplicate is dropped rather than kept.
        bool already_resident = false;
        for (const Block& held : stash_) {
            if (!held.dummy && held.fname == b.fname) {
                already_resident = true;
                break;
            }
        }
        if (!already_resident) stash_.push_back(std::move(b));
    }
}

void Client::evictPath(Leaf accessed_leaf) {
    const std::size_t levels = store_.levels();
    std::vector<Slot> slots(levels * kSlotsPerBucket);
    std::vector<bool> filled(slots.size(), false);

    // Standard Path ORAM eviction, unchanged (Section 4.3): scan the path
    // leaf-to-root, and at each node fill empty slots with stash blocks whose
    // own leaf path passes through that node -- placing each block as deep as
    // the intersection of the two paths allows. Blocks that no slot of that
    // intersection can hold stay in the stash.
    for (std::size_t level = levels; level-- > 0;) {
        for (auto it = stash_.begin(); it != stash_.end();) {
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
    for (std::size_t i = 0; i < slots.size(); ++i)
        if (!filled[i]) slots[i] = encryptDummy(store_.randomLeaf());

    store_.writePath(accessed_leaf, slots);
}

// ---------------------------------------------------------------------------
// Entry allocation above the high-water mark
// ---------------------------------------------------------------------------

int Client::findEntry(const std::vector<DirEntry>& entries,
                      const std::string& short_name) {
    for (std::size_t i = 0; i < entries.size(); ++i)
        if (decodeName(entries[i].name) == short_name.substr(0, 4))
            return static_cast<int>(i);
    return -1;
}

bool Client::allocateEntry(std::vector<DirEntry>& entries,
                           const std::string& short_name, bool is_directory,
                           int& slot) {
    if (c_max_ >= kCounterMask) {
        last_error_ = "counter space exhausted (assumption A3)";
        return false;
    }
    // A new or recycled entry receives c_max + 1 and advances the mark, which
    // therefore stays above every value ever used, including those of a
    // deleted name whose slot is now recycled for another name.
    DirEntry e;
    e.name = encodeName(short_name, is_directory);
    e.count = 0;
    e.setCounter(c_max_ + 1);
    c_max_ += 1;

    if (entries.size() >= kDirFanout) {
        int recyclable = -1;
        for (std::size_t i = 0; i < entries.size(); ++i) {
            if (entries[i].isDeleted()) {
                recyclable = static_cast<int>(i);
                break;
            }
        }
        if (recyclable < 0) {
            last_error_ = "directory holds F=" + std::to_string(kDirFanout) +
                          " live entries; overflow goes into subdirectories";
            return false;
        }
        slot = recyclable;
        entries[static_cast<std::size_t>(recyclable)] = e;
    } else {
        entries.push_back(e);
        slot = static_cast<int>(entries.size()) - 1;
    }
    return true;
}

// ---------------------------------------------------------------------------
// Algorithm 1
// ---------------------------------------------------------------------------

bool Client::access(const std::string& fname, const std::string& short_name,
                    bool is_directory, Mode mode, const Bytes* data, Bytes* out,
                    Block* fetched) {
    // Lines 1-4: the counter comes from the loaded working-directory block.
    // `entries` lives for the whole call, so `slot` stays valid through the
    // write-back at the end.
    std::vector<DirEntry> entries = decodeDirectory(cwd_dir_);
    int slot = findEntry(entries, short_name);

    Counter c = 0;
    if (mode == Mode::Write && slot < 0) {
        // Creation or slot recycling: allocate above the high-water mark.
        if (!allocateEntry(entries, short_name, is_directory, slot)) return false;
        c = entries[static_cast<std::size_t>(slot)].counter();
    } else if (mode == Mode::Write &&
               entries[static_cast<std::size_t>(slot)].isDeleted()) {
        // Revival of a retained name: advance the retained counter *before*
        // the first access, so the revived block never reuses the leaf
        // identifier that the deletion itself was served from.
        DirEntry& entry = entries[static_cast<std::size_t>(slot)];
        c = entry.counter() + 1;
        if (c > kCounterMask) {
            last_error_ = "counter space exhausted (assumption A3)";
            return false;
        }
        c_max_ = std::max(c_max_, c);
        entry.setCounter(c);
        entry.setDeleted(false);
    } else {
        if (slot < 0) {
            last_error_ = "no entry for '" + short_name + "'";
            return false;
        }
        DirEntry& entry = entries[static_cast<std::size_t>(slot)];
        if (entry.isDeleted()) {
            last_error_ = "'" + short_name + "' is deleted";
            return false;
        }
        c = entry.counter();
    }

    // Line 5: the old leaf identifier is a deterministic function of
    // (K, fname, c), and it selects the path this access reads and writes.
    Leaf leaf_old = computeLeaf(fname, c);

    // Line 6: one path read, decrypted into the stash.
    readPathIntoStash(leaf_old);

    // Line 7: locate the block, or create it on a write to a fresh name.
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

    // Line 8: read or write the payload inside the stash.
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
        // Delete: the remap is omitted and the block is dropped, so eviction
        // refills its slot with a fresh dummy. The entry and its counter are
        // retained for revival or recycling, and the high-water mark is not
        // advanced by a deletion.
        for (auto it = stash_.begin(); it != stash_.end(); ++it) {
            if (&(*it) == target) {
                stash_.erase(it);
                break;
            }
        }
        entries[static_cast<std::size_t>(slot)].setDeleted(true);
    } else {
        // Read/write: advance the counter locally and set the block's new leaf
        // identifier. The new identifier fixes where the block may later be
        // evicted; it selects no path for this access, which reads and writes
        // back leaf_old only.
        if (c >= kCounterMask) {
            last_error_ = "counter space exhausted (assumption A3)";
            return false;
        }
        c = c + 1;
        target->leaf = computeLeaf(fname, c);
        if (fetched) *fetched = *target;
    }

    // One write-back of that same path, evicting each block as far down the
    // accessed path as the placement rule allows.
    evictPath(leaf_old);

    // The counter lives in the loaded directory block only. The server never
    // sees a directory entry, only encrypted blocks.
    if (mode != Mode::Drop) {
        c_max_ = std::max(c_max_, c);
        DirEntry& entry = entries[static_cast<std::size_t>(slot)];
        entry.setCounter(c);
        entry.setDeleted(false);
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
    return access(childPath(cwd_path_, name), name, false, Mode::Write, &data,
                  nullptr, nullptr);
}

std::optional<Bytes> Client::get(const std::string& name) {
    Bytes out;
    if (!access(childPath(cwd_path_, name), name, false, Mode::Read, nullptr,
                &out, nullptr)) {
        return std::nullopt;
    }
    return out;
}

bool Client::del(const std::string& name) {
    auto entries = decodeDirectory(cwd_dir_);
    int slot = findEntry(entries, name);
    if (slot >= 0 && entries[static_cast<std::size_t>(slot)].isDirectory()) {
        // Emptiness cannot be decided without fetching the directory block,
        // and recursive deletion of a nonempty directory is outside the
        // six-command interface.
        last_error_ = "delete covers secrets; recursive deletion of a "
                      "directory is outside the interface";
        return false;
    }
    return access(childPath(cwd_path_, name), name, false, Mode::Drop, nullptr,
                  nullptr, nullptr);
}

bool Client::mkdir(const std::string& name) {
    // A directory is stored as one block of the same size; its payload is an
    // empty entry list.
    Bytes empty_dir(kBlockSize, 0);
    return access(childPath(cwd_path_, name), name, true, Mode::Write,
                  &empty_dir, nullptr, nullptr);
}

std::vector<std::string> Client::ls() const {
    std::vector<std::string> out;
    for (const DirEntry& e : decodeDirectory(cwd_dir_)) {
        if (e.isDeleted()) continue;  // Section 6: ls skips deleted entries
        std::string n = decodeName(e.name);
        if (n.empty()) continue;
        out.push_back(e.isDirectory() ? n + "/" : n);
    }
    return out;
}

bool Client::cd(const std::string& name) {
    auto entries = decodeDirectory(cwd_dir_);
    int slot = findEntry(entries, name);
    if (slot < 0 || entries[static_cast<std::size_t>(slot)].isDeleted() ||
        !entries[static_cast<std::size_t>(slot)].isDirectory()) {
        last_error_ = "'" + name + "' is not a directory here";
        return false;
    }

    Counter c = entries[static_cast<std::size_t>(slot)].counter();
    std::string fname = childPath(cwd_path_, name);
    Leaf leaf_old = computeLeaf(fname, c);

    readPathIntoStash(leaf_old);

    // Take a copy: the block itself stays in the stash and is written back by
    // the eviction, while the copy becomes the newly loaded position map.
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

    // Advance and remap, as in any other non-delete access: the outgoing
    // directory's entry is the only place this counter lives.
    if (c >= kCounterMask) {
        last_error_ = "counter space exhausted (assumption A3)";
        return false;
    }
    c = c + 1;
    target->leaf = computeLeaf(fname, c);
    c_max_ = std::max(c_max_, c);

    // Update the parent's counter for this entry, then release the parent
    // block to the stash for opportunistic eviction, which sends nothing: the
    // block stays encrypted in client memory until the next access rewrites
    // the path that holds it. The root is the exception: it is permanently
    // cached and never evicted.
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
    // The outgoing working-directory block re-enters the stash and is written
    // back by the next eviction.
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
    // reaching depth d costs d ORAM accesses (Section 4.2).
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

// ---------------------------------------------------------------------------
// Entry inspection for tests
// ---------------------------------------------------------------------------

std::optional<Counter> Client::counterOf(const std::string& name) const {
    auto entries = decodeDirectory(cwd_dir_);
    int slot = findEntry(entries, name);
    if (slot < 0) return std::nullopt;
    return entries[static_cast<std::size_t>(slot)].counter();
}

bool Client::isDeleted(const std::string& name) const {
    auto entries = decodeDirectory(cwd_dir_);
    int slot = findEntry(entries, name);
    return slot >= 0 && entries[static_cast<std::size_t>(slot)].isDeleted();
}

}  // namespace vault
