// Vault -- large-scale stash experiment (Section 3.3).
//
// The paper quotes a height-26 cyclic-access run over 5*10^7 operations with
// mean stash occupancy 0.04 blocks and maximum 41. Holding a height-26 tree as
// encrypted 1 KiB slots would need hundreds of gigabytes, which is why this
// experiment does not use the prototype's OramTree. It simulates the same
// access-and-eviction discipline at the only granularity occupancy depends on:
// each bucket holds Z leaf tags, and a tag is all the eviction rule ever reads.
//
// The mapping from the prototype to this simulation is exact for occupancy:
//   * a bucket's slots are real blocks or padding, and padding never enters
//     the stash, so an empty slot here is a padding slot there;
//   * reading a path moves every real block on it into the stash, and the
//     write-back refills the whole path, so the path starts empty here;
//   * eviction places each stash block at the deepest bucket shared by the
//     accessed path and the block's own leaf path, leaf-to-root, exactly as
//     Client::evictPath does;
//   * leaf identifiers are uniform and independent per access, which is the
//     idealisation the security analysis assumes of hash(K||fname||c).
//
// No encryption, payload, or timing is simulated: none of them can change how
// many blocks sit in the stash.

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <random>
#include <vector>

namespace {

constexpr std::uint32_t kEmpty = 0xFFFFFFFFu;
constexpr std::size_t kZ = 4;

struct Tree {
    std::size_t levels;
    std::size_t leaves;
    std::vector<std::uint32_t> tag;  // 4 tags per bucket, kEmpty = padding

    explicit Tree(std::size_t L) : levels(L), leaves(std::size_t{1} << (L - 1)) {
        std::size_t nodes = (std::size_t{1} << L) - 1;
        tag.assign(nodes * kZ, kEmpty);
    }

    // Bucket index of `level` on the path to `leaf`, matching OramTree.
    std::size_t node(std::size_t leaf, std::size_t level) const {
        return ((std::size_t{1} << level) - 1) + (leaf >> (levels - 1 - level));
    }

    // Deepest level whose bucket lies on both paths, as PathStore computes it.
    std::size_t shared(std::size_t current, std::size_t other) const {
        if (current == other) return levels - 1;
        std::size_t diff = current ^ other, bits = 0;
        while (diff) { ++bits; diff >>= 1; }
        return levels - 1 - bits;
    }
};

}  // namespace

int main(int argc, char** argv) {
    std::cout << std::unitbuf;
    std::size_t levels = (argc > 1) ? std::stoul(argv[1]) : 26;
    std::uint64_t ops = (argc > 2) ? std::stoull(argv[2]) : 50000000ull;
    std::uint64_t seed = (argc > 3) ? std::stoull(argv[3]) : 20261130ull;

    const std::size_t N = std::size_t{1} << (levels - 1);
    std::cout << "Vault stash experiment (Section 3.3)\n";
    std::cout << "  height L = " << levels << ", N = 2^" << (levels - 1) << " = " << N
              << " blocks, Z = " << kZ << "\n";
    std::cout << "  cyclic access i mod N, " << ops << " operations, seed " << seed << "\n";
    std::cout << "  occupancy-only simulation of the prototype's eviction rule\n\n";

    auto t_start = std::chrono::steady_clock::now();
    Tree tree(levels);

    // Current leaf identifier of each block; fresh on every access.
    std::vector<std::uint32_t> pos(N);
    std::mt19937_64 rng(seed);
    for (std::size_t i = 0; i < N; ++i)
        pos[i] = static_cast<std::uint32_t>(rng() & (N - 1));

    std::vector<std::uint32_t> stash;
    stash.reserve(256);
    std::uint64_t stash_sum = 0;
    std::size_t peak = 0;

    for (std::uint64_t op = 0; op < ops; ++op) {
        const std::size_t b = static_cast<std::size_t>(op % N);
        const std::size_t leaf_old = pos[b];

        // Read the path: every real block on it joins the stash.
        for (std::size_t level = 0; level < levels; ++level) {
            std::uint32_t* slots = &tree.tag[tree.node(leaf_old, level) * kZ];
            for (std::size_t s = 0; s < kZ; ++s) {
                if (slots[s] != kEmpty) {
                    stash.push_back(slots[s]);
                    slots[s] = kEmpty;
                }
            }
        }

        // Remap the accessed block: it is among the blocks just read if it was
        // already live, and is created on its first access, exactly as the
        // prototype locates or creates the target inside the stash.
        const std::uint32_t leaf_new = static_cast<std::uint32_t>(rng() & (N - 1));
        pos[b] = leaf_new;
        bool found = false;
        for (std::uint32_t& t : stash) {
            if (t == leaf_old) { t = leaf_new; found = true; break; }
        }
        if (!found) stash.push_back(leaf_new);

        // Evict leaf-to-root, as deep as the two paths allow.
        for (std::size_t level = levels; level-- > 0;) {
            std::uint32_t* slots = &tree.tag[tree.node(leaf_old, level) * kZ];
            for (std::size_t i = 0; i < stash.size();) {
                if (tree.shared(leaf_old, stash[i]) < level) { ++i; continue; }
                bool placed = false;
                for (std::size_t s = 0; s < kZ; ++s) {
                    if (slots[s] == kEmpty) {
                        slots[s] = stash[i];
                        placed = true;
                        break;
                    }
                }
                if (placed) {
                    stash[i] = stash.back();
                    stash.pop_back();
                } else {
                    ++i;
                }
            }
        }

        stash_sum += stash.size();
        if (stash.size() > peak) peak = stash.size();

        if ((op + 1) % 5000000ull == 0) {
            double secs = std::chrono::duration<double>(
                              std::chrono::steady_clock::now() - t_start).count();
            std::cout << "  " << (op + 1) / 1000000 << "M ops: mean "
                      << double(stash_sum) / double(op + 1) << ", peak " << peak
                      << "  (" << secs << " s)\n";
        }
    }

    std::cout << "\n  RESULT: mean stash = " << double(stash_sum) / double(ops)
              << " blocks, maximum = " << peak << " blocks\n";
    std::cout << "  Section 3.3 reports mean 0.04 and maximum 41 at height 26 over 5*10^7 ops\n";
    std::cout << "  stash bound R = lambda = 128, overflow probability 2^-128 (A4)\n";
    return 0;
}
