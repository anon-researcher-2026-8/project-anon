// Reproduce the end-to-end access pattern against the in-memory tree (no
// network): 20 warm-up puts followed by 200 put/get pairs, reporting failures
// and stash occupancy. Comparing this driver with repro2.cpp separates client
// logic from transport, since both drive exactly the same Client code.
#include "../src/crypto.h"
#include "../src/oram.h"
#include "../src/vault.h"

#include <iostream>
#include <string>

int main() {
    std::cout << std::unitbuf;
    vault::OramTree tree(9);
    vault::Key key = vault::randomKey();
    vault::Client client(tree, key);

    vault::Bytes payload(vault::kBlockSize, 0);
    for (std::size_t i = 0; i < 16; ++i)
        payload[i] = static_cast<unsigned char>(i);

    for (int i = 0; i < 20; ++i) client.put("f" + std::to_string(i), payload);

    int get_fail = 0, put_fail = 0;
    const int kOps = 200;
    for (int i = 0; i < kOps; ++i) {
        std::string name = "f" + std::to_string(i % 20);
        if (!client.put(name, payload)) ++put_fail;
        if (!client.get(name).has_value()) ++get_fail;
    }
    std::cout << "put_fail=" << put_fail << "/" << kOps
              << " get_fail=" << get_fail << "/" << kOps << "\n";
    std::cout << "client access stash: mean=" << client.meanStash()
              << " peak=" << client.maxStashSeen() << "\n";
    return 0;
}
