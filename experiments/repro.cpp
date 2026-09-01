// Reproduce the e2e access pattern against the in-memory tree (no network),
// to isolate whether the 195/200 get-failure is a client-logic bug or a
// server/network bug.
#include "../src/crypto.h"
#include "../src/oram.h"
#include "../src/olivefs.h"

#include <iostream>
#include <string>

int main() {
    std::cout << std::unitbuf;
    olivefs::OramTree tree(9);
    olivefs::Key key = olivefs::randomKey();
    olivefs::Client client(tree, key);

    olivefs::Bytes payload(olivefs::kBlockSize, 0);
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
