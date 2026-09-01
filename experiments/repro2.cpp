// RemoteStore (HTTP) diagnostic: clear, put f0, get f0, repeat; print errors.
#include "../src/crypto.h"
#include "../src/olivefs.h"
#include "remote_store.h"

#include <iostream>
#include <string>
#include <vector>

int main() {
    std::cout << std::unitbuf;
    olivefs::experiment::RemoteStore store(9, "127.0.0.1", 8099);
    store.clear();

    olivefs::Key key = olivefs::randomKey();
    olivefs::Client client(store, key);

    olivefs::Bytes payload(olivefs::kBlockSize, 0);
    for (std::size_t i = 0; i < 16; ++i)
        payload[i] = static_cast<unsigned char>(i);

    for (int round = 0; round < 6; ++round) {
        bool p = client.put("f0", payload);
        bool g = client.get("f0").has_value();
        std::cout << "round " << round
                  << " put=" << p << " get=" << g
                  << " lastErr=" << client.lastError() << "\n";
    }
    return 0;
}
