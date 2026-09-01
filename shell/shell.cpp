// OliveFS -- interactive shell for the six oblivious commands.
//
// Usage:
//   shell.exe              start with a fresh in-memory tree (L=12)
//   shell.exe <levels>     start with a tree of the given depth
//
// Commands:
//   cd <dir>               enter a subdirectory; cd / returns to root
//   ls                     list current directory (local, 0 RT)
//   mkdir <name>           create a subdirectory (1 RT)
//   put <name> <text>      create or overwrite a file (1 RT)
//   get <name>             print file contents (1 RT)
//   delete <name>          delete a file or directory (1 RT)
//   status                 print client state and counters
//   help                   print this help
//   quit | exit            leave the shell

#include "../src/crypto.h"
#include "../src/olivefs.h"

#include <algorithm>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

namespace {

std::vector<std::string> tokenize(const std::string& line) {
    std::vector<std::string> tokens;
    std::string current;
    bool in_quote = false;
    for (char c : line) {
        if (c == '"') { in_quote = !in_quote; }
        else if (c == ' ' && !in_quote) {
            if (!current.empty()) { tokens.push_back(current); current.clear(); }
        } else { current.push_back(c); }
    }
    if (!current.empty()) tokens.push_back(current);
    return tokens;
}

olivefs::Bytes textToPayload(const std::string& text) {
    olivefs::Bytes payload(olivefs::kBlockSize, 0);
    std::size_t n = std::min(text.size(), olivefs::kBlockSize);
    std::copy(text.begin(), text.begin() + n, payload.begin());
    return payload;
}

std::string payloadToText(const olivefs::Bytes& payload) {
    std::string s;
    for (unsigned char c : payload) {
        if (c == 0) break;
        if (c >= 32 && c < 127) s.push_back(static_cast<char>(c));
        else s.push_back('.');
    }
    return s;
}

void printHelp() {
    std::cout <<
        "OliveFS shell -- six oblivious commands (Section 4.4)\n"
        "\n"
        "  cd <dir>        enter subdirectory; cd / = root; cd .. = up\n"
        "  ls              list current directory (local, 0 RT)\n"
        "  mkdir <name>    create a subdirectory (1 RT)\n"
        "  put <name> <text>   create/overwrite a file (1 RT)\n"
        "  get <name>      print file contents (1 RT)\n"
        "  delete <name>   delete a file or directory (1 RT)\n"
        "  status          show client state and counters\n"
        "  help            show this message\n"
        "  quit | exit     leave the shell\n"
        "\n"
        "Every command except ls and cd / costs one round trip per level.\n";
}

void printStatus(const olivefs::Client& client, const olivefs::PathStore& store) {
    std::cout << "  cwd:          " << client.cwd() << "\n";
    std::cout << "  stash size:   " << client.stashSize() << " blocks\n";
    std::cout << "  peak stash:   " << client.maxStashSeen() << " blocks\n";
    std::cout << "  mean stash:   " << client.meanStash() << " blocks\n";
    std::cout << "  accesses:     " << client.accesses() << "\n";
    std::cout << "  round trips:  " << store.roundTrips() << "\n";
    std::cout << "  bytes read:   " << store.bytesRead() << "\n";
    std::cout << "  bytes written:" << store.bytesWritten() << "\n";
}

}  // namespace

int main(int argc, char** argv) {
    std::size_t levels = 12;
    if (argc > 1) {
        try { levels = static_cast<std::size_t>(std::stoul(argv[1])); }
        catch (...) { std::cerr << "Invalid tree depth: " << argv[1] << "\n"; return 1; }
    }

    olivefs::OramTree tree(levels);
    olivefs::Key key = olivefs::randomKey();
    olivefs::Client client(tree, key);

    std::cout << "OliveFS interactive shell\n";
    std::cout << "==========================\n";
    std::cout << "Tree: L=" << levels << " (" << tree.numLeaves()
              << " leaves), block size " << olivefs::kBlockSize << " bytes\n";
    std::cout << "Type help for commands, quit to exit.\n\n";

    std::string line;
    while (true) {
        std::cout << "olivefs:" << client.cwd() << "$ ";
        if (!std::getline(std::cin, line)) break;
        while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t'))
            line.pop_back();
        if (line.empty()) continue;

        auto tokens = tokenize(line);
        if (tokens.empty()) continue;
        const std::string& cmd = tokens[0];

        if (cmd == "quit" || cmd == "exit") break;
        else if (cmd == "help") printHelp();
        else if (cmd == "status") printStatus(client, tree);
        else if (cmd == "ls") {
            auto entries = client.ls();
            if (entries.empty()) std::cout << "  (empty)\n";
            else for (const auto& name : entries) std::cout << "  " << name << "\n";
        }
        else if (cmd == "cd") {
            if (tokens.size() < 2) { std::cout << "usage: cd <dir>\n"; continue; }
            const std::string& target = tokens[1];
            if (target == "/") client.cdRoot();
            else if (target == "..") {
                std::string cwd = client.cwd();
                if (cwd == "/") { std::cout << "  already at root\n"; continue; }
                std::string path = cwd.substr(1);
                std::vector<std::string> parts;
                std::stringstream ss(path);
                std::string part;
                while (std::getline(ss, part, '/')) parts.push_back(part);
                parts.pop_back();
                client.cdRoot();
                bool ok = true;
                for (const auto& p : parts) {
                    if (!client.cd(p)) {
                        std::cout << "  error: cannot cd into " << p << ": " << client.lastError() << "\n";
                        ok = false; break;
                    }
                }
                if (!ok) continue;
            }
            else if (!target.empty() && target[0] == '/') {
                if (!client.cdPath(target)) std::cout << "  error: " << client.lastError() << "\n";
            } else {
                if (!client.cd(target)) std::cout << "  error: " << client.lastError() << "\n";
            }
        }
        else if (cmd == "mkdir") {
            if (tokens.size() < 2) { std::cout << "usage: mkdir <name>\n"; continue; }
            if (client.mkdir(tokens[1])) std::cout << "  created directory " << tokens[1] << "\n";
            else std::cout << "  error: " << client.lastError() << "\n";
        }
        else if (cmd == "put") {
            if (tokens.size() < 3) { std::cout << "usage: put <name> <text>\n"; continue; }
            std::string text;
            for (std::size_t i = 2; i < tokens.size(); ++i) {
                if (i > 2) text.push_back(' ');
                text += tokens[i];
            }
            auto payload = textToPayload(text);
            if (client.put(tokens[1], payload))
                std::cout << "  wrote " << text.size() << " bytes to " << tokens[1] << "\n";
            else std::cout << "  error: " << client.lastError() << "\n";
        }
        else if (cmd == "get") {
            if (tokens.size() < 2) { std::cout << "usage: get <name>\n"; continue; }
            auto data = client.get(tokens[1]);
            if (!data.has_value()) std::cout << "  error: " << tokens[1] << " not found or deleted\n";
            else std::cout << "  " << payloadToText(*data) << "\n";
        }
        else if (cmd == "delete") {
            if (tokens.size() < 2) { std::cout << "usage: delete <name>\n"; continue; }
            if (client.del(tokens[1])) std::cout << "  deleted " << tokens[1] << "\n";
            else std::cout << "  error: " << client.lastError() << "\n";
        }
        else std::cout << "  unknown command: " << cmd << " (type help)\n";
    }
    std::cout << "\nGoodbye.\n";
    return 0;
}