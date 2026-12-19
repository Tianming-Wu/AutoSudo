#include "authlib.hpp"
#include "buildflags.hpp"
#include "keyvault.hpp"
#include <windows.h>
#include <iostream>

int main()
try {
    // Never open the production registry in this test.
    if constexpr (!allowUnelevatedRuleCallers) {
        try {
            authlib::requireSystem();
        } catch (const std::exception&) {
            return 0;
        }
        throw std::runtime_error("Run the boundary test as an ordinary user");
    } else {
        const auto root = authlib::dataDirectory();
        if (root.filename() != L"debug-data" || !std::filesystem::create_directory(root))
            throw std::runtime_error("Refusing to touch an existing debug directory");
        const auto path = root / "rules.key";
        const auto key = keyvault::acquire(true);
        if (key.size() != 32 || key != keyvault::acquire(false))
            throw std::runtime_error("DPAPI round trip failed");
        std::filesystem::remove(path);
        bool rejected = false;
        try {
            keyvault::acquire(false);
        } catch (const std::exception&) {
            rejected = true;
        }
        if (!rejected || std::filesystem::exists(path)) throw std::runtime_error("Key recreated");
        std::filesystem::remove(root);
        return 0;
    }
} catch (const std::exception& ex) {
    std::cerr << ex.what() << '\n';
    return 1;
}
