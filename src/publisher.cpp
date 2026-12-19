#include "authlib.hpp"
#include <SharedCppLib2/windigisign.hpp>
#include <cstring>

namespace authlib {
bool matchesPublisher(const std::filesystem::path& path, const scl2::bytearray& expected)
{
    if (expected.size() != 32) return false;
    auto key = scl2::windigisign::verified_publisher(path.wstring());
    return key && std::memcmp(expected.data(), key->data(), key->size()) == 0;
}

}
