#pragma once
#include <filesystem>
#include <SharedCppLib2/bytearray.hpp>

namespace authlib {
bool matchesPublisher(const std::filesystem::path& path, const scl2::bytearray& expected);
std::filesystem::path installDirectory();
std::filesystem::path dataDirectory();
void checkInstallation(bool installing);
void requireSystem();
}
