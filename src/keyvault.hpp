#pragma once
#include <filesystem>
#include <SharedCppLib2/bytearray.hpp>

namespace keyvault {
// Create only for an initial database. Missing keys on established installations are fatal.
scl2::secure_bytearray acquire(bool initialize);
}
