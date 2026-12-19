#include "keyvault.hpp"

#include "buildflags.hpp"
#include "authlib.hpp"
#include <memory>
#include <windows.h>
#include <aclapi.h>

#include <SharedCppLib2/platform.hpp>
#include <SharedCppLib2/platform_windows.hpp>
#include <SharedCppLib2/string.hpp>
#include <SharedCppLib2/logt.hpp>

#include <windows.h>
#include <dpapi.h>
#include <bcrypt.h>
#include <sddl.h>

#include <stdexcept>
#include <string>

// Logging is claimed per function, with LOGT_LOCAL naming it in full. A file-wide signature is
// constructed before main adds the channels, which is how it loses them.

namespace keyvault {
namespace fs = std::filesystem;

namespace {

constexpr size_t kKeyBytes = 32;

// Application-specific DPAPI entropy. The security boundary is the account and ACL.
constexpr char kEntropy[] = "AutoSudo/rules.db/v1";

inline std::string lastError()
{
    return platform::windows::TranslateLastError();
}

scl2::bytearray protect(const scl2::bytearray& key)
{
    DATA_BLOB input{};
    input.pbData = reinterpret_cast<BYTE*>(const_cast<std::byte*>(key.data()));
    input.cbData = static_cast<DWORD>(key.size());

    DATA_BLOB entropy{};
    entropy.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy));
    entropy.cbData = static_cast<DWORD>(sizeof(kEntropy) - 1);

    DATA_BLOB output{};
    if (!CryptProtectData(&input, L"AutoSudo rule database key", &entropy, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        throw std::runtime_error("keyvault: CryptProtectData failed: " + lastError());
    }

    const scl2::bytearray blob(reinterpret_cast<const std::byte*>(output.pbData), output.cbData);
    LocalFree(output.pbData);
    return blob;
}

scl2::secure_bytearray unprotect(const scl2::bytearray& blob)
{
    DATA_BLOB input{};
    input.pbData = reinterpret_cast<BYTE*>(const_cast<std::byte*>(blob.data()));
    input.cbData = static_cast<DWORD>(blob.size());

    DATA_BLOB entropy{};
    entropy.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(kEntropy));
    entropy.cbData = static_cast<DWORD>(sizeof(kEntropy) - 1);

    DATA_BLOB output{};
    if (!CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &output)) {
        throw std::runtime_error("keyvault: CryptUnprotectData failed: " + lastError());
    }

    scl2::secure_bytearray key(reinterpret_cast<const std::byte*>(output.pbData), output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);

    if (key.size() != kKeyBytes) {
        throw std::runtime_error("keyvault: the stored key is not " + std::to_string(kKeyBytes)
                                 + " bytes, so it is not ours");
    }

    return key;
}

scl2::bytearray readKeyFile(const std::filesystem::path& path)
{
    const std::wstring widePath = path.wstring();
    HANDLE file = CreateFileW(widePath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (file == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("keyvault: could not open " + scl2::wstr_to_str(widePath)
                                 + ": " + lastError());
    }

    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file, &size) || size.QuadPart <= 0 || size.QuadPart > 4096) {
        CloseHandle(file);
        throw std::runtime_error("keyvault: " + scl2::wstr_to_str(widePath)
                                 + " is not the size of a key file");
    }

    scl2::bytearray blob(static_cast<size_t>(size.QuadPart));
    DWORD read = 0;
    const BOOL ok = ReadFile(file, blob.data(), static_cast<DWORD>(blob.size()), &read, nullptr);
    CloseHandle(file);

    if (!ok || read != blob.size()) {
        throw std::runtime_error("keyvault: could not read " + scl2::wstr_to_str(widePath)
                                 + ": " + lastError());
    }

    return blob;
}

scl2::secure_bytearray generateKey()
{
    scl2::secure_bytearray key;
    key.resize(kKeyBytes);

    if (BCryptGenRandom(nullptr, reinterpret_cast<PUCHAR>(key.data()),
                        static_cast<ULONG>(key.size()),
                        BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        throw std::runtime_error("keyvault: could not generate a key: " + lastError());
    }

    return key;
}

} // namespace

scl2::secure_bytearray acquire(bool initialize)
{
    if constexpr (allowUnelevatedRuleCallers) {
        const auto path = authlib::dataDirectory() / "rules.key";
        if (fs::exists(path)) return unprotect(readKeyFile(path));
        if (!initialize) throw std::runtime_error("Missing debug database key");
        auto key = generateKey();
        auto blob = protect(key);
        HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                                  FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) throw std::runtime_error("Cannot create debug key");
        DWORD written = 0;
        bool ok = WriteFile(file, blob.data(), static_cast<DWORD>(blob.size()), &written, nullptr);
        CloseHandle(file);
        if (!ok || written != blob.size()) throw std::runtime_error("Cannot save debug key");
        return key;
    }

    authlib::requireSystem();
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"O:SYD:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)", SDDL_REVISION_1, &descriptor, nullptr))
        throw std::runtime_error("Cannot create registry permissions");
    std::unique_ptr<void, decltype(&LocalFree)> sd(descriptor, LocalFree);
    SECURITY_ATTRIBUTES attributes{sizeof(attributes), descriptor, FALSE};
    constexpr auto path = L"SOFTWARE\\AutoSudo";
    constexpr auto access = KEY_READ | KEY_SET_VALUE | KEY_WOW64_64KEY;
    HKEY h = nullptr;
    DWORD disposition = 0;
    auto status = initialize
        ? RegCreateKeyExW(HKEY_LOCAL_MACHINE, path, 0, nullptr, 0, access, &attributes, &h, &disposition)
        : RegOpenKeyExW(HKEY_LOCAL_MACHINE, path, 0, access, &h);
    if (status != ERROR_SUCCESS) throw std::runtime_error("Cannot open AutoSudo registry key");
    std::unique_ptr<HKEY__, decltype(&RegCloseKey)> handle(h, RegCloseKey);

    PSECURITY_DESCRIPTOR actual = nullptr;
    PSID owner = nullptr;
    PACL acl = nullptr;
    if (GetSecurityInfo(h, SE_REGISTRY_KEY, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                        &owner, nullptr, &acl, nullptr, &actual) != ERROR_SUCCESS)
        throw std::runtime_error("Cannot verify key permissions");
    std::unique_ptr<void, decltype(&LocalFree)> held(actual, LocalFree);
    if (!owner || !IsWellKnownSid(owner, WinLocalSystemSid) || !acl)
        throw std::runtime_error("Untrusted registry key");
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void* raw = nullptr;
        if (!GetAce(acl, i, &raw)) throw std::runtime_error("Cannot read key ACL");
        auto ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            !(IsWellKnownSid(&ace->SidStart, WinLocalSystemSid) ||
              IsWellKnownSid(&ace->SidStart, WinBuiltinAdministratorsSid)))
            throw std::runtime_error("Untrusted registry ACL");
    }

    constexpr auto name = L"DatabaseKey";
    if (disposition == REG_CREATED_NEW_KEY) {
        auto key = generateKey();
        auto blob = protect(key);
        if (RegSetValueExW(h, name, 0, REG_BINARY, reinterpret_cast<const BYTE*>(blob.data()),
                           static_cast<DWORD>(blob.size())) != ERROR_SUCCESS)
            throw std::runtime_error("Cannot persist database key");
        return key;
    }
    DWORD size = 4096;
    scl2::bytearray blob(static_cast<size_t>(size));
    if (RegGetValueW(h, nullptr, name, RRF_RT_REG_BINARY, nullptr, blob.data(), &size) != ERROR_SUCCESS || !size)
        throw std::runtime_error("Missing or invalid database key");
    return unprotect(blob.subarr(0, size));
}

} // namespace keyvault
