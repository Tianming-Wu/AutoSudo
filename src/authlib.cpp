#include "authlib.hpp"
#include "buildflags.hpp"
#include <SharedCppLib2/platform.hpp>
#include <windows.h>
#include <shlobj.h>
#include <aclapi.h>
#include <sddl.h>
#include <memory>
#include <stdexcept>

namespace authlib {
namespace fs = std::filesystem;

static fs::path knownFolder(REFKNOWNFOLDERID id)
{
    PWSTR value = nullptr;
    if (FAILED(SHGetKnownFolderPath(id, 0, nullptr, &value)))
        throw std::runtime_error("Cannot locate Windows installation folders");
    std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> holder(value, CoTaskMemFree);
    return fs::path(value) / L"AutoSudo";
}

fs::path installDirectory() { return knownFolder(FOLDERID_ProgramFiles); }

fs::path dataDirectory()
{
    if constexpr (allowUnelevatedRuleCallers) return platform::executable_dir() / "debug-data";
    return knownFolder(FOLDERID_ProgramData);
}

void requireSystem()
{
    HANDLE token = nullptr;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &token)) {
        if (GetLastError() != ERROR_NO_TOKEN ||
            !OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token))
            throw std::runtime_error("Cannot identify the service account");
    } else {
        CloseHandle(token);
        throw std::runtime_error("Refusing key access during impersonation");
    }
    alignas(TOKEN_USER) BYTE info[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
    DWORD size = 0;
    bool ok = GetTokenInformation(token, TokenUser, info, sizeof(info), &size) &&
              IsWellKnownSid(reinterpret_cast<TOKEN_USER*>(info)->User.Sid, WinLocalSystemSid);
    CloseHandle(token);
    if (!ok) throw std::runtime_error("LocalSystem is required");
}

static bool privileged(PSID sid)
{
    return sid && (IsWellKnownSid(sid, WinLocalSystemSid) ||
                   IsWellKnownSid(sid, WinBuiltinAdministratorsSid));
}

// A directory under ProgramData can have been created by an ordinary user.
// Never repair or follow an untrusted existing object as SYSTEM.
static void checkObject(const fs::path& path, bool directory, bool privateData)
{
    auto attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || (attr & FILE_ATTRIBUTE_REPARSE_POINT) ||
        bool(attr & FILE_ATTRIBUTE_DIRECTORY) != directory)
        throw std::runtime_error("Missing or unsafe installation object: " + path.string());

    PSECURITY_DESCRIPTOR sd = nullptr;
    PSID owner = nullptr;
    PACL acl = nullptr;
    if (GetNamedSecurityInfoW(path.c_str(), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION |
            DACL_SECURITY_INFORMATION, &owner, nullptr, &acl, nullptr, &sd) != ERROR_SUCCESS)
        throw std::runtime_error("Cannot read installation permissions");
    std::unique_ptr<void, decltype(&LocalFree)> holder(sd, LocalFree);
    if (!privileged(owner) || !acl)
        throw std::runtime_error("Untrusted owner or missing DACL: " + path.string());
    for (DWORD i = 0; i < acl->AceCount; ++i) {
        void* raw = nullptr;
        if (!GetAce(acl, i, &raw)) throw std::runtime_error("Cannot read installation ACL");
        auto ace = static_cast<ACCESS_ALLOWED_ACE*>(raw);
        if (ace->Header.AceType != ACCESS_ALLOWED_ACE_TYPE ||
            (!privileged(&ace->SidStart) && (privateData ||
             (ace->Mask & ~(FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | GENERIC_READ | GENERIC_EXECUTE)))))
            throw std::runtime_error("Unsafe access permissions: " + path.string());
    }
}

void checkInstallation(bool installing)
{
    if constexpr (allowUnelevatedRuleCallers)
        throw std::runtime_error("Debug builds cannot be installed");
    const auto dir = installDirectory();
    if (!fs::equivalent(dir, platform::executable_dir()))
        throw std::runtime_error("Run from the AutoSudo folder in Program Files");
    checkObject(dir, true, false);
    for (auto name : {L"AutoSudoSvc.exe", L"AutoSudoBroker.exe", L"AuthUI.exe",
                      L"AutoSudo.exe", L"AutoSudoW.exe"}) {
        const auto file = dir / name;
        checkObject(file, false, false);
#ifdef AUTOSUDO_PIN
        if (!matchesPublisher(file, scl2::bytearray::fromHex(AUTOSUDO_PIN)))
            throw std::runtime_error("Invalid component signature or publisher: " + file.string());
#endif
    }

    const auto data = dataDirectory();
    if (installing) {
        PSECURITY_DESCRIPTOR sd = nullptr;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
                L"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1, &sd, nullptr))
            throw std::runtime_error("Cannot create data directory ACL");
        std::unique_ptr<void, decltype(&LocalFree)> holder(sd, LocalFree);
        SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
        if (!CreateDirectoryW(data.c_str(), &sa) && GetLastError() != ERROR_ALREADY_EXISTS)
            throw std::runtime_error("Cannot create AutoSudo data directory");
    }
    checkObject(data, true, true);
    for (const auto& item : fs::directory_iterator(data))
        checkObject(item.path(), false, true);
}
}
