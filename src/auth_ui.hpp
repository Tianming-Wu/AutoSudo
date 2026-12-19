#pragma once

#include <string_view>
#include <string>
#include <vector>

// The identity a notification is shown under, and the Start menu shortcut that carries it.
//
// The shell reads the AUMID of a notification's sender from that shortcut, so both the
// process showing one and the one that registers it have to agree on these.
constexpr const wchar_t* notificationAumid = L"AutoSudo.Notifications";
constexpr const wchar_t* notificationDisplayName = L"AutoSudo";
constexpr const wchar_t* notificationShortcutName = L"AutoSudo.lnk";

enum AuthUIType : int {
    NoRuleMatched = 0, InsufficientLevel = 1, HashMismatch = 2, InvalidRequest,
};

constexpr const wchar_t* AuthUITypeStr[] = {
    L"NORULEMATCHED", L"INSUFFICIENTLEVEL", L"HASHMISMATCH"
};

inline const wchar_t* permissionLabel(std::wstring_view level)
{
    if (level == L"USER") return L"用户权限";
    if (level == L"ADMIN") return L"管理员权限";
    if (level == L"SYSTEM") return L"SYSTEM 权限";
    return L"未知权限";
}

// Neither an ordinary successful exit nor a legacy response grants approval.
enum class AuthUIResult : int { Deny = 1, Allow = 0x4153 };

struct ApprovalPrompt {
    AuthUIType reason;
    std::wstring level, target, caller, directory;
    std::vector<std::wstring> arguments;
};

constexpr bool explicitApproval(bool completed, unsigned long code) {
    return completed && code == static_cast<unsigned long>(AuthUIResult::Allow);
}

AuthUIResult showApproval(const ApprovalPrompt& prompt, bool preview = false);
