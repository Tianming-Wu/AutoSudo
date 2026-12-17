/*
    This is the definition of Authentication UI related logic.

    The behavior is controlled by two separate policies in the rule
    engine. It is possible that the Auth UI won't show up at all.
*/
#pragma once

#include <string_view>

// The identity a notification is shown under, and the Start menu shortcut that carries it.
//
// The shell reads the AUMID of a notification's sender from that shortcut, so both the
// process showing one and the one that registers it have to agree on these.
constexpr const wchar_t* notificationAumid = L"AutoSudo.Notifications";
constexpr const wchar_t* notificationDisplayName = L"AutoSudo";
constexpr const wchar_t* notificationShortcutName = L"AutoSudo.lnk";

enum AuthUIType : int {
    NoRuleMatched = 0, InsufficientLevel = 1,
};

constexpr const wchar_t* AuthUITypeStr[] = {
    L"NORULEMATCHED", L"INSUFFICIENTLEVEL"
};

inline const wchar_t* permissionLabel(std::wstring_view level)
{
    if (level == L"USER") return L"用户权限";
    if (level == L"ADMIN") return L"管理员权限";
    if (level == L"SYSTEM") return L"SYSTEM 权限";
    return L"未知权限";
}

// 删除相关的逻辑已经移除，它们不会在 AuthUI 中处理。
// 这部分由 RuleEngine API 管理。

enum class AuthUIResult : int {
    Allow = 0,      // 允许/确认
    Deny = 1,       // 拒绝/取消

    Always = 11,    // 总是通过（后续会让这个返回自动添加一条规则）
    Never = 12,     // 永不通过（后续会让这个返回自动添加一条规则）
};
