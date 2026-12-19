#include "auth_ui.hpp"
#include <windows.h>
#include <micula/theme.h>

int previewApproval(std::wstring_view scenario, std::wstring_view theme) {
    if (theme == L"--dark") micula::Theme(micula::ThemeMode::Dark);
    else if (theme == L"--light") micula::Theme(micula::ThemeMode::Light);
    else if (!theme.empty()) return static_cast<int>(AuthUIResult::Deny);
    ApprovalPrompt sample{NoRuleMatched, L"ADMIN", LR"(C:\Program Files\Example\Example.exe)",
        LR"(pid 2048 (C:\Program Files\AutoSudo\AutoSudo.exe))", LR"(C:\Projects\Example)",
        {L"--open", L"example file.txt"}};
    if (scenario == L"hash-mismatch") sample.reason = HashMismatch;
    else if (scenario == L"system") sample.level = L"SYSTEM";
    else if (scenario == L"insufficient-level") sample.reason = InsufficientLevel;
    else if (scenario != L"normal") return static_cast<int>(AuthUIResult::Deny);
    sample.deadline = GetTickCount64() + authui::confirmationTimeoutMs;
    showApproval(sample, true);
    return static_cast<int>(AuthUIResult::Deny);
}
