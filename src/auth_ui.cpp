#include <memory>
#include <windows.h>
#include <string>
#include <vector>

#include <scf_toast.hpp>

#include "auth_ui.hpp"

#pragma comment(linker, "/manifestdependency:\"type='win32' name='Microsoft.Windows.Common-Controls' version='6.0.0.0' processorArchitecture='*' publicKeyToken='6595b64144ccf1df' language='*'\"")

AuthUIType getType(const std::wstring& typestr) {
    for(int w = 0; w != InvalidRequest; w++) {
        if(typestr == AuthUITypeStr[w]) return static_cast<AuthUIType>(w);
    }
    return InvalidRequest; // Invalid type, should not happen
}

static bool hasAdminToken() {
    BOOL isAdmin = FALSE;
    PSID adminGroup = nullptr;

    // Create a SID for the Administrators group.
    SID_IDENTIFIER_AUTHORITY ntAuthority = SECURITY_NT_AUTHORITY;
    if (!AllocateAndInitializeSid(&ntAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID,
                                  DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &adminGroup)) {
        return false;
    }

    // Check if the current token has the admin SID.
    if (!CheckTokenMembership(nullptr, adminGroup, &isAdmin)) {
        isAdmin = FALSE;
    }

    FreeSid(adminGroup);
    return isAdmin == TRUE;
}

static int toast(LPWSTR* argv) {
    scf::claim_notifications(notificationAumid);

    // 未打包的应用只能通过带 AUMID 的开始菜单快捷方式向 shell 表明身份。
    //
    // 每次都重写，而不是"只建不存在的那一份"：一份 shell 没认下的快捷方式会一直躺在
    // 那儿，而重写会重新读一遍。写在 HKCU，不需要提权，只对当前用户生效。
    // register_notifications 会把 AUMID 读回来核对：SetValue/Commit 失败不会吭声，
    // 而没有 AUMID 的快捷方式看上去和正常的一模一样。
    if (!scf::register_notifications(notificationAumid, notificationDisplayName,
                                     notificationShortcutName, L"")) {
        MessageBoxW(nullptr,
                    L"未能创建或验证带有应用程序用户模型 ID（AUMID）的开始菜单快捷方式。\n"
                    L"本次通知未发送。",
                    L"AutoSudo 通知不可用", MB_OK | MB_ICONWARNING | MB_SYSTEMMODAL);
        return 1;
    }

    scf::notification notice;
    notice.title = argv[2];
    notice.body = argv[3];
    notice.tag = L"autosudo-notice";
    notice.group = L"autosudo";
    notice.stay_on_screen = true;   // 这类警告不该自己消失

    const bool shown = scf::show_notification(notificationAumid, notice);

    if (!shown) {
        // 没弹出来不能当作已经说过了：退回一个窗口提示，反正我们就是这个进程。
        MessageBoxW(nullptr, argv[3], argv[2], MB_OK | MB_ICONWARNING | MB_SYSTEMMODAL);
    }

    return shown ? 0 : 1;
}

#ifdef _DEBUG
int previewApproval(std::wstring_view scenario, std::wstring_view theme);
#endif

int WINAPI wWinMain(HINSTANCE, HINSTANCE, PWSTR, int) try {
    constexpr int deny = static_cast<int>(AuthUIResult::Deny);
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    int argc = 0;
    auto argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    std::unique_ptr<void, decltype(&LocalFree)> args(argv, LocalFree);
    if (!argv || argc < 2) return deny;
    const std::wstring_view mode(argv[1]);
    if (mode == L"--toast" && argc == 4) return toast(argv);
#ifdef _DEBUG
    if (mode == L"--preview" && (argc == 3 || argc == 4))
        return previewApproval(argv[2], argc == 4 ? argv[3] : L"");
#endif
    if (mode != L"--confirm-v3" || argc < 8 || !hasAdminToken()) return deny;
    const std::wstring ticks(argv[2]);
    if (ticks.empty() || ticks.find_first_not_of(L"0123456789") != std::wstring::npos) return deny;
    const auto deadline = std::stoull(ticks);
    if (!authui::remainingMs(deadline, GetTickCount64())) return deny;
    ApprovalPrompt prompt{getType(argv[3]), argv[4], argv[5], argv[6], argv[7], {}, deadline};
    if (prompt.reason == InvalidRequest || prompt.target.empty() ||
        (prompt.level != L"USER" && prompt.level != L"ADMIN" && prompt.level != L"SYSTEM")) return deny;
    prompt.arguments.assign(argv + 8, argv + argc);
    return static_cast<int>(showApproval(prompt));
} catch (...) {
    return static_cast<int>(AuthUIResult::Deny);
}
