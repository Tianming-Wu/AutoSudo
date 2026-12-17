#include "authui.hpp"

#include "auth_ui.hpp"
#include "wintoken.hpp"

#include <SharedCppLib2/platform.hpp>
#include <SharedCppLib2/platform_windows.hpp>
#include <SharedCppLib2/string.hpp>
#include <SharedCppLib2/logt.hpp>

#include <windows.h>
#include <userenv.h>
#include <wtsapi32.h>

#include <string>

// Logging is claimed per function, with LOGT_LOCAL naming it in full. A file-wide signature is
// constructed before main adds the channels, which is how it loses them.

namespace authui {

namespace {

// The name a permission level goes by in the dialog. A lookup with a fallback, not an index:
// PermissionLevel has more values than the three that have a name, and the array this used
// to index had exactly three entries.
const wchar_t* levelName(PermissionLevel level)
{
    switch(level) {
    case PermissionLevel::User:   return L"USER";
    case PermissionLevel::Admin:  return L"ADMIN";
    case PermissionLevel::System: return L"SYSTEM";
    default:                      return L"UNKNOWN";
    }
}

// The same for the kind of confirmation. This one is only ever called with a constant, and
// it stays a lookup for the same reason as the one above.
const wchar_t* authUITypeName(AuthUIType type)
{
    switch(type) {
    case AuthUIType::NoRuleMatched:     return L"NORULEMATCHED";
    case AuthUIType::InsufficientLevel: return L"INSUFFICIENTLEVEL";
    default:                            return L"NORULEMATCHED";
    }
}

// The name a permission level goes by in front of the user. The dialog takes the short
// upper case one; a notification has room to say what it means.
const wchar_t* levelNameForUser(PermissionLevel level)
{
    switch(level) {
    case PermissionLevel::User:   return L"用户级";
    case PermissionLevel::Admin:  return L"管理员级";
    case PermissionLevel::System: return L"SYSTEM";
    default:                      return L"未知级别";
    }
}

std::wstring describeCaller(const callerid::CallerInfo& caller)
{
    if (!caller.identified) {
        return L"无法读取（连接的对端令牌读不出来）";
    }

    return scl2::str_to_wstr(caller.describe());
}

// One argument of a command line AuthUI will parse with CommandLineToArgvW: wrapped in
// quotes, with the quotes inside it and the backslashes in front of them escaped. A path or
// a message can end with a backslash, which would otherwise swallow the closing quote.
std::wstring quoteArgument(const std::wstring& argument)
{
    std::wstring quoted = L"\"";

    size_t backslashes = 0;
    for (const wchar_t c : argument) {
        if (c == L'\\') {
            ++backslashes;
            continue;
        }

        if (c == L'"') {
            quoted.append(backslashes * 2 + 1, L'\\');
            quoted += L'"';
        } else {
            quoted.append(backslashes, L'\\');
            quoted += c;
        }

        backslashes = 0;
    }

    quoted.append(backslashes * 2, L'\\');
    quoted += L'"';
    return quoted;
}

// The token AuthUI is started with. It is the administrator one: the dialog has to outrank
// the process it is asking about, and AuthUI refuses to run as anything else.
//
// getAdminToken() reads the session and the user out of the request, so a request-shaped
// placeholder is used when all that is known is a session.
HANDLE adminTokenForSession(DWORD sessionId)
{
    AutoSudoRequest placeholder;    // only the session matters to the token lookup
    placeholder.targetSessionId = sessionId;
    return wintoken::getAdminToken(placeholder);
}

// Start AuthUI with that command line, in that session.
//
// waitForExit turns it into a question: the exit code is what AuthUI answered with, and a
// dialog that never answers is ended and counted as a refusal.
bool launchInSession(DWORD sessionId, const std::wstring& commandLine,
                     bool waitForExit, DWORD* exitCode)
{
    LOGT_LOCAL("authui::launchInSession");

    STARTUPINFO startup = {0};
    startup.cb = sizeof(STARTUPINFO);

    PROCESS_INFORMATION process = {0};
    BOOL started = FALSE;
    DWORD launchError = ERROR_SUCCESS;

    if (wintoken::isNonServiceMode()) {
        // A debug run is not a service: there is no session 0 to move a token into, and the
        // process already runs as the user, so there is nothing to hand over either. AuthUI
        // is started the ordinary way - which also means the isolation a service gives the
        // dialog is not in place, and that is worth saying out loud rather than leaving it
        // to be discovered.
        logt.warn() << "Starting AuthUI without a token: this is a debug run, so the UI "
                       "isolation a service gets is not in place.";

        started = CreateProcessW(nullptr, const_cast<LPWSTR>(commandLine.c_str()),
                                 nullptr, nullptr, FALSE, 0, nullptr, nullptr,
                                 &startup, &process);
        if (!started) {
            launchError = GetLastError();
        }
    } else {
        HANDLE token = adminTokenForSession(sessionId);
        if (token == nullptr) {
            logt.error() << "Failed to get an administrator token for session " << sessionId << ".";
            return false;
        }

        if (!SetTokenInformation(token, TokenSessionId, &sessionId, sizeof(sessionId))) {
            logt.error() << "SetTokenInformation failed: " << platform::windows::TranslateLastError();
            CloseHandle(token);
            return false;
        }

        // Changing the token and session does not replace the service's environment.
        LPVOID environment = nullptr;
        if (!CreateEnvironmentBlock(&environment, token, FALSE)) {
            logt.warn() << "Failed to create the AuthUI environment for session " << sessionId
                        << ": " << platform::windows::TranslateLastError();
        }

        started = CreateProcessAsUser(token, nullptr, const_cast<LPWSTR>(commandLine.c_str()),
                                      nullptr, nullptr, FALSE,
                                      environment ? CREATE_UNICODE_ENVIRONMENT : 0, environment, nullptr,
                                      &startup, &process);
        if (!started) {
            launchError = GetLastError();
        }
        if (environment != nullptr) {
            DestroyEnvironmentBlock(environment);
        }
        CloseHandle(token);
    }

    if (!started) {
        logt.error() << "Failed to start AuthUI: " << platform::windows::TranslateError(launchError);
        return false;
    }

    if (waitForExit) {
        if (WaitForSingleObject(process.hProcess, confirmationTimeoutMs) == WAIT_TIMEOUT) {
            // A dialog nobody answers is not a yes.
            logt.warn() << "The confirmation UI did not answer in time, ending it.";
            TerminateProcess(process.hProcess, 1);
            WaitForSingleObject(process.hProcess, 1000);
        }

        DWORD code = static_cast<DWORD>(AuthUIResult::Deny);
        GetExitCodeProcess(process.hProcess, &code);
        if (exitCode != nullptr) {
            *exitCode = code;
        }
    }

    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
    return true;
}

} // namespace

int confirm(const AutoSudoRequest& context, AuthUIType type, const callerid::CallerInfo* caller)
{
    LOGT_LOCAL("authui::confirm");

    std::wstring commandLine = (platform::executable_dir() / L"AuthUI.exe").wstring()
        + L" " + authUITypeName(type)
        + L" " + levelName(context.requestedPermissionLevel)
        + L" " + quoteArgument(context.executableFullPath);

    if (caller != nullptr) {
        commandLine += L" " + quoteArgument(describeCaller(*caller));
    }

    logt.debug() << "Auth UI command: " << commandLine;

    DWORD exitCode = static_cast<DWORD>(AuthUIResult::Deny);
    if (!launchInSession(context.targetSessionId, commandLine, true, &exitCode)) {
        return static_cast<int>(AuthUIResult::Deny);
    }

    logt.info() << "Confirmation UI result: " << exitCode;
    return static_cast<int>(exitCode);
}

bool notify(const std::wstring& title, const std::wstring& body)
{
    LOGT_LOCAL("authui::notify");
    const DWORD sessionId = WTSGetActiveConsoleSessionId();
    if (sessionId == 0xFFFFFFFF) {
        logt.warn() << "There is no console session to notify, dropping: " << title;
        return false;
    }

    return notify(sessionId, title, body);
}

bool notify(DWORD sessionId, const std::wstring& title, const std::wstring& body)
{
    LOGT_LOCAL("authui::notify");

    // Notifications belong to a session, and the service runs in session 0, which has none -
    // so AuthUI shows it where the user is. Nothing waits: the notification outlives both
    // processes.
    const std::wstring commandLine = (platform::executable_dir() / L"AuthUI.exe").wstring()
        + L" --toast " + quoteArgument(title) + L" " + quoteArgument(body);

    logt.debug() << "Notification command: " << commandLine;

    return launchInSession(sessionId, commandLine, false, nullptr);
}

bool notifyAutoApproved(const std::wstring& executable, PermissionLevel level,
                        const callerid::CallerInfo& caller)
{
    const std::wstring body = executable
        + L"\n允许至：" + levelNameForUser(level)
        + L"\n\n发起进程：" + describeCaller(caller);

    return notify(L"AutoSudo：已自动通过", body);
}

} // namespace authui
