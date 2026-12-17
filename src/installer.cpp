#include <windows.h>
#include <iostream>

#include <SharedCppLib2/logt.hpp>
#include <SharedCppLib2/platform.hpp>

namespace svc {

// Logging is claimed per function, with LOGT_LOCAL naming it in full. A file-wide signature is
// constructed before main adds the channels, which is how it loses them.

bool InstallService()
{
    LOGT_LOCAL("svc::InstallService");
    SC_HANDLE scm = OpenSCManager(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        logt.error() << "OpenSCManager failed: " << platform::windows::TranslateLastError();
        return false;
    }
    
    wchar_t modulePath[MAX_PATH];
    GetModuleFileName(nullptr, modulePath, MAX_PATH);

    std::wstring servicePath = modulePath;
    size_t lastSlash = servicePath.find_last_of(L"\\/");
    if (lastSlash != std::wstring::npos) {
        // 获取当前目录，然后指向服务端程序
        std::wstring currentDir = servicePath.substr(0, lastSlash + 1);
        servicePath = currentDir + L"AutoSudoSvc.exe";
        
        logt.info() << "Installing service from: " << servicePath;
    } else {
        logt.error() << "Failed to extract directory from module path";
        CloseServiceHandle(scm);
        return false;
    }

    DWORD fileAttr = GetFileAttributes(servicePath.c_str());
    if (fileAttr == INVALID_FILE_ATTRIBUTES) {
        logt.error() << "Service executable not found: " << servicePath;
        CloseServiceHandle(scm);
        return false;
    }
    
    SC_HANDLE service = CreateService(
        scm,
        L"AutoSudoService",
        L"Auto Sudo Service",
        SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS | SERVICE_INTERACTIVE_PROCESS,
        SERVICE_AUTO_START, // 自动启动
        SERVICE_ERROR_NORMAL,
        servicePath.c_str(),
        nullptr,
        nullptr,
        nullptr,
        nullptr,
        nullptr
    );

    // 设置服务描述
    if (service) {
        SERVICE_DESCRIPTION sd = {0};
        WCHAR descp[] = L"Provides sudo-like privilege elevation for Windows applications";
        sd.lpDescription = descp;
        
        ChangeServiceConfig2(
            service,
            SERVICE_CONFIG_DESCRIPTION,
            &sd
        );
    } else {
        logt.error() << "CreateService failed: " << platform::windows::TranslateLastError();
        CloseHandle(scm);
        return false;
    }
    
    logt.info() << "AutoSudo service installed.";
#ifdef AUTOSUDO_GUI
    MessageBox(nullptr,
               L"AutoSudo 服务已安装。\n\n"
               L"请在 Windows 的“服务”中启动“Auto Sudo Service”，或重启计算机以自动启动服务。",
               L"安装 AutoSudo 服务",
               MB_OK | MB_ICONINFORMATION);
#else
    std::cout << "AutoSudo service installed. Run AutoSudo --start to start it." << std::endl;
#endif
    
    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return true;
}

bool UninstallService()
{
    LOGT_LOCAL("svc::UninstallService");
    SC_HANDLE scm = OpenSCManager(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        return false;
    }
    
    SC_HANDLE service = OpenService(scm, L"AutoSudoService", DELETE);
    if (!service) {
        CloseServiceHandle(scm);
        return false;
    }
    
    bool success = DeleteService(service);
    
    logt.info() << (success ? "AutoSudo service marked for deletion." : "Failed to uninstall the AutoSudo service.");

#ifdef AUTOSUDO_GUI
    MessageBox(nullptr,
               success ? L"AutoSudo 服务已标记为删除。" : L"无法卸载 AutoSudo 服务。",
               L"卸载 AutoSudo 服务",
               MB_OK | (success ? MB_ICONINFORMATION : MB_ICONERROR));
#else
    std::cout << (success ? "AutoSudo service marked for deletion." : "Failed to uninstall the AutoSudo service.")
              << std::endl;
#endif

    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return success;
}

bool _StartService()
{
    LOGT_LOCAL("svc::_StartService");
    SC_HANDLE scm = OpenSCManager(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        logt.error() << "OpenSCManager failed: " << platform::windows::TranslateLastError();
        return false;
    }
    
    SC_HANDLE service = OpenService(scm, L"AutoSudoService", SERVICE_START);
    if (!service) {
        logt.error() << "OpenService failed: " << platform::windows::TranslateLastError();
        CloseServiceHandle(scm);
        return false;
    }
    
    bool success = ::StartService(service, 0, nullptr);
    if (success) {
        logt.info() << "AutoSudo service start requested.";
    } else {
        logt.error() << "StartService failed: " << platform::windows::TranslateLastError();
    }

#ifdef AUTOSUDO_GUI
    MessageBox(nullptr,
               success ? L"已提交 AutoSudo 服务的启动请求。" : L"无法启动 AutoSudo 服务。详情请查看日志。",
               L"启动 AutoSudo 服务",
               MB_OK | (success ? MB_ICONINFORMATION : MB_ICONERROR));
#else
    std::cout << (success ? "AutoSudo service start requested." : "Failed to start the AutoSudo service. See the log for details.")
              << std::endl;
#endif
    
    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return success;
}

bool _StopService()
{
    LOGT_LOCAL("svc::_StopService");
    SC_HANDLE scm = OpenSCManager(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        logt.error() << "OpenSCManager failed: " << platform::windows::TranslateLastError();
        return false;
    }
    
    SC_HANDLE service = OpenService(scm, L"AutoSudoService", SERVICE_STOP);
    if (!service) {
        logt.error() << "OpenService failed: " << platform::windows::TranslateLastError();
        CloseServiceHandle(scm);
        return false;
    }
    
    SERVICE_STATUS status;
    bool success = ControlService(service, SERVICE_CONTROL_STOP, &status);
    if (success) {
        logt.info() << "AutoSudo service stop requested.";
    } else {
        logt.error() << "ControlService failed: " << platform::windows::TranslateLastError();
    }

#ifdef AUTOSUDO_GUI
    MessageBox(nullptr,
               success ? L"已提交 AutoSudo 服务的停止请求。" : L"无法停止 AutoSudo 服务。详情请查看日志。",
               L"停止 AutoSudo 服务",
               MB_OK | (success ? MB_ICONINFORMATION : MB_ICONERROR));
#else
    std::cout << (success ? "AutoSudo service stop requested." : "Failed to stop the AutoSudo service. See the log for details.")
              << std::endl;
#endif
    
    CloseServiceHandle(service);
    CloseServiceHandle(scm);
    return success;
}

}
