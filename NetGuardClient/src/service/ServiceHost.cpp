#include "service/ServiceHost.h"

#include <QCoreApplication>
#include <QMetaObject>

#ifdef Q_OS_WIN
#include <windows.h>
#endif

namespace netguard {

namespace {
#ifdef Q_OS_WIN
constexpr const wchar_t* kServiceName = L"NetGuardClientService";
constexpr const wchar_t* kServiceDisplayName = L"NetGuard Client Service";

ServiceHost* g_host = nullptr;
SERVICE_STATUS_HANDLE g_statusHandle = nullptr;
SERVICE_STATUS g_status{};
ServiceHost::RunCallback g_callback;
int g_argc = 0;
char** g_argv = nullptr;

void setServiceState(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHintMs = 0) {
    if (!g_statusHandle) return;
    static DWORD checkPoint = 1;
    g_status.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_status.dwCurrentState = state;
    g_status.dwWin32ExitCode = exitCode;
    g_status.dwWaitHint = waitHintMs;
    if (state == SERVICE_START_PENDING) {
        g_status.dwControlsAccepted = 0;
    } else {
        g_status.dwControlsAccepted = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE;
    }
    if (state == SERVICE_RUNNING || state == SERVICE_STOPPED) {
        g_status.dwCheckPoint = 0;
    } else {
        g_status.dwCheckPoint = checkPoint++;
    }
    SetServiceStatus(g_statusHandle, &g_status);
}

DWORD WINAPI serviceCtrlHandler(DWORD ctrl, DWORD eventType, LPVOID eventData, LPVOID /*context*/) {
    switch (ctrl) {
    case SERVICE_CONTROL_STOP:
    case SERVICE_CONTROL_SHUTDOWN:
        setServiceState(SERVICE_STOP_PENDING, NO_ERROR, 5000);
        if (g_host) {
            QMetaObject::invokeMethod(g_host, &ServiceHost::stopRequested, Qt::QueuedConnection);
        }
        return NO_ERROR;
    case SERVICE_CONTROL_SESSIONCHANGE: {
        quint32 sessionId = 0;
        if (eventData) {
            auto* notif = reinterpret_cast<WTSSESSION_NOTIFICATION*>(eventData);
            sessionId = notif->dwSessionId;
        }
        if (g_host) {
            QMetaObject::invokeMethod(g_host, [eventType, sessionId]() {
                emit g_host->sessionChanged(eventType, sessionId);
            }, Qt::QueuedConnection);
        }
        return NO_ERROR;
    }
    case SERVICE_CONTROL_INTERROGATE:
        return NO_ERROR;
    default:
        return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

void WINAPI serviceMain(DWORD /*dwArgc*/, LPWSTR* /*lpszArgv*/) {
    g_statusHandle = RegisterServiceCtrlHandlerExW(kServiceName, serviceCtrlHandler, nullptr);
    if (!g_statusHandle) {
        return;
    }

    setServiceState(SERVICE_START_PENDING, NO_ERROR, 3000);

    ServiceHost host;
    g_host = &host;

    setServiceState(SERVICE_RUNNING);

    int rc = 0;
    if (g_callback) {
        rc = g_callback(g_argc, g_argv, &host);
    }

    g_host = nullptr;
    setServiceState(SERVICE_STOPPED, static_cast<DWORD>(rc));
}

BOOL WINAPI consoleCtrlHandler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_BREAK_EVENT || ctrlType == CTRL_CLOSE_EVENT || ctrlType == CTRL_SHUTDOWN_EVENT) {
        if (g_host) {
            QMetaObject::invokeMethod(g_host, &ServiceHost::stopRequested, Qt::QueuedConnection);
        }
        return TRUE;
    }
    return FALSE;
}
#endif
} // namespace

ServiceHost::ServiceHost(QObject* parent)
    : QObject(parent) {}

int ServiceHost::run(int argc, char* argv[], RunCallback callback) {
#ifdef Q_OS_WIN
    g_callback = std::move(callback);
    g_argc = argc;
    g_argv = argv;

    SERVICE_TABLE_ENTRYW table[] = {
        {const_cast<LPWSTR>(kServiceName), serviceMain},
        {nullptr, nullptr}
    };

    if (!StartServiceCtrlDispatcherW(table)) {
        const DWORD err = GetLastError();
        if (err == ERROR_FAILED_SERVICE_CONTROLLER_CONNECT) {
            // Console / interactive fallback for local debugging & testing.
            ServiceHost host;
            g_host = &host;
            SetConsoleCtrlHandler(consoleCtrlHandler, TRUE);
            const int rc = g_callback ? g_callback(argc, argv, &host) : 0;
            g_host = nullptr;
            return rc;
        }
        return static_cast<int>(err);
    }
    return 0;
#else
    ServiceHost host;
    return callback ? callback(argc, argv, &host) : 0;
#endif
}

bool ServiceHost::installService(const QString& binaryPath, QString* errorOut) {
#ifdef Q_OS_WIN
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        if (errorOut) *errorOut = QStringLiteral("OpenSCManager failed: %1").arg(GetLastError());
        return false;
    }

    const QString cmdLine = QStringLiteral("\"%1\" --service").arg(binaryPath);
    const std::wstring wCmd = cmdLine.toStdWString();

    SC_HANDLE svc = CreateServiceW(
        scm,
        kServiceName,
        kServiceDisplayName,
        SERVICE_ALL_ACCESS,
        SERVICE_WIN32_OWN_PROCESS,
        SERVICE_AUTO_START,
        SERVICE_ERROR_NORMAL,
        wCmd.c_str(),
        nullptr, nullptr, nullptr, nullptr, nullptr
    );

    if (!svc) {
        const DWORD err = GetLastError();
        if (err == ERROR_SERVICE_EXISTS) {
            svc = OpenServiceW(scm, kServiceName, SERVICE_CHANGE_CONFIG);
            if (svc) {
                ChangeServiceConfigW(
                    svc,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_NORMAL,
                    wCmd.c_str(),
                    nullptr, nullptr, nullptr, nullptr, nullptr, kServiceDisplayName
                );
                CloseServiceHandle(svc);
                CloseServiceHandle(scm);
                return true;
            }
        }
        if (errorOut) *errorOut = QStringLiteral("CreateService failed: %1").arg(err);
        CloseServiceHandle(scm);
        return false;
    }

    // Configure automatic restart on failure
    SC_ACTION actions[3] = {
        {SC_ACTION_RESTART, 1000},
        {SC_ACTION_RESTART, 2000},
        {SC_ACTION_RESTART, 5000}
    };
    SERVICE_FAILURE_ACTIONSW sfa{};
    sfa.dwResetPeriod = 86400;
    sfa.cActions = 3;
    sfa.lpsaActions = actions;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &sfa);

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return true;
#else
    Q_UNUSED(binaryPath);
    Q_UNUSED(errorOut);
    return false;
#endif
}

bool ServiceHost::uninstallService(QString* errorOut) {
#ifdef Q_OS_WIN
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) {
        if (errorOut) *errorOut = QStringLiteral("OpenSCManager failed: %1").arg(GetLastError());
        return false;
    }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | DELETE);
    if (!svc) {
        if (errorOut) *errorOut = QStringLiteral("OpenService failed: %1").arg(GetLastError());
        CloseServiceHandle(scm);
        return false;
    }
    SERVICE_STATUS status{};
    ControlService(svc, SERVICE_CONTROL_STOP, &status);
    const BOOL ok = DeleteService(svc);
    if (!ok && errorOut) {
        *errorOut = QStringLiteral("DeleteService failed: %1").arg(GetLastError());
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok != FALSE;
#else
    Q_UNUSED(errorOut);
    return false;
#endif
}

} // namespace netguard
