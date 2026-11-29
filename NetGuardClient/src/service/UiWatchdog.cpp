#include "service/UiWatchdog.h"

#include <QCoreApplication>
#include <QDebug>
#include <QDir>

#ifdef Q_OS_WIN
#include <wtsapi32.h>
#include <userenv.h>
#endif

namespace netguard {

UiWatchdog::UiWatchdog(QObject* parent)
    : QObject(parent) {
    m_pollTimer.setInterval(500);
    connect(&m_pollTimer, &QTimer::timeout, this, &UiWatchdog::checkUiProcess);
}

UiWatchdog::~UiWatchdog() {
    stop();
}

void UiWatchdog::start() {
    m_running = true;
    m_suspended = false;
    m_pollTimer.start();
    checkUiProcess();
}

void UiWatchdog::stop() {
    m_running = false;
    m_pollTimer.stop();
    closeProcessHandle();
}

void UiWatchdog::suspendForAdminExit() {
    qInfo() << "UiWatchdog suspended by admin exit approval";
    m_suspended = true;
    m_pollTimer.stop();
    closeProcessHandle();
}

void UiWatchdog::onSessionChanged(quint32 /*eventType*/, quint32 /*sessionId*/) {
    if (m_running && !m_suspended) {
        checkUiProcess();
    }
}

void UiWatchdog::checkUiProcess() {
    if (!m_running || m_suspended) {
        return;
    }

#ifdef Q_OS_WIN
    const DWORD activeSession = WTSGetActiveConsoleSessionId();
    if (activeSession == 0xFFFFFFFF) {
        return;
    }

    if (isUiRunning()) {
        if (m_uiSessionId == activeSession) {
            return;
        }
        // Session changed; close handle and launch in new active session.
        closeProcessHandle();
    }
    launchUiInActiveSession();
#endif
}

bool UiWatchdog::isUiRunning() const {
#ifdef Q_OS_WIN
    if (!m_uiProcessHandle) {
        return false;
    }
    return WaitForSingleObject(m_uiProcessHandle, 0) == WAIT_TIMEOUT;
#else
    return false;
#endif
}

void UiWatchdog::launchUiInActiveSession() {
#ifdef Q_OS_WIN
    closeProcessHandle();

    const DWORD sessionId = WTSGetActiveConsoleSessionId();
    if (sessionId == 0xFFFFFFFF) {
        return;
    }

    const QString exePath = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
    const QString cmdLineStr = QStringLiteral("\"%1\" --ui").arg(exePath);
    std::wstring cmdLine = cmdLineStr.toStdWString();

    HANDLE userToken = nullptr;
    if (!WTSQueryUserToken(sessionId, &userToken)) {
        const DWORD err = GetLastError();
        if (err == ERROR_PRIVILEGE_NOT_HELD) {
            // Dev/console mode fallback when not running as SYSTEM service.
            STARTUPINFOW si{};
            si.cb = sizeof(si);
            PROCESS_INFORMATION pi{};
            if (CreateProcessW(nullptr, &cmdLine[0], nullptr, nullptr, FALSE, 0, nullptr, nullptr, &si, &pi)) {
                CloseHandle(pi.hThread);
                m_uiProcessHandle = pi.hProcess;
                m_uiSessionId = sessionId;
            }
        }
        return;
    }

    HANDLE primaryToken = nullptr;
    if (!DuplicateTokenEx(userToken, MAXIMUM_ALLOWED, nullptr, SecurityIdentification, TokenPrimary, &primaryToken)) {
        CloseHandle(userToken);
        return;
    }
    CloseHandle(userToken);

    LPVOID envBlock = nullptr;
    CreateEnvironmentBlock(&envBlock, primaryToken, FALSE);

    STARTUPINFOW si{};
    si.cb = sizeof(si);
    si.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");

    PROCESS_INFORMATION pi{};
    const DWORD flags = CREATE_UNICODE_ENVIRONMENT | NORMAL_PRIORITY_CLASS;
    const BOOL ok = CreateProcessAsUserW(
        primaryToken,
        nullptr,
        &cmdLine[0],
        nullptr,
        nullptr,
        FALSE,
        flags,
        envBlock,
        nullptr,
        &si,
        &pi
    );

    if (envBlock) {
        DestroyEnvironmentBlock(envBlock);
    }
    CloseHandle(primaryToken);

    if (ok) {
        CloseHandle(pi.hThread);
        m_uiProcessHandle = pi.hProcess;
        m_uiSessionId = sessionId;
        qInfo() << "Launched UI process in session" << sessionId << "PID:" << pi.dwProcessId;
    } else {
        qWarning() << "CreateProcessAsUserW failed:" << GetLastError();
    }
#endif
}

void UiWatchdog::closeProcessHandle() {
#ifdef Q_OS_WIN
    if (m_uiProcessHandle) {
        CloseHandle(m_uiProcessHandle);
        m_uiProcessHandle = nullptr;
    }
    m_uiSessionId = 0xFFFFFFFF;
#endif
}

} // namespace netguard
