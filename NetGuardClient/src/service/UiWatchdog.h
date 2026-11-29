#pragma once

#include <QObject>
#include <QTimer>

#ifdef Q_OS_WIN
#include <windows.h>
#endif

namespace netguard {

class UiWatchdog : public QObject {
    Q_OBJECT
public:
    explicit UiWatchdog(QObject* parent = nullptr);
    ~UiWatchdog() override;

    void start();
    void stop();
    void suspendForAdminExit();
    void onSessionChanged(quint32 eventType, quint32 sessionId);

private slots:
    void checkUiProcess();

private:
    bool isUiRunning() const;
    void launchUiInActiveSession();
    void closeProcessHandle();

    QTimer m_pollTimer;
    bool m_running = false;
    bool m_suspended = false;
#ifdef Q_OS_WIN
    HANDLE m_uiProcessHandle = nullptr;
    DWORD m_uiSessionId = 0xFFFFFFFF;
#endif
};

} // namespace netguard
