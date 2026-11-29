#pragma once

#include "common/Protocol.h"

#include <QMainWindow>
#include <QPixmap>
#include <QSystemTrayIcon>

class QCloseEvent;
class QLabel;

namespace netguard {

class IpcClient;

class TrayAndWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit TrayAndWindow(IpcClient* ipc, QWidget* parent = nullptr);

    void allowAdminExitAndQuit();

protected:
    void closeEvent(QCloseEvent* event) override;

private slots:
    void onStateUpdated(netguard::NetworkState state, bool masterConnected, const QString& message);
    void onIpcConnectedChanged(bool connected);
    void onTrayActivated(QSystemTrayIcon::ActivationReason reason);
    void onAdminExitTriggered();

private:
    QIcon createTrayAvatarIcon(NetworkState state) const;
    void applyStateVisuals(NetworkState state, bool masterConnected);
    void setupUi();
    void setupTray();

    IpcClient* m_ipc = nullptr;
    QSystemTrayIcon* m_trayIcon = nullptr;
    QPixmap m_openPixmap;
    QPixmap m_blockedPixmap;

    QLabel* m_mascotLabel = nullptr;
    QLabel* m_statusBadge = nullptr;
    QLabel* m_detailLabel = nullptr;
    QLabel* m_masterLabel = nullptr;
    QLabel* m_ipcLabel = nullptr;

    NetworkState m_currentState = NetworkState::Open;
    bool m_masterConnected = false;
    bool m_adminExitApproved = false;
};

} // namespace netguard
