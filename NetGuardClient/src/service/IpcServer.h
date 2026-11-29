#pragma once

#include "common/Config.h"
#include "common/Protocol.h"

#include <QHash>
#include <QLocalServer>
#include <QLocalSocket>
#include <QObject>

namespace netguard {

class StateMachine;
class UiWatchdog;

class IpcServer : public QObject {
    Q_OBJECT
public:
    IpcServer(const AppConfig& config,
              StateMachine* stateMachine,
              UiWatchdog* watchdog,
              QObject* parent = nullptr);

    bool start(const QString& pipeName = QStringLiteral("NetGuardLocalIpc"));
    void stop();

public slots:
    void setMasterConnected(bool connected);
    void setMasterHost(const QString& host);
    void broadcastState();

private slots:
    void onNewConnection();
    void onClientReadyRead(QLocalSocket* client);
    void onClientDisconnected(QLocalSocket* client);

private:
    void handleClientFrame(QLocalSocket* client, const QByteArray& frame);
    void sendStateTo(QLocalSocket* client);

    AppConfig m_config;
    StateMachine* m_stateMachine = nullptr;
    UiWatchdog* m_watchdog = nullptr;
    QLocalServer m_server;
    QHash<QLocalSocket*, FrameBuffer> m_clients;
    QString m_masterHost;
    bool m_masterConnected = false;
};

} // namespace netguard
