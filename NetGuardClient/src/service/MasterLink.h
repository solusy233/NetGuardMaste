#pragma once

#include "common/Config.h"
#include "common/Crypto.h"
#include "common/Protocol.h"

#include <QObject>
#include <QTcpSocket>
#include <QTimer>

namespace netguard {

class DiscoveryClient;
class StateMachine;

class MasterLink : public QObject {
    Q_OBJECT
public:
    MasterLink(const AppConfig& config,
               StateMachine* stateMachine,
               QObject* parent = nullptr);

    void start();
    void stop();
    bool isConnected() const;
    QString connectedMasterHost() const { return isConnected() ? m_currentHost : QString(); }

signals:
    void connectionChanged(bool connected);
    void masterHostChanged(const QString& host);

private slots:
    void onMasterFound(const QString& host, quint16 port);
    void onDiscoveryFailed();
    void onSocketConnected();
    void onSocketDisconnected();
    void onSocketReadyRead();
    void onSocketError(QAbstractSocket::SocketError err);
    void onHandshakeTimeout();
    void onHeartbeatTick();
    void onStateChanged(netguard::NetworkState newState);

private:
    void fallbackToDiscovery();
    void scheduleReconnect();
    void sendSignedMessage(const QString& type, const QJsonObject& payload);
    void handleIncomingMessage(const ControlMessage& msg);
    QString machineClientId() const;

    AppConfig m_config;
    StateMachine* m_stateMachine = nullptr;
    DiscoveryClient* m_discovery = nullptr;
    QTcpSocket m_socket;
    FrameBuffer m_frameBuffer;
    NonceReplayGuard m_replayGuard;
    QTimer m_handshakeTimer;
    QTimer m_heartbeatTimer;
    QTimer m_reconnectTimer;
    QString m_currentHost;
    int m_backoffMs = 2000;
    bool m_running = false;
    bool m_handshakeVerified = false;
};

} // namespace netguard
