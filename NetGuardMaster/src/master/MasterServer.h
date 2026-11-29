#pragma once

#include "common/Crypto.h"
#include "common/Protocol.h"

#include <QDateTime>
#include <QHash>
#include <QObject>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTimer>
#include <QUdpSocket>

namespace netguard {

struct ClientInfo {
    QString clientId;
    QString hostname;
    QString peerAddress;
    NetworkState state = NetworkState::Open;
    QDateTime lastSeen;
};

enum class MasterLogLevel {
    Info,
    Block,
    Allow
};

class MasterServer : public QObject {
    Q_OBJECT
public:
    explicit MasterServer(QObject* parent = nullptr);
    ~MasterServer() override;

    bool start(quint16 tcpPort, quint16 udpPort, const QString& psk, int leaseSec = 180);
    void stop();
    bool isRunning() const { return m_tcpServer.isListening(); }

    void setGlobalBlocked(bool blocked);
    bool setClientBlocked(const QString& clientId, bool blocked);
    int setFilteredBlocked(const QString& query, bool blocked);
    bool isGlobalBlocked() const { return m_globalBlocked; }

    quint16 tcpPort() const { return m_tcpServer.serverPort(); }
    quint16 udpPort() const { return m_udpPort; }
    QList<ClientInfo> clients() const;
    QList<ClientInfo> clientsMatching(const QString& query) const;
    static bool matchesFilter(const ClientInfo& info, const QString& query);

signals:
    void clientsChanged();
    void policyChanged(bool blocked);
    void logMessage(const QString& msg, netguard::MasterLogLevel level = netguard::MasterLogLevel::Info);

private slots:
    void onNewTcpConnection();
    void onClientReadyRead(QTcpSocket* sock);
    void onClientDisconnected(QTcpSocket* sock);
    void onUdpReadyRead();
    void onHeartbeatTick();

private:
    struct ClientSession {
        ClientInfo info;
        FrameBuffer frameBuffer;
    };

    void handleClientMessage(QTcpSocket* sock, const ControlMessage& msg);
    void sendToClient(QTcpSocket* sock, const QString& type, const QJsonObject& payload);
    QString clientKey(const ClientInfo& info) const;

    QTcpServer m_tcpServer;
    QUdpSocket m_udpSocket;
    QTimer m_heartbeatTimer;
    QHash<QTcpSocket*, ClientSession> m_sessions;
    QHash<QString, bool> m_clientPolicies;
    NonceReplayGuard m_replayGuard;
    QString m_psk;
    quint16 m_udpPort = 9999;
    int m_leaseSec = 180;
    bool m_globalBlocked = false;
};

} // namespace netguard
