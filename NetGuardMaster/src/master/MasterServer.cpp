#include "master/MasterServer.h"

#include <QHostAddress>

#include <algorithm>

namespace netguard {

MasterServer::MasterServer(QObject* parent)
    : QObject(parent) {
    m_heartbeatTimer.setInterval(30000);
    connect(&m_tcpServer, &QTcpServer::newConnection, this, &MasterServer::onNewTcpConnection);
    connect(&m_udpSocket, &QUdpSocket::readyRead, this, &MasterServer::onUdpReadyRead);
    connect(&m_heartbeatTimer, &QTimer::timeout, this, &MasterServer::onHeartbeatTick);
}

MasterServer::~MasterServer() {
    stop();
}

bool MasterServer::start(quint16 tcpPort, quint16 udpPort, const QString& psk, int leaseSec) {
    stop();
    m_psk = psk;
    m_udpPort = udpPort;
    m_leaseSec = qMax(10, leaseSec);

    if (!m_tcpServer.listen(QHostAddress::AnyIPv4, tcpPort)) {
        emit logMessage(QStringLiteral("TCP 监听失败 (%1): %2").arg(tcpPort).arg(m_tcpServer.errorString()),
                        MasterLogLevel::Block);
        return false;
    }

    if (!m_udpSocket.bind(QHostAddress::AnyIPv4, udpPort, QUdpSocket::ShareAddress | QUdpSocket::ReuseAddressHint)) {
        emit logMessage(QStringLiteral("UDP 发现端口绑定失败 (%1): %2").arg(udpPort).arg(m_udpSocket.errorString()),
                        MasterLogLevel::Block);
    }

    m_heartbeatTimer.start();
    emit logMessage(QStringLiteral("主控服务已启动：TCP %1，UDP 广播 %2（默认放行模式）")
                    .arg(m_tcpServer.serverPort()).arg(udpPort),
                    MasterLogLevel::Info);
    return true;
}

void MasterServer::stop() {
    m_heartbeatTimer.stop();
    if (m_udpSocket.state() != QAbstractSocket::UnconnectedState) {
        m_udpSocket.close();
    }
    for (auto it = m_sessions.begin(); it != m_sessions.end(); ++it) {
        it.key()->disconnect();
        it.key()->close();
        it.key()->deleteLater();
    }
    m_sessions.clear();
    m_clientPolicies.clear();
    if (m_tcpServer.isListening()) {
        m_tcpServer.close();
        emit logMessage(QStringLiteral("控制端已停止"));
    }
    emit clientsChanged();
}

void MasterServer::setGlobalBlocked(bool blocked) {
    m_globalBlocked = blocked;
    m_clientPolicies.clear();
    const QString type = blocked ? QStringLiteral("CMD_BLOCK") : QStringLiteral("CMD_ALLOW");
    const QJsonObject payload{{QStringLiteral("lease_sec"), m_leaseSec}};

    for (auto it = m_sessions.begin(); it != m_sessions.end(); ++it) {
        sendToClient(it.key(), type, payload);
    }

    emit policyChanged(blocked);
    emit logMessage(blocked
        ? QStringLiteral("已向 %1 台在线学生机下发禁用外网指令 (CMD_BLOCK)").arg(m_sessions.size())
        : QStringLiteral("已向 %1 台在线学生机下发恢复联网指令 (CMD_ALLOW)").arg(m_sessions.size()),
        blocked ? MasterLogLevel::Block : MasterLogLevel::Allow);
}

bool MasterServer::setClientBlocked(const QString& clientId, bool blocked) {
    if (clientId.isEmpty()) {
        return false;
    }

    m_clientPolicies.insert(clientId, blocked);
    const QString type = blocked ? QStringLiteral("CMD_BLOCK") : QStringLiteral("CMD_ALLOW");
    const QJsonObject payload{{QStringLiteral("lease_sec"), m_leaseSec}};

    int matched = 0;
    QString label = clientId;
    for (auto it = m_sessions.begin(); it != m_sessions.end(); ++it) {
        const ClientInfo& info = it.value().info;
        if (clientKey(info) == clientId || info.clientId == clientId) {
            sendToClient(it.key(), type, payload);
            if (!info.hostname.isEmpty()) {
                label = QStringLiteral("%1 (%2)").arg(info.hostname, info.peerAddress);
            } else if (!info.peerAddress.isEmpty()) {
                label = info.peerAddress;
            }
            ++matched;
        }
    }

    if (matched > 0) {
        emit logMessage(blocked
            ? QStringLiteral("已对学生机 %1 单独下发禁用外网指令 (CMD_BLOCK)").arg(label)
            : QStringLiteral("已对学生机 %1 单独下发恢复联网指令 (CMD_ALLOW)").arg(label),
            blocked ? MasterLogLevel::Block : MasterLogLevel::Allow);
    }
    return matched > 0;
}

int MasterServer::setFilteredBlocked(const QString& query, bool blocked) {
    const QList<ClientInfo> targets = clientsMatching(query);
    int affected = 0;
    for (const ClientInfo& c : targets) {
        if (setClientBlocked(clientKey(c), blocked)) {
            ++affected;
        }
    }
    return affected;
}

bool MasterServer::matchesFilter(const ClientInfo& info, const QString& query) {
    const QString q = query.trimmed();
    if (q.isEmpty()) {
        return true;
    }

    if (q.contains(QLatin1Char('/'))) {
        const auto subnet = QHostAddress::parseSubnet(q);
        if (!subnet.first.isNull() && subnet.second >= 0) {
            const QHostAddress peer(info.peerAddress);
            if (!peer.isNull() && peer.isInSubnet(subnet)) {
                return true;
            }
        }
    }

    return info.peerAddress.contains(q, Qt::CaseInsensitive) ||
           info.hostname.contains(q, Qt::CaseInsensitive) ||
           info.clientId.contains(q, Qt::CaseInsensitive);
}

QList<ClientInfo> MasterServer::clientsMatching(const QString& query) const {
    const QList<ClientInfo> all = clients();
    if (query.trimmed().isEmpty()) {
        return all;
    }
    QList<ClientInfo> out;
    for (const ClientInfo& info : all) {
        if (matchesFilter(info, query)) {
            out.append(info);
        }
    }
    return out;
}

QList<ClientInfo> MasterServer::clients() const {
    QList<ClientInfo> list;
    list.reserve(m_sessions.size());
    for (auto it = m_sessions.cbegin(); it != m_sessions.cend(); ++it) {
        list.append(it.value().info);
    }
    std::sort(list.begin(), list.end(), [](const ClientInfo& a, const ClientInfo& b) {
        const QString ka = a.hostname + QLatin1Char('|') + a.clientId + QLatin1Char('|') + a.peerAddress;
        const QString kb = b.hostname + QLatin1Char('|') + b.clientId + QLatin1Char('|') + b.peerAddress;
        return ka.compare(kb, Qt::CaseInsensitive) < 0;
    });
    return list;
}

QString MasterServer::clientKey(const ClientInfo& info) const {
    return !info.clientId.isEmpty() ? info.clientId : info.peerAddress;
}

void MasterServer::onNewTcpConnection() {
    while (QTcpSocket* sock = m_tcpServer.nextPendingConnection()) {
        ClientSession session;
        bool okV4 = false;
        const quint32 ipv4 = sock->peerAddress().toIPv4Address(&okV4);
        session.info.peerAddress = okV4 ? QHostAddress(ipv4).toString() : sock->peerAddress().toString();
        session.info.lastSeen = QDateTime::currentDateTime();
        m_sessions.insert(sock, session);

        connect(sock, &QTcpSocket::readyRead, this, [this, sock]() {
            onClientReadyRead(sock);
        });
        connect(sock, &QTcpSocket::disconnected, this, [this, sock]() {
            onClientDisconnected(sock);
        });

        emit logMessage(QStringLiteral("学生机接入：%1").arg(session.info.peerAddress));
        emit clientsChanged();
    }
}

void MasterServer::onClientReadyRead(QTcpSocket* sock) {
    if (!m_sessions.contains(sock)) return;
    ClientSession& session = m_sessions[sock];
    session.frameBuffer.append(sock->readAll());

    QByteArray frame;
    while (session.frameBuffer.nextFrame(&frame)) {
        ControlMessage msg;
        if (!ControlMessage::fromJsonBytes(frame, &msg)) {
            continue;
        }
        handleClientMessage(sock, msg);
    }
}

void MasterServer::onClientDisconnected(QTcpSocket* sock) {
    if (m_sessions.contains(sock)) {
        const ClientInfo info = m_sessions.value(sock).info;
        m_sessions.remove(sock);
        emit logMessage(QStringLiteral("学生机离线：%1 (%2)")
                        .arg(info.hostname.isEmpty() ? info.peerAddress : info.hostname, info.peerAddress));
        emit clientsChanged();
    }
    sock->deleteLater();
}

void MasterServer::handleClientMessage(QTcpSocket* sock, const ControlMessage& msg) {
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    if (!m_replayGuard.checkAndRecord(msg.nonce, now) ||
        !Crypto::verifyHmacHex(m_psk, msg.type, msg.ts, msg.nonce, msg.payload, msg.sig)) {
        emit logMessage(QStringLiteral("拒绝未通过验签/防重放的消息：%1").arg(msg.type));
        return;
    }

    if (!Crypto::isTimestampValid(msg.ts, now, 30)) {
        if (msg.type == QLatin1String("HELLO")) {
            const QJsonObject syncPayload{
                {QStringLiteral("reply_to_nonce"), msg.nonce},
                {QStringLiteral("master_ts"), now}
            };
            sendToClient(sock, QStringLiteral("TIME_SYNC"), syncPayload);
            emit logMessage(QStringLiteral("学生机时钟偏差超过 30 秒，已发送校时挑战 (%1)")
                            .arg(m_sessions.contains(sock) ? m_sessions.value(sock).info.peerAddress : QString()),
                            MasterLogLevel::Info);
        } else {
            emit logMessage(QStringLiteral("拒绝时间偏差超过 30 秒的报文：%1").arg(msg.type));
        }
        return;
    }

    if (!m_sessions.contains(sock)) return;
    ClientInfo& info = m_sessions[sock].info;
    info.lastSeen = QDateTime::currentDateTime();

    if (msg.payload.contains(QStringLiteral("client_id"))) {
        info.clientId = msg.payload.value(QStringLiteral("client_id")).toString();
    }
    if (msg.payload.contains(QStringLiteral("hostname"))) {
        info.hostname = msg.payload.value(QStringLiteral("hostname")).toString();
    }
    if (msg.payload.contains(QStringLiteral("state"))) {
        info.state = networkStateFromString(msg.payload.value(QStringLiteral("state")).toString());
    }

    if (msg.type == QLatin1String("HELLO")) {
        const QString key = clientKey(info);
        const bool effectiveBlocked = m_clientPolicies.contains(key)
            ? m_clientPolicies.value(key)
            : m_globalBlocked;
        const QJsonObject reply{
            {QStringLiteral("state"), effectiveBlocked ? QStringLiteral("BLOCKED") : QStringLiteral("OPEN")},
            {QStringLiteral("lease_sec"), m_leaseSec}
        };
        sendToClient(sock, QStringLiteral("HELLO"), reply);
        emit logMessage(QStringLiteral("学生机上线对齐策略：%1 -> %2")
                        .arg(info.hostname.isEmpty() ? info.peerAddress : info.hostname,
                             effectiveBlocked ? QStringLiteral("BLOCKED") : QStringLiteral("OPEN")),
                        effectiveBlocked ? MasterLogLevel::Block : MasterLogLevel::Allow);
    } else if (msg.type == QLatin1String("HEARTBEAT")) {
        sendToClient(sock, QStringLiteral("HEARTBEAT"), {{QStringLiteral("lease_sec"), m_leaseSec}});
    }

    emit clientsChanged();
}

void MasterServer::onUdpReadyRead() {
    while (m_udpSocket.hasPendingDatagrams()) {
        QByteArray datagram;
        datagram.resize(static_cast<int>(m_udpSocket.pendingDatagramSize()));
        QHostAddress sender;
        quint16 senderPort = 0;
        m_udpSocket.readDatagram(datagram.data(), datagram.size(), &sender, &senderPort);

        ControlMessage msg;
        if (!ControlMessage::fromJsonBytes(datagram, &msg)) {
            continue;
        }
        const qint64 now = QDateTime::currentSecsSinceEpoch();
        if (!m_replayGuard.checkAndRecord(msg.nonce, now) ||
            !Crypto::verifyHmacHex(m_psk, msg.type, msg.ts, msg.nonce, msg.payload, msg.sig)) {
            continue;
        }
        // Allow DISCOVER even with clock skew since reply_to_nonce binds response to fresh client challenge.
        if (msg.type == QLatin1String("DISCOVER")) {
            // Strictly only include service port (plus challenge nonce echo); client reads IP from UDP source header.
            const ControlMessage reply = ControlMessage::createSigned(
                QStringLiteral("BEACON_REPLY"),
                QJsonObject{
                    {QStringLiteral("port"), static_cast<int>(m_tcpServer.serverPort())},
                    {QStringLiteral("reply_to_nonce"), msg.nonce}
                },
                m_psk
            );
            m_udpSocket.writeDatagram(reply.toJsonBytes(), sender, senderPort);
        }
    }
}

void MasterServer::onHeartbeatTick() {
    if (m_sessions.isEmpty()) return;
    const QJsonObject payload{{QStringLiteral("lease_sec"), m_leaseSec}};
    for (auto it = m_sessions.begin(); it != m_sessions.end(); ++it) {
        sendToClient(it.key(), QStringLiteral("HEARTBEAT"), payload);
    }
}

void MasterServer::sendToClient(QTcpSocket* sock, const QString& type, const QJsonObject& payload) {
    if (!sock || sock->state() != QAbstractSocket::ConnectedState) return;
    const ControlMessage msg = ControlMessage::createSigned(type, payload, m_psk);
    sock->write(msg.toFramedBytes());
    sock->flush();
}

} // namespace netguard
