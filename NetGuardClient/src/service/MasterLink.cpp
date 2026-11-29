#include "service/MasterLink.h"
#include "service/DiscoveryClient.h"
#include "service/StateMachine.h"

#include <QDateTime>
#include <QDebug>
#include <QSysInfo>
#include <QUuid>
#include <QVariant>

namespace netguard {

MasterLink::MasterLink(const AppConfig& config,
                       StateMachine* stateMachine,
                       QObject* parent)
    : QObject(parent)
    , m_config(config)
    , m_stateMachine(stateMachine)
    , m_discovery(new DiscoveryClient(config, this)) {
    m_handshakeTimer.setInterval(2500);
    m_handshakeTimer.setSingleShot(true);
    m_heartbeatTimer.setInterval(15000);
    m_reconnectTimer.setSingleShot(true);

    connect(m_discovery, &DiscoveryClient::masterFound, this, &MasterLink::onMasterFound);
    connect(m_discovery, &DiscoveryClient::discoveryFailed, this, &MasterLink::onDiscoveryFailed);

    connect(&m_socket, &QTcpSocket::connected, this, &MasterLink::onSocketConnected);
    connect(&m_socket, &QTcpSocket::disconnected, this, &MasterLink::onSocketDisconnected);
    connect(&m_socket, &QTcpSocket::readyRead, this, &MasterLink::onSocketReadyRead);
    connect(&m_socket, &QTcpSocket::errorOccurred, this, &MasterLink::onSocketError);

    connect(&m_handshakeTimer, &QTimer::timeout, this, &MasterLink::onHandshakeTimeout);
    connect(&m_heartbeatTimer, &QTimer::timeout, this, &MasterLink::onHeartbeatTick);
    connect(&m_reconnectTimer, &QTimer::timeout, this, [this]() {
        if (m_running) {
            m_discovery->startDiscovery();
        }
    });

    if (m_stateMachine) {
        connect(m_stateMachine, &StateMachine::stateChanged, this, &MasterLink::onStateChanged);
    }
}

void MasterLink::start() {
    m_running = true;
    m_backoffMs = 2000;
    m_discovery->startDiscovery();
}

void MasterLink::stop() {
    m_running = false;
    m_handshakeVerified = false;
    m_handshakeTimer.stop();
    m_heartbeatTimer.stop();
    m_reconnectTimer.stop();
    m_discovery->stopDiscovery();
    if (m_socket.state() != QAbstractSocket::UnconnectedState) {
        m_socket.disconnectFromHost();
        if (m_socket.state() != QAbstractSocket::UnconnectedState) {
            m_socket.abort();
        }
    }
}

bool MasterLink::isConnected() const {
    return m_socket.state() == QAbstractSocket::ConnectedState && m_handshakeVerified;
}

void MasterLink::onMasterFound(const QString& host, quint16 port) {
    if (!m_running) return;
    qInfo() << "Connecting to master" << host << ":" << port;
    m_currentHost = host;
    if (m_discovery->discoveredTimeOffsetSec() != 0 && m_timeOffsetSec == 0) {
        m_timeOffsetSec = m_discovery->discoveredTimeOffsetSec();
    }
    m_handshakeVerified = false;
    m_handshakeTimer.stop();
    m_frameBuffer = FrameBuffer{};
    m_socket.abort();
    m_socket.connectToHost(host, port);
}

void MasterLink::onDiscoveryFailed() {
    if (!m_running) return;
    scheduleReconnect();
}

void MasterLink::sendHello() {
    const QJsonObject helloPayload{
        {QStringLiteral("client_id"), machineClientId()},
        {QStringLiteral("hostname"), QSysInfo::machineHostName()},
        {QStringLiteral("state"), networkStateToString(m_stateMachine->state())},
        {QStringLiteral("lease_sec"), m_config.leaseTimeoutSec}
    };
    ControlMessage msg;
    msg.type = QStringLiteral("HELLO");
    msg.ts = localClockNowSec() + m_timeOffsetSec;
    msg.nonce = QUuid::createUuid().toString(QUuid::WithoutBraces);
    msg.payload = helloPayload;
    msg.sig = Crypto::computeHmacHex(m_config.pskHmac, msg.type, msg.ts, msg.nonce, msg.payload);
    m_lastHelloNonce = msg.nonce;
    m_socket.write(msg.toFramedBytes());
    m_socket.flush();
}

void MasterLink::onSocketConnected() {
    m_handshakeVerified = false;
    m_handshakeTimer.start();
    sendHello();
}

void MasterLink::fallbackToDiscovery() {
    m_handshakeTimer.stop();
    m_heartbeatTimer.stop();
    m_handshakeVerified = false;
    m_socket.blockSignals(true);
    m_socket.abort();
    m_socket.blockSignals(false);
    m_discovery->markHostHandshakeFailed(m_currentHost);
    if (m_running) {
        m_discovery->startDiscovery();
    }
}

void MasterLink::onHandshakeTimeout() {
    if (!m_running || m_handshakeVerified) return;
    qWarning() << "Master HELLO handshake timed out on" << m_currentHost << "; falling back to discovery";
    fallbackToDiscovery();
}

void MasterLink::onSocketDisconnected() {
    m_handshakeTimer.stop();
    m_heartbeatTimer.stop();
    const bool wasVerified = m_handshakeVerified;
    m_handshakeVerified = false;

    if (wasVerified) {
        emit masterHostChanged(QString());
        emit connectionChanged(false);
        if (m_running) {
            scheduleReconnect();
        }
    } else if (m_running) {
        // TCP closed before receiving signed HELLO (e.g., TUN/proxy fake-accept); try UDP discovery immediately.
        fallbackToDiscovery();
    }
}

void MasterLink::onSocketError(QAbstractSocket::SocketError /*err*/) {
    if (m_socket.state() == QAbstractSocket::UnconnectedState && m_running) {
        m_handshakeTimer.stop();
        m_heartbeatTimer.stop();
        const bool wasVerified = m_handshakeVerified;
        m_handshakeVerified = false;
        if (!wasVerified) {
            fallbackToDiscovery();
        } else {
            emit masterHostChanged(QString());
            emit connectionChanged(false);
            scheduleReconnect();
        }
    }
}

void MasterLink::onSocketReadyRead() {
    m_frameBuffer.append(m_socket.readAll());
    QByteArray frame;
    while (m_frameBuffer.nextFrame(&frame)) {
        ControlMessage msg;
        if (!ControlMessage::fromJsonBytes(frame, &msg)) {
            continue;
        }
        handleIncomingMessage(msg);
    }
}

void MasterLink::handleIncomingMessage(const ControlMessage& msg) {
    const qint64 localNow = localClockNowSec();
    const qint64 syncedNow = localNow + m_timeOffsetSec;

    if (msg.type == QLatin1String("TIME_SYNC")) {
        const QString replyTo = msg.payload.value(QStringLiteral("reply_to_nonce")).toString();
        if (!m_lastHelloNonce.isEmpty() &&
            replyTo == m_lastHelloNonce &&
            m_replayGuard.checkAndRecord(msg.nonce, localNow) &&
            Crypto::verifyHmacHex(m_config.pskHmac, msg.type, msg.ts, msg.nonce, msg.payload, msg.sig)) {
            const QJsonValue tsVal = msg.payload.value(QStringLiteral("master_ts"));
            const qint64 masterTs = (tsVal.isUndefined() || tsVal.isNull()) ? msg.ts : tsVal.toVariant().toLongLong();
            m_timeOffsetSec = masterTs - localNow;
            qInfo() << "Synchronized clock offset with Master:" << m_timeOffsetSec << "s";
            sendHello();
        }
        return;
    }

    if (!Crypto::isTimestampValid(msg.ts, syncedNow, 30)) {
        qWarning() << "Rejected message with stale timestamp:" << msg.type;
        return;
    }
    if (!m_replayGuard.checkAndRecord(msg.nonce, localNow)) {
        qWarning() << "Rejected replayed nonce for message:" << msg.type;
        return;
    }
    if (!Crypto::verifyHmacHex(m_config.pskHmac, msg.type, msg.ts, msg.nonce, msg.payload, msg.sig)) {
        qWarning() << "Rejected message with invalid HMAC:" << msg.type;
        return;
    }

    if (!m_handshakeVerified) {
        m_handshakeVerified = true;
        m_handshakeTimer.stop();
        m_backoffMs = 2000;
        m_heartbeatTimer.start();
        emit masterHostChanged(m_currentHost);
        emit connectionChanged(true);
    }

    if (msg.type == QLatin1String("CMD_BLOCK")) {
        const int leaseSec = msg.payload.value(QStringLiteral("lease_sec")).toInt(-1);
        m_stateMachine->applyBlock(leaseSec);
    } else if (msg.type == QLatin1String("CMD_ALLOW")) {
        m_stateMachine->applyAllow();
    } else if (msg.type == QLatin1String("HEARTBEAT")) {
        m_stateMachine->refreshLease();
    } else if (msg.type == QLatin1String("HELLO")) {
        const QString desired = msg.payload.value(QStringLiteral("state")).toString();
        if (desired.compare(QStringLiteral("BLOCKED"), Qt::CaseInsensitive) == 0) {
            const int leaseSec = msg.payload.value(QStringLiteral("lease_sec")).toInt(-1);
            m_stateMachine->applyBlock(leaseSec);
        } else if (desired.compare(QStringLiteral("OPEN"), Qt::CaseInsensitive) == 0) {
            m_stateMachine->applyAllow();
        }
    }
}

void MasterLink::onHeartbeatTick() {
    if (!isConnected()) return;
    const QJsonObject payload{
        {QStringLiteral("client_id"), machineClientId()},
        {QStringLiteral("hostname"), QSysInfo::machineHostName()},
        {QStringLiteral("state"), networkStateToString(m_stateMachine->state())},
        {QStringLiteral("lease_sec"), m_config.leaseTimeoutSec}
    };
    sendSignedMessage(QStringLiteral("HEARTBEAT"), payload);
}

void MasterLink::onStateChanged(NetworkState newState) {
    if (!isConnected()) return;
    const QJsonObject payload{
        {QStringLiteral("client_id"), machineClientId()},
        {QStringLiteral("hostname"), QSysInfo::machineHostName()},
        {QStringLiteral("state"), networkStateToString(newState)},
        {QStringLiteral("lease_sec"), m_config.leaseTimeoutSec}
    };
    sendSignedMessage(QStringLiteral("STATE_REPORT"), payload);
}

void MasterLink::scheduleReconnect() {
    if (m_reconnectTimer.isActive()) {
        return;
    }
    m_reconnectTimer.start(m_backoffMs);
    m_backoffMs = qMin(m_backoffMs * 2, 30000);
}

void MasterLink::sendSignedMessage(const QString& type, const QJsonObject& payload) {
    if (!isConnected()) return;
    ControlMessage msg;
    msg.type = type;
    msg.ts = localClockNowSec() + m_timeOffsetSec;
    msg.nonce = QUuid::createUuid().toString(QUuid::WithoutBraces);
    msg.payload = payload;
    msg.sig = Crypto::computeHmacHex(m_config.pskHmac, msg.type, msg.ts, msg.nonce, msg.payload);
    m_socket.write(msg.toFramedBytes());
}

qint64 MasterLink::localClockNowSec() const {
    return QDateTime::currentSecsSinceEpoch() + m_simulatedClockSkewSec;
}

QString MasterLink::machineClientId() const {
    const QByteArray id = QSysInfo::machineUniqueId();
    return id.isEmpty() ? QSysInfo::machineHostName() : QString::fromLatin1(id);
}

} // namespace netguard
