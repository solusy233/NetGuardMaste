#include "service/IpcServer.h"
#include "common/Crypto.h"
#include "service/StateMachine.h"
#include "service/UiWatchdog.h"

#include <QDebug>
#include <QJsonDocument>
#include <QJsonObject>

namespace netguard {

IpcServer::IpcServer(const AppConfig& config,
                     StateMachine* stateMachine,
                     UiWatchdog* watchdog,
                     QObject* parent)
    : QObject(parent)
    , m_config(config)
    , m_stateMachine(stateMachine)
    , m_watchdog(watchdog) {
    m_server.setSocketOptions(QLocalServer::WorldAccessOption);
    connect(&m_server, &QLocalServer::newConnection, this, &IpcServer::onNewConnection);

    if (m_stateMachine) {
        connect(m_stateMachine, &StateMachine::stateChanged, this, [this](NetworkState) {
            broadcastState();
        });
    }
}

bool IpcServer::start(const QString& pipeName) {
    QLocalServer::removeServer(pipeName);
    if (!m_server.listen(pipeName)) {
        qWarning() << "IpcServer failed to listen on" << pipeName << ":" << m_server.errorString();
        return false;
    }
    return true;
}

void IpcServer::stop() {
    for (auto it = m_clients.begin(); it != m_clients.end(); ++it) {
        it.key()->disconnect();
        it.key()->close();
        it.key()->deleteLater();
    }
    m_clients.clear();
    m_server.close();
}

void IpcServer::setMasterConnected(bool connected) {
    if (m_masterConnected != connected) {
        m_masterConnected = connected;
        if (!connected) {
            m_masterHost.clear();
        }
        broadcastState();
    }
}

void IpcServer::setMasterHost(const QString& host) {
    if (m_masterHost != host) {
        m_masterHost = host;
        broadcastState();
    }
}

void IpcServer::broadcastState() {
    for (auto it = m_clients.cbegin(); it != m_clients.cend(); ++it) {
        sendStateTo(it.key());
    }
}

void IpcServer::onNewConnection() {
    while (QLocalSocket* client = m_server.nextPendingConnection()) {
        m_clients.insert(client, FrameBuffer{});
        connect(client, &QLocalSocket::readyRead, this, [this, client]() {
            onClientReadyRead(client);
        });
        connect(client, &QLocalSocket::disconnected, this, [this, client]() {
            onClientDisconnected(client);
        });
        sendStateTo(client);
    }
}

void IpcServer::onClientReadyRead(QLocalSocket* client) {
    if (!m_clients.contains(client)) return;
    FrameBuffer& buf = m_clients[client];
    buf.append(client->readAll());
    QByteArray frame;
    while (buf.nextFrame(&frame)) {
        handleClientFrame(client, frame);
    }
}

void IpcServer::onClientDisconnected(QLocalSocket* client) {
    m_clients.remove(client);
    client->deleteLater();
}

void IpcServer::handleClientFrame(QLocalSocket* client, const QByteArray& frame) {
    const QJsonDocument doc = QJsonDocument::fromJson(frame);
    if (!doc.isObject()) return;
    const QJsonObject obj = doc.object();
    const QString kind = obj.value(QStringLiteral("kind")).toString();

    if (kind == QLatin1String("ADMIN_EXIT_REQUEST")) {
        const QString password = obj.value(QStringLiteral("password")).toString();
        const QByteArray actualHash = Crypto::sha256Hex(password).toLower().toLatin1();
        const QByteArray expectedHash = m_config.adminExitPwdHash.toLower().toLatin1();
        const bool ok = !expectedHash.isEmpty() && Crypto::constantTimeEquals(actualHash, expectedHash);

        ipc::AdminExitResponse resp;
        resp.approved = ok;
        resp.reason = ok ? QStringLiteral("OK") : QStringLiteral("管理员密码错误");

        if (ok && m_watchdog) {
            m_watchdog->suspendForAdminExit();
        }
        client->write(resp.toFramedBytes());
        client->flush();
    }
}

void IpcServer::sendStateTo(QLocalSocket* client) {
    if (!client || !m_stateMachine) return;
    ipc::StatePush push;
    push.state = m_stateMachine->state();
    push.masterConnected = m_masterConnected;
    push.masterHost = m_masterHost;
    push.message = (push.state == NetworkState::Blocked)
        ? QStringLiteral("当前处于课堂管控状态，外网访问已禁用")
        : QStringLiteral("当前处于正常联网状态");
    client->write(push.toFramedBytes());
}

} // namespace netguard
