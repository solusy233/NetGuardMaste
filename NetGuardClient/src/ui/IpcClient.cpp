#include "ui/IpcClient.h"

#include <QJsonDocument>
#include <QJsonObject>

namespace netguard {

IpcClient::IpcClient(QObject* parent)
    : QObject(parent) {
    m_reconnectTimer.setInterval(1500);
    m_reconnectTimer.setSingleShot(true);

    connect(&m_socket, &QLocalSocket::connected, this, &IpcClient::onConnected);
    connect(&m_socket, &QLocalSocket::disconnected, this, &IpcClient::onDisconnected);
    connect(&m_socket, &QLocalSocket::readyRead, this, &IpcClient::onReadyRead);
    connect(&m_socket, &QLocalSocket::errorOccurred, this, &IpcClient::onError);
    connect(&m_reconnectTimer, &QTimer::timeout, this, &IpcClient::tryReconnect);
}

void IpcClient::connectToService(const QString& pipeName) {
    m_pipeName = pipeName;
    tryReconnect();
}

void IpcClient::requestAdminExit(const QString& password) {
    if (!isConnected()) {
        emit adminExitResult(false, QStringLiteral("未连接到本地守护服务"));
        return;
    }
    m_socket.write(ipc::makeAdminExitRequest(password));
    m_socket.flush();
}

bool IpcClient::isConnected() const {
    return m_socket.state() == QLocalSocket::ConnectedState;
}

void IpcClient::tryReconnect() {
    if (m_socket.state() == QLocalSocket::UnconnectedState) {
        m_socket.connectToServer(m_pipeName);
    }
}

void IpcClient::onConnected() {
    m_reconnectTimer.stop();
    emit ipcConnectedChanged(true);
}

void IpcClient::onDisconnected() {
    emit ipcConnectedChanged(false);
    if (!m_reconnectTimer.isActive()) {
        m_reconnectTimer.start();
    }
}

void IpcClient::onError(QLocalSocket::LocalSocketError /*err*/) {
    if (m_socket.state() == QLocalSocket::UnconnectedState && !m_reconnectTimer.isActive()) {
        m_reconnectTimer.start();
    }
}

void IpcClient::onReadyRead() {
    m_frameBuffer.append(m_socket.readAll());
    QByteArray frame;
    while (m_frameBuffer.nextFrame(&frame)) {
        handleFrame(frame);
    }
}

void IpcClient::handleFrame(const QByteArray& frame) {
    const QJsonDocument doc = QJsonDocument::fromJson(frame);
    if (!doc.isObject()) return;
    const QJsonObject obj = doc.object();
    const QString kind = obj.value(QStringLiteral("kind")).toString();

    if (kind == QLatin1String("STATE_PUSH")) {
        const NetworkState state = networkStateFromString(obj.value(QStringLiteral("state")).toString());
        const bool masterConnected = obj.value(QStringLiteral("master_connected")).toBool();
        m_masterHost = obj.value(QStringLiteral("master_host")).toString();
        const QString msg = obj.value(QStringLiteral("message")).toString();
        emit stateUpdated(state, masterConnected, msg);
    } else if (kind == QLatin1String("ADMIN_EXIT_APPROVED") ||
               kind == QLatin1String("ADMIN_EXIT_DENIED")) {
        const bool approved = obj.value(QStringLiteral("approved")).toBool();
        const QString reason = obj.value(QStringLiteral("reason")).toString();
        emit adminExitResult(approved, reason);
    }
}

} // namespace netguard
