#pragma once

#include "common/Protocol.h"

#include <QLocalSocket>
#include <QObject>
#include <QTimer>

namespace netguard {

class IpcClient : public QObject {
    Q_OBJECT
public:
    explicit IpcClient(QObject* parent = nullptr);

    void connectToService(const QString& pipeName = QStringLiteral("NetGuardLocalIpc"));
    void requestAdminExit(const QString& password);
    bool isConnected() const;
    QString masterHost() const { return m_masterHost; }

signals:
    void ipcConnectedChanged(bool connected);
    void stateUpdated(netguard::NetworkState state, bool masterConnected, const QString& message);
    void adminExitResult(bool approved, const QString& reason);

private slots:
    void onConnected();
    void onDisconnected();
    void onReadyRead();
    void onError(QLocalSocket::LocalSocketError err);
    void tryReconnect();

private:
    void handleFrame(const QByteArray& frame);

    QString m_pipeName = QStringLiteral("NetGuardLocalIpc");
    QString m_masterHost;
    QLocalSocket m_socket;
    FrameBuffer m_frameBuffer;
    QTimer m_reconnectTimer;
};

} // namespace netguard
