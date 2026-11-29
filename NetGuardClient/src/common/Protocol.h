#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QMetaType>
#include <QString>

namespace netguard {

enum class NetworkState {
    Open,
    Blocked
};

QString networkStateToString(NetworkState state);
NetworkState networkStateFromString(const QString& str);

struct ControlMessage {
    QString type;
    qint64 ts = 0;
    QString nonce;
    QJsonObject payload;
    QString sig;

    static ControlMessage createSigned(const QString& type,
                                       const QJsonObject& payload,
                                       const QString& psk);
    QByteArray toJsonBytes() const;
    QByteArray toFramedBytes() const;
    static bool fromJsonBytes(const QByteArray& data, ControlMessage* out);
};

// Length-prefixed framing helpers (4-byte big-endian length + UTF-8 JSON)
class FrameBuffer {
public:
    void append(const QByteArray& chunk);
    bool nextFrame(QByteArray* outPayload);

private:
    QByteArray m_buffer;
};

namespace ipc {
constexpr const wchar_t* kPipeName = L"\\\\.\\pipe\\NetGuardLocalIpc";

struct StatePush {
    NetworkState state = NetworkState::Open;
    bool masterConnected = false;
    QString masterHost;
    QString message;

    QByteArray toFramedBytes() const;
};

struct AdminExitResponse {
    bool approved = false;
    QString reason;

    QByteArray toFramedBytes() const;
};

QByteArray makeAdminExitRequest(const QString& password);
} // namespace ipc

} // namespace netguard

Q_DECLARE_METATYPE(netguard::NetworkState)
