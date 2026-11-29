#include "common/Protocol.h"
#include "common/Crypto.h"

#include <QDataStream>
#include <QDateTime>
#include <QIODevice>
#include <QJsonDocument>
#include <QUuid>
#include <QVariant>

namespace netguard {

namespace {
constexpr quint32 kMaxFrameBytes = 1024 * 1024; // 1 MiB

QByteArray frameBytes(const QByteArray& payload) {
    QByteArray out;
    out.reserve(4 + payload.size());
    QDataStream ds(&out, QIODevice::WriteOnly);
    ds.setByteOrder(QDataStream::BigEndian);
    ds << static_cast<quint32>(payload.size());
    out.append(payload);
    return out;
}
} // namespace

QString networkStateToString(NetworkState state) {
    return state == NetworkState::Blocked ? QStringLiteral("BLOCKED") : QStringLiteral("OPEN");
}

NetworkState networkStateFromString(const QString& str) {
    return str.compare(QStringLiteral("BLOCKED"), Qt::CaseInsensitive) == 0
        ? NetworkState::Blocked
        : NetworkState::Open;
}

ControlMessage ControlMessage::createSigned(const QString& type,
                                            const QJsonObject& payload,
                                            const QString& psk) {
    ControlMessage msg;
    msg.type = type;
    msg.ts = QDateTime::currentSecsSinceEpoch();
    msg.nonce = QUuid::createUuid().toString(QUuid::WithoutBraces);
    msg.payload = payload;
    msg.sig = Crypto::computeHmacHex(psk, msg.type, msg.ts, msg.nonce, msg.payload);
    return msg;
}

QByteArray ControlMessage::toJsonBytes() const {
    QJsonObject obj;
    obj.insert(QStringLiteral("type"), type);
    obj.insert(QStringLiteral("ts"), ts);
    obj.insert(QStringLiteral("nonce"), nonce);
    obj.insert(QStringLiteral("payload"), payload);
    obj.insert(QStringLiteral("sig"), sig);
    return QJsonDocument(obj).toJson(QJsonDocument::Compact);
}

QByteArray ControlMessage::toFramedBytes() const {
    return frameBytes(toJsonBytes());
}

bool ControlMessage::fromJsonBytes(const QByteArray& data, ControlMessage* out) {
    if (!out) return false;
    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(data, &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        return false;
    }
    const QJsonObject obj = doc.object();
    out->type = obj.value(QStringLiteral("type")).toString();
    out->ts = obj.value(QStringLiteral("ts")).toVariant().toLongLong();
    out->nonce = obj.value(QStringLiteral("nonce")).toString();
    out->payload = obj.value(QStringLiteral("payload")).toObject();
    out->sig = obj.value(QStringLiteral("sig")).toString();
    return !out->type.isEmpty();
}

void FrameBuffer::append(const QByteArray& chunk) {
    m_buffer.append(chunk);
}

bool FrameBuffer::nextFrame(QByteArray* outPayload) {
    if (m_buffer.size() < 4) {
        return false;
    }
    QDataStream ds(m_buffer.left(4));
    ds.setByteOrder(QDataStream::BigEndian);
    quint32 len = 0;
    ds >> len;
    if (len > kMaxFrameBytes) {
        m_buffer.clear();
        return false;
    }
    if (m_buffer.size() < static_cast<int>(4 + len)) {
        return false;
    }
    if (outPayload) {
        *outPayload = m_buffer.mid(4, static_cast<int>(len));
    }
    m_buffer.remove(0, static_cast<int>(4 + len));
    return true;
}

namespace ipc {

QByteArray StatePush::toFramedBytes() const {
    QJsonObject obj;
    obj.insert(QStringLiteral("kind"), QStringLiteral("STATE_PUSH"));
    obj.insert(QStringLiteral("state"), networkStateToString(state));
    obj.insert(QStringLiteral("master_connected"), masterConnected);
    obj.insert(QStringLiteral("master_host"), masterHost);
    obj.insert(QStringLiteral("message"), message);
    return frameBytes(QJsonDocument(obj).toJson(QJsonDocument::Compact));
}

QByteArray AdminExitResponse::toFramedBytes() const {
    QJsonObject obj;
    obj.insert(QStringLiteral("kind"), approved ? QStringLiteral("ADMIN_EXIT_APPROVED") : QStringLiteral("ADMIN_EXIT_DENIED"));
    obj.insert(QStringLiteral("approved"), approved);
    obj.insert(QStringLiteral("reason"), reason);
    return frameBytes(QJsonDocument(obj).toJson(QJsonDocument::Compact));
}

QByteArray makeAdminExitRequest(const QString& password) {
    QJsonObject obj;
    obj.insert(QStringLiteral("kind"), QStringLiteral("ADMIN_EXIT_REQUEST"));
    obj.insert(QStringLiteral("password"), password);
    return frameBytes(QJsonDocument(obj).toJson(QJsonDocument::Compact));
}

} // namespace ipc

} // namespace netguard
