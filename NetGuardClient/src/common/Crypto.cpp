#include "common/Crypto.h"

#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMessageAuthenticationCode>
#include <QMutexLocker>

#include <algorithm>

namespace netguard {

namespace {

QJsonValue canonicalizeValue(const QJsonValue& val) {
    if (val.isObject()) {
        const QJsonObject obj = val.toObject();
        QStringList keys = obj.keys();
        std::sort(keys.begin(), keys.end());
        QJsonObject sorted;
        for (const QString& k : keys) {
            sorted.insert(k, canonicalizeValue(obj.value(k)));
        }
        return sorted;
    }
    if (val.isArray()) {
        const QJsonArray arr = val.toArray();
        QJsonArray out;
        for (const QJsonValue& item : arr) {
            out.append(canonicalizeValue(item));
        }
        return out;
    }
    return val;
}

} // namespace

QByteArray Crypto::canonicalJson(const QJsonObject& obj) {
    const QJsonObject sorted = canonicalizeValue(obj).toObject();
    return QJsonDocument(sorted).toJson(QJsonDocument::Compact);
}

QString Crypto::computeHmacHex(const QString& psk,
                               const QString& type,
                               qint64 ts,
                               const QString& nonce,
                               const QJsonObject& payload) {
    QByteArray msg;
    msg.append(type.toUtf8());
    msg.append(QByteArray::number(ts));
    msg.append(nonce.toUtf8());
    msg.append(canonicalJson(payload));

    const QByteArray mac = QMessageAuthenticationCode::hash(
        msg,
        psk.toUtf8(),
        QCryptographicHash::Sha256
    );
    return QString::fromLatin1(mac.toHex());
}

bool Crypto::verifyHmacHex(const QString& psk,
                           const QString& type,
                           qint64 ts,
                           const QString& nonce,
                           const QJsonObject& payload,
                           const QString& sigHex) {
    if (sigHex.isEmpty()) {
        return false;
    }
    const QByteArray expected = computeHmacHex(psk, type, ts, nonce, payload).toLower().toLatin1();
    const QByteArray actual = sigHex.toLower().toLatin1();
    return constantTimeEquals(expected, actual);
}

QString Crypto::sha256Hex(const QString& input) {
    const QByteArray digest = QCryptographicHash::hash(input.toUtf8(), QCryptographicHash::Sha256);
    return QString::fromLatin1(digest.toHex());
}

bool Crypto::constantTimeEquals(const QByteArray& a, const QByteArray& b) {
    if (a.size() != b.size()) {
        return false;
    }
    unsigned char diff = 0;
    for (int i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a.at(i) ^ b.at(i));
    }
    return diff == 0;
}

bool Crypto::isTimestampValid(qint64 ts, qint64 nowSec, qint64 maxSkewSec) {
    return qAbs(nowSec - ts) < maxSkewSec;
}

NonceReplayGuard::NonceReplayGuard(qint64 windowSec)
    : m_windowSec(windowSec) {}

bool NonceReplayGuard::checkAndRecord(const QString& nonce, qint64 nowSec) {
    if (nonce.isEmpty()) {
        return false;
    }
    QMutexLocker locker(&m_mutex);
    // Prune expired entries
    for (auto it = m_seen.begin(); it != m_seen.end();) {
        if (nowSec - it.value() > m_windowSec) {
            it = m_seen.erase(it);
        } else {
            ++it;
        }
    }
    if (m_seen.contains(nonce)) {
        return false;
    }
    m_seen.insert(nonce, nowSec);
    return true;
}

} // namespace netguard
