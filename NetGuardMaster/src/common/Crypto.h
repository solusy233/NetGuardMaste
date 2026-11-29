#pragma once

#include <QByteArray>
#include <QHash>
#include <QJsonObject>
#include <QMutex>
#include <QString>

namespace netguard {

class Crypto {
public:
    static QByteArray canonicalJson(const QJsonObject& obj);
    static QString computeHmacHex(const QString& psk,
                                  const QString& type,
                                  qint64 ts,
                                  const QString& nonce,
                                  const QJsonObject& payload);
    static bool verifyHmacHex(const QString& psk,
                              const QString& type,
                              qint64 ts,
                              const QString& nonce,
                              const QJsonObject& payload,
                              const QString& sigHex);

    static QString sha256Hex(const QString& input);
    static bool constantTimeEquals(const QByteArray& a, const QByteArray& b);
    static bool isTimestampValid(qint64 ts, qint64 nowSec, qint64 maxSkewSec = 30);
};

class NonceReplayGuard {
public:
    explicit NonceReplayGuard(qint64 windowSec = 60);
    bool checkAndRecord(const QString& nonce, qint64 nowSec);

private:
    qint64 m_windowSec;
    QHash<QString, qint64> m_seen;
    QMutex m_mutex;
};

} // namespace netguard
