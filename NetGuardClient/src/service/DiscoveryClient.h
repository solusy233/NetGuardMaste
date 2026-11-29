#pragma once

#include "common/Config.h"
#include "common/Crypto.h"

#include <QHash>
#include <QObject>
#include <QTimer>
#include <QUdpSocket>

namespace netguard {

class DiscoveryClient : public QObject {
    Q_OBJECT
public:
    explicit DiscoveryClient(const AppConfig& config, QObject* parent = nullptr);

    void startDiscovery();
    void stopDiscovery();
    void setCachedHost(const QString& host) { m_cachedHost = host; }
    QString cachedHost() const { return m_cachedHost; }
    qint64 discoveredTimeOffsetSec() const { return m_timeOffsetSec; }
    void markHostHandshakeFailed(const QString& host);

    static bool probeMasterByIp(const QString& ip,
                                quint16 tcpPort,
                                quint16 udpPort,
                                const QString& psk,
                                quint16* discoveredPortOut = nullptr,
                                QString* detailOut = nullptr);

signals:
    void masterFound(const QString& host, quint16 port);
    void discoveryFailed();

private slots:
    void onUdpReadyRead();
    void onBroadcastTimeout();

private:
    bool tryTier1Direct(const QString& host, quint16 port);
    bool isHostTemporarilyBlocked(const QString& host, qint64 nowSec);
    void startTier2Broadcast();
    void startTier3Fallback();

    AppConfig m_config;
    QString m_cachedHost;
    QString m_lastDiscoverNonce;
    qint64 m_timeOffsetSec = 0;
    QHash<QString, qint64> m_failedHostsUntil;
    QUdpSocket m_udpSocket;
    QTimer m_broadcastTimer;
    NonceReplayGuard m_replayGuard;
    bool m_active = false;
};

} // namespace netguard
