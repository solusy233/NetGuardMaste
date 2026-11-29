#include "service/DiscoveryClient.h"
#include "common/Protocol.h"

#include <QDateTime>
#include <QDebug>
#include <QElapsedTimer>
#include <QHostInfo>
#include <QNetworkInterface>
#include <QTcpSocket>

namespace netguard {

DiscoveryClient::DiscoveryClient(const AppConfig& config, QObject* parent)
    : QObject(parent)
    , m_config(config) {
    m_broadcastTimer.setSingleShot(true);
    connect(&m_udpSocket, &QUdpSocket::readyRead, this, &DiscoveryClient::onUdpReadyRead);
    connect(&m_broadcastTimer, &QTimer::timeout, this, &DiscoveryClient::onBroadcastTimeout);
}

void DiscoveryClient::markHostHandshakeFailed(const QString& host) {
    if (host.isEmpty()) return;
    if (m_cachedHost == host) {
        m_cachedHost.clear();
    }
    const qint64 now = QDateTime::currentSecsSinceEpoch();
    m_failedHostsUntil.insert(host, now + 60);
    qWarning() << "Marked host as non-Master (handshake failed), bypassing Tier 1 for 60s:" << host;
}

bool DiscoveryClient::isHostTemporarilyBlocked(const QString& host, qint64 nowSec) {
    auto it = m_failedHostsUntil.find(host);
    if (it == m_failedHostsUntil.end()) {
        return false;
    }
    if (nowSec >= it.value()) {
        m_failedHostsUntil.erase(it);
        return false;
    }
    return true;
}

void DiscoveryClient::startDiscovery() {
    stopDiscovery();
    m_active = true;
    const qint64 now = QDateTime::currentSecsSinceEpoch();

    // Tier 1: Cached IP -> Static IP (1.5s timeout each), skipping hosts that recently failed Master HELLO.
    if (!m_cachedHost.isEmpty() &&
        !isHostTemporarilyBlocked(m_cachedHost, now) &&
        tryTier1Direct(m_cachedHost, m_config.masterPort)) {
        m_active = false;
        emit masterFound(m_cachedHost, m_config.masterPort);
        return;
    }
    if (!m_config.staticMasterHost.isEmpty() &&
        m_config.staticMasterHost != m_cachedHost &&
        !isHostTemporarilyBlocked(m_config.staticMasterHost, now) &&
        tryTier1Direct(m_config.staticMasterHost, m_config.masterPort)) {
        m_cachedHost = m_config.staticMasterHost;
        m_active = false;
        emit masterFound(m_config.staticMasterHost, m_config.masterPort);
        return;
    }

    // Tier 2: Signed UDP LAN broadcast + loopback fallback
    startTier2Broadcast();
}

void DiscoveryClient::stopDiscovery() {
    m_active = false;
    m_broadcastTimer.stop();
    if (m_udpSocket.state() != QAbstractSocket::UnconnectedState) {
        m_udpSocket.close();
    }
}

bool DiscoveryClient::tryTier1Direct(const QString& host, quint16 port) {
    QTcpSocket probe;
    probe.connectToHost(host, port);
    if (probe.waitForConnected(1500)) {
        probe.disconnectFromHost();
        return true;
    }
    return false;
}

void DiscoveryClient::startTier2Broadcast() {
    if (!m_active) return;

    if (m_udpSocket.state() == QAbstractSocket::UnconnectedState) {
        m_udpSocket.bind(QHostAddress::AnyIPv4, 0, QUdpSocket::ShareAddress);
    }

    const ControlMessage probe = ControlMessage::createSigned(
        QStringLiteral("DISCOVER"),
        QJsonObject{{QStringLiteral("client_host"), QHostInfo::localHostName()}},
        m_config.pskHmac
    );
    m_lastDiscoverNonce = probe.nonce;
    const QByteArray bytes = probe.toJsonBytes();

    // Send to global broadcast, loopback (same-PC master), and every active IPv4 subnet broadcast.
    m_udpSocket.writeDatagram(bytes, QHostAddress::Broadcast, m_config.udpDiscoveryPort);
    m_udpSocket.writeDatagram(bytes, QHostAddress::LocalHost, m_config.udpDiscoveryPort);

    const auto ifaces = QNetworkInterface::allInterfaces();
    for (const QNetworkInterface& iface : ifaces) {
        if (!(iface.flags() & QNetworkInterface::IsUp) ||
            (iface.flags() & QNetworkInterface::IsLoopBack)) {
            continue;
        }
        for (const QNetworkAddressEntry& entry : iface.addressEntries()) {
            if (entry.ip().protocol() == QAbstractSocket::IPv4Protocol && !entry.broadcast().isNull()) {
                m_udpSocket.writeDatagram(bytes, entry.broadcast(), m_config.udpDiscoveryPort);
            }
        }
    }

    m_broadcastTimer.start(1500);
}

void DiscoveryClient::onUdpReadyRead() {
    while (m_udpSocket.hasPendingDatagrams()) {
        QByteArray datagram;
        datagram.resize(static_cast<int>(m_udpSocket.pendingDatagramSize()));
        QHostAddress senderAddr;
        quint16 senderPort = 0;
        m_udpSocket.readDatagram(datagram.data(), datagram.size(), &senderAddr, &senderPort);

        if (!m_active || senderAddr.isNull()) {
            continue;
        }

        ControlMessage msg;
        if (!ControlMessage::fromJsonBytes(datagram, &msg)) {
            continue;
        }
        const qint64 now = QDateTime::currentSecsSinceEpoch();
        const QString replyNonce = msg.payload.value(QStringLiteral("reply_to_nonce")).toString();
        const bool challengeMatched = !m_lastDiscoverNonce.isEmpty() && (replyNonce == m_lastDiscoverNonce);
        if ((!Crypto::isTimestampValid(msg.ts, now, 30) && !challengeMatched) ||
            !m_replayGuard.checkAndRecord(msg.nonce, now) ||
            !Crypto::verifyHmacHex(m_config.pskHmac, msg.type, msg.ts, msg.nonce, msg.payload, msg.sig)) {
            qWarning() << "Rejected untrusted UDP discovery beacon from" << senderAddr.toString();
            continue;
        }
        if (challengeMatched) {
            m_timeOffsetSec = msg.ts - now;
        }

        const int port = msg.payload.value(QStringLiteral("port")).toInt(m_config.masterPort);
        if (port <= 0 || port > 65535) {
            continue;
        }

        bool okV4 = false;
        const quint32 ipv4 = senderAddr.toIPv4Address(&okV4);
        const QString masterIp = okV4 ? QHostAddress(ipv4).toString() : senderAddr.toString();
        m_cachedHost = masterIp;
        stopDiscovery();
        emit masterFound(masterIp, static_cast<quint16>(port));
        return;
    }
}

void DiscoveryClient::onBroadcastTimeout() {
    if (!m_active) return;
    startTier3Fallback();
}

void DiscoveryClient::startTier3Fallback() {
    if (!m_active) return;

    if (m_config.beaconDomain.isEmpty()) {
        stopDiscovery();
        emit discoveryFailed();
        return;
    }

    QHostInfo::lookupHost(m_config.beaconDomain, this, [this](const QHostInfo& info) {
        if (!m_active) return;
        const qint64 now = QDateTime::currentSecsSinceEpoch();
        if (info.error() == QHostInfo::NoError && !info.addresses().isEmpty()) {
            const QString ip = info.addresses().first().toString();
            if (!isHostTemporarilyBlocked(ip, now) && tryTier1Direct(ip, m_config.masterPort)) {
                m_cachedHost = ip;
                stopDiscovery();
                emit masterFound(ip, m_config.masterPort);
                return;
            }
        }
        stopDiscovery();
        emit discoveryFailed();
    });
}

bool DiscoveryClient::probeMasterByIp(const QString& ip,
                                      quint16 tcpPort,
                                      quint16 udpPort,
                                      const QString& psk,
                                      quint16* discoveredPortOut,
                                      QString* detailOut) {
    const QHostAddress targetAddr(ip.trimmed());
    if (targetAddr.isNull()) {
        if (detailOut) *detailOut = QStringLiteral("无效的网络 IP 地址: %1").arg(ip);
        return false;
    }

    // 1. Direct signed UDP probe to target IP
    QUdpSocket udp;
    if (udp.bind(QHostAddress::AnyIPv4, 0, QUdpSocket::ShareAddress)) {
        const ControlMessage probe = ControlMessage::createSigned(
            QStringLiteral("DISCOVER"),
            QJsonObject{{QStringLiteral("client_host"), QHostInfo::localHostName()}},
            psk
        );
        udp.writeDatagram(probe.toJsonBytes(), targetAddr, udpPort);

        QElapsedTimer timer;
        timer.start();
        while (timer.elapsed() < 1500) {
            if (udp.waitForReadyRead(300)) {
                while (udp.hasPendingDatagrams()) {
                    QByteArray dg(static_cast<int>(udp.pendingDatagramSize()), '\0');
                    QHostAddress sender;
                    quint16 senderPort = 0;
                    udp.readDatagram(dg.data(), dg.size(), &sender, &senderPort);

                    ControlMessage reply;
                    const qint64 now = QDateTime::currentSecsSinceEpoch();
                    if (ControlMessage::fromJsonBytes(dg, &reply) &&
                        Crypto::isTimestampValid(reply.ts, now, 30) &&
                        Crypto::verifyHmacHex(psk, reply.type, reply.ts, reply.nonce, reply.payload, reply.sig)) {
                        const int replyPort = reply.payload.value(QStringLiteral("port")).toInt(tcpPort);
                        if (replyPort > 0 && replyPort <= 65535) {
                            if (discoveredPortOut) *discoveredPortOut = static_cast<quint16>(replyPort);
                            if (detailOut) {
                                *detailOut = QStringLiteral("通过 UDP 发现主控端 %1:%2 (TCP %3)")
                                    .arg(targetAddr.toString()).arg(udpPort).arg(replyPort);
                            }
                            return true;
                        }
                    }
                }
            }
        }
    }

    // 2. Fallback direct TCP + signed HELLO check
    QTcpSocket tcp;
    tcp.connectToHost(targetAddr, tcpPort);
    if (tcp.waitForConnected(1500)) {
        const ControlMessage hello = ControlMessage::createSigned(
            QStringLiteral("HELLO"),
            QJsonObject{{QStringLiteral("hostname"), QHostInfo::localHostName()},
                        {QStringLiteral("state"), QStringLiteral("OPEN")}},
            psk
        );
        tcp.write(hello.toFramedBytes());
        tcp.flush();
        if (tcp.waitForReadyRead(1500)) {
            FrameBuffer fb;
            fb.append(tcp.readAll());
            QByteArray frame;
            ControlMessage reply;
            const qint64 now = QDateTime::currentSecsSinceEpoch();
            if (fb.nextFrame(&frame) &&
                ControlMessage::fromJsonBytes(frame, &reply) &&
                Crypto::isTimestampValid(reply.ts, now, 30) &&
                Crypto::verifyHmacHex(psk, reply.type, reply.ts, reply.nonce, reply.payload, reply.sig)) {
                if (discoveredPortOut) *discoveredPortOut = tcpPort;
                if (detailOut) {
                    *detailOut = QStringLiteral("通过 TCP 握手验证主控端 %1:%2")
                        .arg(targetAddr.toString()).arg(tcpPort);
                }
                return true;
            }
        }
    }

    if (detailOut) {
        *detailOut = QStringLiteral("未在 %1 (TCP %2 / UDP %3) 检测到有效主控端")
            .arg(targetAddr.toString()).arg(tcpPort).arg(udpPort);
    }
    return false;
}

} // namespace netguard
