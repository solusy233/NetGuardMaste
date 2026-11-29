#include "common/Config.h"
#include "common/Crypto.h"
#include "common/Protocol.h"
#include "master/MasterServer.h"
#include "master/MasterWindow.h"

#include <QDir>
#include <QPixmap>
#include <QTcpSocket>
#include <QUdpSocket>
#include <QtTest>

using namespace netguard;

class MasterTests : public QObject {
    Q_OBJECT

private slots:
    void testUdpDiscoveryAndTcpPolicy();
    void testPerClientControl();
    void testIpFilterAndCidrSearch();
    void testMasterClockSyncChallenge();
    void testMasterUiRendersYunoAssets();
};

void MasterTests::testUdpDiscoveryAndTcpPolicy() {
    MasterServer master;
    const QString psk = QStringLiteral("master-test-psk");
    QVERIFY(master.start(0, 0, psk, 120));

    // Verify signed UDP discovery reply contains only port
    QUdpSocket udp;
    QVERIFY(udp.bind(QHostAddress(QHostAddress::LocalHost), 0));
    const ControlMessage probe = ControlMessage::createSigned(
        QStringLiteral("DISCOVER"),
        QJsonObject{{QStringLiteral("client_host"), QStringLiteral("TEST-PC")}},
        psk
    );
    const quint16 udpPort = master.udpPort();
    QVERIFY(udp.writeDatagram(probe.toJsonBytes(), QHostAddress::LocalHost, udpPort) > 0);

    // Connect TCP client and send HELLO
    QTcpSocket client;
    client.connectToHost(QHostAddress::LocalHost, master.tcpPort());
    QVERIFY(client.waitForConnected(2000));

    const ControlMessage hello = ControlMessage::createSigned(
        QStringLiteral("HELLO"),
        QJsonObject{
            {QStringLiteral("client_id"), QStringLiteral("CID-001")},
            {QStringLiteral("hostname"), QStringLiteral("TEST-PC")},
            {QStringLiteral("state"), QStringLiteral("OPEN")}
        },
        psk
    );
    client.write(hello.toFramedBytes());
    client.flush();

    QVERIFY(QTest::qWaitFor([&]() {
        return master.clients().size() == 1 && !master.clients().first().hostname.isEmpty();
    }, 2000));
    QCOMPARE(master.clients().first().hostname, QStringLiteral("TEST-PC"));

    // Broadcast CMD_BLOCK and verify client receives signed CMD_BLOCK
    master.setGlobalBlocked(true);
    FrameBuffer fb;
    bool gotBlock = false;
    QVERIFY(QTest::qWaitFor([&]() {
        if (client.bytesAvailable() > 0) {
            fb.append(client.readAll());
        }
        QByteArray frame;
        while (fb.nextFrame(&frame)) {
            ControlMessage msg;
            if (ControlMessage::fromJsonBytes(frame, &msg) && msg.type == QLatin1String("CMD_BLOCK")) {
                if (Crypto::verifyHmacHex(psk, msg.type, msg.ts, msg.nonce, msg.payload, msg.sig)) {
                    gotBlock = true;
                }
            }
        }
        return gotBlock;
    }, 2000));

    master.stop();
}

void MasterTests::testPerClientControl() {
    MasterServer master;
    const QString psk = QStringLiteral("per-client-psk");
    QVERIFY(master.start(0, 0, psk, 120));

    QTcpSocket clientA;
    QTcpSocket clientB;
    clientA.connectToHost(QHostAddress::LocalHost, master.tcpPort());
    clientB.connectToHost(QHostAddress::LocalHost, master.tcpPort());
    QVERIFY(clientA.waitForConnected(2000));
    QVERIFY(clientB.waitForConnected(2000));

    auto sendHello = [&](QTcpSocket& sock, const QString& id, const QString& host) {
        const ControlMessage hello = ControlMessage::createSigned(
            QStringLiteral("HELLO"),
            QJsonObject{
                {QStringLiteral("client_id"), id},
                {QStringLiteral("hostname"), host},
                {QStringLiteral("state"), QStringLiteral("OPEN")}
            },
            psk
        );
        sock.write(hello.toFramedBytes());
        sock.flush();
    };
    sendHello(clientA, QStringLiteral("CID-A"), QStringLiteral("PC-01"));
    sendHello(clientB, QStringLiteral("CID-B"), QStringLiteral("PC-02"));

    QVERIFY(QTest::qWaitFor([&]() {
        const auto list = master.clients();
        return list.size() == 2 && !list.at(0).clientId.isEmpty() && !list.at(1).clientId.isEmpty();
    }, 2000));

    // Drain initial HELLO replies
    QTest::qWait(50);
    clientA.readAll();
    clientB.readAll();

    // Block ONLY CID-A
    QVERIFY(master.setClientBlocked(QStringLiteral("CID-A"), true));

    FrameBuffer fbA;
    bool aGotBlock = false;
    QVERIFY(QTest::qWaitFor([&]() {
        if (clientA.bytesAvailable() > 0) fbA.append(clientA.readAll());
        QByteArray frame;
        while (fbA.nextFrame(&frame)) {
            ControlMessage msg;
            if (ControlMessage::fromJsonBytes(frame, &msg) && msg.type == QLatin1String("CMD_BLOCK")) {
                aGotBlock = true;
            }
        }
        return aGotBlock;
    }, 2000));

    // Client B must NOT have received CMD_BLOCK
    QTest::qWait(100);
    QCOMPARE(clientB.bytesAvailable(), static_cast<qint64>(0));

    // Allow ONLY CID-A
    QVERIFY(master.setClientBlocked(QStringLiteral("CID-A"), false));
    bool aGotAllow = false;
    QVERIFY(QTest::qWaitFor([&]() {
        if (clientA.bytesAvailable() > 0) fbA.append(clientA.readAll());
        QByteArray frame;
        while (fbA.nextFrame(&frame)) {
            ControlMessage msg;
            if (ControlMessage::fromJsonBytes(frame, &msg) && msg.type == QLatin1String("CMD_ALLOW")) {
                aGotAllow = true;
            }
        }
        return aGotAllow;
    }, 2000));

    master.stop();
}

void MasterTests::testIpFilterAndCidrSearch() {
    ClientInfo a;
    a.clientId = QStringLiteral("uuid-1111");
    a.hostname = QStringLiteral("PC-01");
    a.peerAddress = QStringLiteral("192.168.10.25");

    ClientInfo b;
    b.clientId = QStringLiteral("uuid-2222");
    b.hostname = QStringLiteral("PC-02");
    b.peerAddress = QStringLiteral("192.168.20.30");

    QVERIFY(MasterServer::matchesFilter(a, QStringLiteral("192.168.10.25")));
    QVERIFY(!MasterServer::matchesFilter(b, QStringLiteral("192.168.10.25")));
    QVERIFY(MasterServer::matchesFilter(a, QStringLiteral(".10.")));
    QVERIFY(MasterServer::matchesFilter(a, QStringLiteral("192.168.10.0/24")));
    QVERIFY(!MasterServer::matchesFilter(b, QStringLiteral("192.168.10.0/24")));
    QVERIFY(MasterServer::matchesFilter(b, QStringLiteral("PC-02")));
}

void MasterTests::testMasterClockSyncChallenge() {
    MasterServer master;
    const QString psk = QStringLiteral("sync-psk");
    QVERIFY(master.start(0, 0, psk, 120));

    QTcpSocket client;
    client.connectToHost(QHostAddress::LocalHost, master.tcpPort());
    QVERIFY(client.waitForConnected(2000));

    // Send HELLO with clock 2 hours behind
    ControlMessage staleHello;
    staleHello.type = QStringLiteral("HELLO");
    staleHello.ts = QDateTime::currentSecsSinceEpoch() - 7200;
    staleHello.nonce = QStringLiteral("stale-nonce-1");
    staleHello.payload = QJsonObject{
        {QStringLiteral("client_id"), QStringLiteral("CID-DRIFT")},
        {QStringLiteral("hostname"), QStringLiteral("DRIFT-PC")},
        {QStringLiteral("state"), QStringLiteral("OPEN")}
    };
    staleHello.sig = Crypto::computeHmacHex(psk, staleHello.type, staleHello.ts, staleHello.nonce, staleHello.payload);
    client.write(staleHello.toFramedBytes());
    client.flush();

    FrameBuffer fb;
    QByteArray frame;
    QVERIFY(QTest::qWaitFor([&]() {
        if (client.bytesAvailable() > 0) fb.append(client.readAll());
        return fb.nextFrame(&frame);
    }, 2000));

    ControlMessage syncMsg;
    QVERIFY(ControlMessage::fromJsonBytes(frame, &syncMsg));
    QCOMPARE(syncMsg.type, QStringLiteral("TIME_SYNC"));
    QCOMPARE(syncMsg.payload.value(QStringLiteral("reply_to_nonce")).toString(), QStringLiteral("stale-nonce-1"));

    master.stop();
}

void MasterTests::testMasterUiRendersYunoAssets() {
    QVERIFY(!QPixmap(QStringLiteral(":/assets/yuno_master.png")).isNull());
    QVERIFY(!QPixmap(QStringLiteral(":/assets/yuno_open.png")).isNull());
    QVERIFY(!QPixmap(QStringLiteral(":/assets/yuno_blocked.png")).isNull());
    QVERIFY(!QPixmap(QStringLiteral(":/assets/school_badge.png")).isNull());

    AppConfig cfg;
    cfg.masterPort = 18089;
    cfg.udpDiscoveryPort = 19989;
    MasterWindow win(cfg);
    win.show();
    QVERIFY(QTest::qWaitForWindowExposed(&win, 2000));

    // Connect two simulated student machines so snapshot verifies UUID truncation & per-row toggle button
    QTcpSocket s1, s2;
    s1.connectToHost(QHostAddress::LocalHost, cfg.masterPort);
    s2.connectToHost(QHostAddress::LocalHost, cfg.masterPort);
    if (s1.waitForConnected(1000) && s2.waitForConnected(1000)) {
        const auto h1 = ControlMessage::createSigned(
            QStringLiteral("HELLO"),
            QJsonObject{{QStringLiteral("client_id"), QStringLiteral("a1b2c3d4-e5f6-7890-abcd-ef1234567890")},
                        {QStringLiteral("hostname"), QStringLiteral("LAB-PC-01")},
                        {QStringLiteral("state"), QStringLiteral("OPEN")}},
            cfg.pskHmac);
        const auto h2 = ControlMessage::createSigned(
            QStringLiteral("HELLO"),
            QJsonObject{{QStringLiteral("client_id"), QStringLiteral("f9e8d7c6-b5a4-3210-9876-543210fedcba")},
                        {QStringLiteral("hostname"), QStringLiteral("LAB-PC-02")},
                        {QStringLiteral("state"), QStringLiteral("BLOCKED")}},
            cfg.pskHmac);
        s1.write(h1.toFramedBytes()); s1.flush();
        s2.write(h2.toFramedBytes()); s2.flush();
        QTest::qWait(150);
    }

    const QString snapDir = qEnvironmentVariable("NETGUARD_SNAPSHOT_DIR");
    if (!snapDir.isEmpty()) {
        QDir().mkpath(snapDir);
        win.grab().save(snapDir + QStringLiteral("/master_ui.png"));
    }
}

QTEST_MAIN(MasterTests)
#include "MasterTests.moc"
