#include "common/Config.h"
#include "common/Crypto.h"
#include "common/Protocol.h"
#include "service/DiscoveryClient.h"
#include "service/IpcServer.h"
#include "service/MasterLink.h"
#include "service/NetworkEngine.h"
#include "service/StateMachine.h"
#include "service/UiWatchdog.h"
#include "ui/AdminAuthDialog.h"
#include "ui/IpcClient.h"
#include "ui/TrayAndWindow.h"

#include <QApplication>
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QPixmap>
#include <QSignalSpy>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QThread>
#include <QUdpSocket>
#include <QtTest>

using namespace netguard;

class MockNetworkEngine : public INetworkEngine {
public:
    int cleanupCount = 0;
    int applyBlockCount = 0;
    int restoreOpenCount = 0;
    int tamperCheckCount = 0;

    void cleanupAndRestore() override { ++cleanupCount; }
    void applyBlock() override { ++applyBlockCount; }
    void restoreOpen() override { ++restoreOpenCount; }
    void enforceBlackholeIfTampered() override { ++tamperCheckCount; }
};

class ClientTests : public QObject {
    Q_OBJECT

private slots:
    void initTestCase();
    void testCryptoAndReplay();
    void testConfigLoadSave();
    void testStateMachineFailOpenAndLease();
    void testMasterLinkEndToEnd();
    void testFakeTcpAcceptFallsBackToUdpDiscovery();
    void testClockDriftChallengeSync();
    void testProbeMasterByIp();
    void testIpcServerAndClient();
    void testUiRendersYunoAssets();
};

void ClientTests::initTestCase() {
    qRegisterMetaType<netguard::NetworkState>("netguard::NetworkState");
    qRegisterMetaType<netguard::NetworkState>("NetworkState");
}

void ClientTests::testCryptoAndReplay() {
    QJsonObject p1{{QStringLiteral("b"), 2}, {QStringLiteral("a"), 1}};
    QJsonObject p2{{QStringLiteral("a"), 1}, {QStringLiteral("b"), 2}};

    const qint64 now = QDateTime::currentSecsSinceEpoch();
    const QString psk = QStringLiteral("test-secret-key");
    const QString sig1 = Crypto::computeHmacHex(psk, QStringLiteral("CMD_BLOCK"), now, QStringLiteral("n1"), p1);
    const QString sig2 = Crypto::computeHmacHex(psk, QStringLiteral("CMD_BLOCK"), now, QStringLiteral("n1"), p2);

    QCOMPARE(sig1, sig2);
    QVERIFY(Crypto::verifyHmacHex(psk, QStringLiteral("CMD_BLOCK"), now, QStringLiteral("n1"), p2, sig1));
    QVERIFY(!Crypto::verifyHmacHex(QStringLiteral("wrong-psk"), QStringLiteral("CMD_BLOCK"), now, QStringLiteral("n1"), p2, sig1));
    QVERIFY(Crypto::isTimestampValid(now - 10, now, 30));
    QVERIFY(!Crypto::isTimestampValid(now - 31, now, 30));

    NonceReplayGuard guard(60);
    QVERIFY(guard.checkAndRecord(QStringLiteral("nonce-1"), now));
    QVERIFY(!guard.checkAndRecord(QStringLiteral("nonce-1"), now + 1));
}

void ClientTests::testConfigLoadSave() {
    QTemporaryDir dir;
    QVERIFY(dir.isValid());
    const QString path = dir.filePath(QStringLiteral("config.json"));

    AppConfig cfg;
    cfg.staticMasterHost = QStringLiteral("10.0.0.5");
    cfg.masterPort = 9090;
    cfg.leaseTimeoutSec = 120;
    QVERIFY(cfg.saveToFile(path));

    bool ok = false;
    const AppConfig loaded = AppConfig::loadFromFile(path, &ok);
    QVERIFY(ok);
    QCOMPARE(loaded.staticMasterHost, QStringLiteral("10.0.0.5"));
    QCOMPARE(loaded.masterPort, static_cast<quint16>(9090));
    QCOMPARE(loaded.leaseTimeoutSec, 120);
}

void ClientTests::testStateMachineFailOpenAndLease() {
    MockNetworkEngine engine;
    StateMachine sm(&engine, 180, 200);

    sm.initializeOpen();
    QCOMPARE(sm.state(), NetworkState::Open);
    QCOMPARE(engine.cleanupCount, 1);

    sm.applyBlock(1);
    QCOMPARE(sm.state(), NetworkState::Blocked);
    QCOMPARE(engine.applyBlockCount, 1);

    QTest::qWait(500);
    QVERIFY(engine.tamperCheckCount >= 1);
    QCOMPARE(sm.state(), NetworkState::Blocked);

    QTest::qWait(800);
    QCOMPARE(sm.state(), NetworkState::Open);
    QCOMPARE(engine.restoreOpenCount, 1);

    sm.applyBlock(60);
    sm.onShutdown();
    QCOMPARE(sm.state(), NetworkState::Open);
    QCOMPARE(engine.restoreOpenCount, 2);
}

void ClientTests::testMasterLinkEndToEnd() {
    QTcpServer mockMaster;
    QVERIFY(mockMaster.listen(QHostAddress::LocalHost, 0));

    AppConfig cfg;
    cfg.staticMasterHost = QStringLiteral("127.0.0.1");
    cfg.masterPort = mockMaster.serverPort();
    cfg.pskHmac = QStringLiteral("integration-psk");
    cfg.leaseTimeoutSec = 60;
    cfg.tamperCheckIntervalMs = 500;

    MockNetworkEngine engine;
    StateMachine sm(&engine, cfg.leaseTimeoutSec, cfg.tamperCheckIntervalMs);
    sm.initializeOpen();

    MasterLink link(cfg, &sm);
    link.start();

    QList<QTcpSocket*> candidates;
    QTcpSocket* serverSock = nullptr;
    QVERIFY(QTest::qWaitFor([&]() {
        while (mockMaster.hasPendingConnections()) {
            candidates.append(mockMaster.nextPendingConnection());
        }
        for (QTcpSocket* cand : candidates) {
            if (cand->bytesAvailable() > 0) {
                serverSock = cand;
                return true;
            }
        }
        return false;
    }, 4000));
    QVERIFY(serverSock != nullptr);

    FrameBuffer fb;
    fb.append(serverSock->readAll());
    QByteArray frame;
    QVERIFY(fb.nextFrame(&frame));
    ControlMessage hello;
    QVERIFY(ControlMessage::fromJsonBytes(frame, &hello));
    QCOMPARE(hello.type, QStringLiteral("HELLO"));

    ControlMessage badBlock = ControlMessage::createSigned(QStringLiteral("CMD_BLOCK"), {}, QStringLiteral("bad-psk"));
    serverSock->write(badBlock.toFramedBytes());
    serverSock->flush();
    QTest::qWait(100);
    QCOMPARE(sm.state(), NetworkState::Open);

    ControlMessage goodBlock = ControlMessage::createSigned(QStringLiteral("CMD_BLOCK"), {}, cfg.pskHmac);
    serverSock->write(goodBlock.toFramedBytes());
    serverSock->flush();
    QVERIFY(QTest::qWaitFor([&]() { return sm.state() == NetworkState::Blocked; }, 2000));

    ControlMessage goodAllow = ControlMessage::createSigned(QStringLiteral("CMD_ALLOW"), {}, cfg.pskHmac);
    serverSock->write(goodAllow.toFramedBytes());
    serverSock->flush();
    QVERIFY(QTest::qWaitFor([&]() { return sm.state() == NetworkState::Open; }, 2000));

    link.stop();
}

void ClientTests::testFakeTcpAcceptFallsBackToUdpDiscovery() {
    // 1. Fake server mimicking a TUN/proxy adapter that accepts TCP and drops without HELLO.
    QTcpServer fakeProxy;
    QVERIFY(fakeProxy.listen(QHostAddress::LocalHost, 0));
    connect(&fakeProxy, &QTcpServer::newConnection, &fakeProxy, [&]() {
        while (QTcpSocket* s = fakeProxy.nextPendingConnection()) {
            // Immediately close after connect (like TUN proxy to dead 192.168.1.10:8080)
            s->close();
            s->deleteLater();
        }
    });

    // 2. Real Master (TCP + signed UDP discovery responder) on a different port.
    QTcpServer realMaster;
    QVERIFY(realMaster.listen(QHostAddress::LocalHost, 0));
    QUdpSocket masterUdp;
    QVERIFY(masterUdp.bind(QHostAddress(QHostAddress::LocalHost), 0));

    const QString psk = QStringLiteral("tun-fallback-psk");
    connect(&masterUdp, &QUdpSocket::readyRead, &masterUdp, [&]() {
        while (masterUdp.hasPendingDatagrams()) {
            QByteArray dg(static_cast<int>(masterUdp.pendingDatagramSize()), '\0');
            QHostAddress sender;
            quint16 senderPort = 0;
            masterUdp.readDatagram(dg.data(), dg.size(), &sender, &senderPort);
            ControlMessage msg;
            if (ControlMessage::fromJsonBytes(dg, &msg) && msg.type == QLatin1String("DISCOVER")) {
                ControlMessage reply = ControlMessage::createSigned(
                    QStringLiteral("BEACON_REPLY"),
                    QJsonObject{{QStringLiteral("port"), static_cast<int>(realMaster.serverPort())}},
                    psk
                );
                masterUdp.writeDatagram(reply.toJsonBytes(), sender, senderPort);
            }
        }
    });

    AppConfig cfg;
    cfg.staticMasterHost = QStringLiteral("127.0.0.1");
    cfg.masterPort = fakeProxy.serverPort();
    cfg.udpDiscoveryPort = masterUdp.localPort();
    cfg.pskHmac = psk;

    MockNetworkEngine engine;
    StateMachine sm(&engine, 60, 1000);
    sm.initializeOpen();

    MasterLink link(cfg, &sm);
    QSignalSpy connSpy(&link, &MasterLink::connectionChanged);
    link.start();

    // Expect realMaster to receive the connection after fakeProxy fails handshake.
    QVERIFY(QTest::qWaitFor([&]() { return realMaster.hasPendingConnections(); }, 5000));
    QTcpSocket* realSock = realMaster.nextPendingConnection();
    QVERIFY(realSock != nullptr);

    // Must NOT have emitted connectionChanged(true) during the fake proxy connection!
    QCOMPARE(connSpy.count(), 0);

    // Real Master sends signed HELLO reply -> now connectionChanged(true) emits once.
    ControlMessage helloAck = ControlMessage::createSigned(
        QStringLiteral("HELLO"),
        QJsonObject{{QStringLiteral("state"), QStringLiteral("OPEN")}, {QStringLiteral("lease_sec"), 60}},
        psk
    );
    realSock->write(helloAck.toFramedBytes());
    realSock->flush();

    QVERIFY(QTest::qWaitFor([&]() { return connSpy.count() == 1 && link.isConnected(); }, 2000));
    QCOMPARE(connSpy.first().first().toBool(), true);

    link.stop();
}

void ClientTests::testClockDriftChallengeSync() {
    QTcpServer mockMaster;
    QVERIFY(mockMaster.listen(QHostAddress::LocalHost, 0));

    const QString psk = QStringLiteral("clock-sync-psk");
    AppConfig cfg;
    cfg.staticMasterHost = QStringLiteral("127.0.0.1");
    cfg.masterPort = mockMaster.serverPort();
    cfg.pskHmac = psk;

    MockNetworkEngine engine;
    StateMachine sm(&engine, 60, 1000);
    sm.initializeOpen();

    MasterLink link(cfg, &sm);
    // Simulate a dead CMOS clock 1 hour behind Master
    link.setSimulatedClockSkewSec(-3600);
    link.start();

    QList<QTcpSocket*> candidates;
    QTcpSocket* serverSock = nullptr;
    QVERIFY(QTest::qWaitFor([&]() {
        while (mockMaster.hasPendingConnections()) {
            candidates.append(mockMaster.nextPendingConnection());
        }
        for (QTcpSocket* cand : candidates) {
            if (cand->bytesAvailable() > 0) {
                serverSock = cand;
                return true;
            }
        }
        return false;
    }, 4000));
    QVERIFY(serverSock != nullptr);

    // 1. Read drifted HELLO (ts ~ -3600s) and respond with TIME_SYNC challenge
    FrameBuffer fb;
    fb.append(serverSock->readAll());
    QByteArray frame;
    QVERIFY(fb.nextFrame(&frame));
    ControlMessage staleHello;
    QVERIFY(ControlMessage::fromJsonBytes(frame, &staleHello));
    QCOMPARE(staleHello.type, QStringLiteral("HELLO"));

    const qint64 realNow = QDateTime::currentSecsSinceEpoch();
    QVERIFY(!Crypto::isTimestampValid(staleHello.ts, realNow, 30));

    const ControlMessage syncMsg = ControlMessage::createSigned(
        QStringLiteral("TIME_SYNC"),
        QJsonObject{
            {QStringLiteral("reply_to_nonce"), staleHello.nonce},
            {QStringLiteral("master_ts"), realNow}
        },
        psk
    );
    serverSock->write(syncMsg.toFramedBytes());
    serverSock->flush();

    // 2. Client should re-send HELLO with synchronized timestamp within 30s of realNow
    QVERIFY(QTest::qWaitFor([&]() {
        if (serverSock->bytesAvailable() > 0) fb.append(serverSock->readAll());
        return fb.nextFrame(&frame);
    }, 3000));
    ControlMessage syncedHello;
    QVERIFY(ControlMessage::fromJsonBytes(frame, &syncedHello));
    QCOMPARE(syncedHello.type, QStringLiteral("HELLO"));
    QVERIFY(Crypto::isTimestampValid(syncedHello.ts, QDateTime::currentSecsSinceEpoch(), 30));

    // 3. Master replies with HELLO BLOCKED -> Client verifies and applies BLOCKED
    const ControlMessage helloAck = ControlMessage::createSigned(
        QStringLiteral("HELLO"),
        QJsonObject{{QStringLiteral("state"), QStringLiteral("BLOCKED")}, {QStringLiteral("lease_sec"), 60}},
        psk
    );
    serverSock->write(helloAck.toFramedBytes());
    serverSock->flush();

    QVERIFY(QTest::qWaitFor([&]() { return link.isConnected() && sm.state() == NetworkState::Blocked; }, 2000));
    link.stop();
}

void ClientTests::testProbeMasterByIp() {
    const QString psk = QStringLiteral("probe-psk");
    const quint16 fakeTcpPort = 18080;
    quint16 udpPort = 0;

    QThread worker;
    QObject responder;
    responder.moveToThread(&worker);
    QMetaObject::invokeMethod(&responder, [&]() {
        auto* sock = new QUdpSocket(&responder);
        if (!sock->bind(QHostAddress(QHostAddress::LocalHost), 0)) return;
        udpPort = sock->localPort();
        QObject::connect(sock, &QUdpSocket::readyRead, sock, [sock, psk, fakeTcpPort]() {
            while (sock->hasPendingDatagrams()) {
                QByteArray dg(static_cast<int>(sock->pendingDatagramSize()), '\0');
                QHostAddress sender;
                quint16 senderPort = 0;
                sock->readDatagram(dg.data(), dg.size(), &sender, &senderPort);
                ControlMessage msg;
                if (ControlMessage::fromJsonBytes(dg, &msg) && msg.type == QLatin1String("DISCOVER")) {
                    ControlMessage reply = ControlMessage::createSigned(
                        QStringLiteral("BEACON_REPLY"),
                        QJsonObject{{QStringLiteral("port"), static_cast<int>(fakeTcpPort)}},
                        psk
                    );
                    sock->writeDatagram(reply.toJsonBytes(), sender, senderPort);
                }
            }
        });
    }, Qt::QueuedConnection);
    worker.start();

    QVERIFY(QTest::qWaitFor([&]() { return udpPort != 0; }, 2000));

    quint16 discoveredPort = 0;
    QString detail;
    QVERIFY(DiscoveryClient::probeMasterByIp(
        QStringLiteral("127.0.0.1"), fakeTcpPort, udpPort, psk, &discoveredPort, &detail
    ));
    QCOMPARE(discoveredPort, fakeTcpPort);
    QVERIFY(!DiscoveryClient::probeMasterByIp(
        QStringLiteral("not-an-ip"), fakeTcpPort, udpPort, psk, &discoveredPort, &detail
    ));

    worker.quit();
    worker.wait();
}

void ClientTests::testIpcServerAndClient() {
    AppConfig cfg;
    cfg.adminExitPwdHash = Crypto::sha256Hex(QStringLiteral("admin123"));

    MockNetworkEngine engine;
    StateMachine sm(&engine, 60, 1000);
    sm.initializeOpen();

    UiWatchdog watchdog;
    IpcServer server(cfg, &sm, &watchdog);
    const QString pipeName = QStringLiteral("NetGuardClientTestIpc_%1").arg(QCoreApplication::applicationPid());
    QVERIFY(server.start(pipeName));

    IpcClient client;
    QSignalSpy stateSpy(&client, &IpcClient::stateUpdated);
    QSignalSpy exitSpy(&client, &IpcClient::adminExitResult);
    client.connectToService(pipeName);

    QVERIFY(stateSpy.wait(2000));
    QCOMPARE(stateSpy.first().at(0).value<NetworkState>(), NetworkState::Open);

    client.requestAdminExit(QStringLiteral("wrong"));
    QVERIFY(exitSpy.wait(2000));
    QCOMPARE(exitSpy.last().at(0).toBool(), false);

    client.requestAdminExit(QStringLiteral("admin123"));
    QVERIFY(exitSpy.wait(2000));
    QCOMPARE(exitSpy.last().at(0).toBool(), true);

    server.stop();
}

void ClientTests::testUiRendersYunoAssets() {
    QVERIFY(!QPixmap(QStringLiteral(":/assets/yuno_open.png")).isNull());
    QVERIFY(!QPixmap(QStringLiteral(":/assets/yuno_blocked.png")).isNull());
    QVERIFY(!QPixmap(QStringLiteral(":/assets/school_badge.png")).isNull());

    IpcClient ipc;
    TrayAndWindow win(&ipc);
    win.show();
    QVERIFY(QTest::qWaitForWindowExposed(&win, 2000));

    const QString snapDir = qEnvironmentVariable("NETGUARD_SNAPSHOT_DIR");
    if (!snapDir.isEmpty()) {
        QDir().mkpath(snapDir);
        win.grab().save(snapDir + QStringLiteral("/client_open.png"));
    }

    // Trigger BLOCKED state update via QMetaObject
    QMetaObject::invokeMethod(&win, "onStateUpdated",
                              Q_ARG(netguard::NetworkState, NetworkState::Blocked),
                              Q_ARG(bool, true),
                              Q_ARG(QString, QStringLiteral("当前处于课堂管控状态，外网访问已禁用")));
    QCoreApplication::processEvents();

    if (!snapDir.isEmpty()) {
        win.grab().save(snapDir + QStringLiteral("/client_blocked.png"));
    }
    win.hide();
}

QTEST_MAIN(ClientTests)
#include "ClientTests.moc"
