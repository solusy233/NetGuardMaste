#include "service/ServiceRunner.h"
#include "service/IpcServer.h"
#include "service/MasterLink.h"
#include "service/NetworkEngine.h"
#include "service/ServiceHost.h"
#include "service/StateMachine.h"
#include "service/UiWatchdog.h"

#include <QCoreApplication>

namespace netguard {

int runServiceMode(int argc, char* argv[], const AppConfig& config, ServiceHost* host, bool enableWatchdog) {
    QCoreApplication app(argc, argv);

    WinNetworkEngine networkEngine;
    StateMachine stateMachine(&networkEngine, config.leaseTimeoutSec, config.tamperCheckIntervalMs);
    UiWatchdog watchdog;
    IpcServer ipcServer(config, &stateMachine, &watchdog);
    MasterLink masterLink(config, &stateMachine);

    QObject::connect(&masterLink, &MasterLink::masterHostChanged,
                     &ipcServer, &IpcServer::setMasterHost);
    QObject::connect(&masterLink, &MasterLink::connectionChanged,
                     &ipcServer, &IpcServer::setMasterConnected);

    if (host) {
        QObject::connect(host, &ServiceHost::sessionChanged,
                         &watchdog, &UiWatchdog::onSessionChanged);
        QObject::connect(host, &ServiceHost::stopRequested, &app, [&]() {
            masterLink.stop();
            watchdog.stop();
            stateMachine.onShutdown();
            ipcServer.stop();
            app.quit();
        });
    }

    // Fail-Open invariant: always initialize OPEN and clean up any leftover state.
    stateMachine.initializeOpen();
    ipcServer.start();
    if (enableWatchdog) {
        watchdog.start();
    }
    masterLink.start();

    const int rc = app.exec();
    stateMachine.onShutdown();
    return rc;
}

} // namespace netguard
