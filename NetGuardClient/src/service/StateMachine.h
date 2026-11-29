#pragma once

#include "common/Protocol.h"
#include "service/NetworkEngine.h"
#include "service/TamperGuard.h"

#include <QObject>
#include <QTimer>

namespace netguard {

class StateMachine : public QObject {
    Q_OBJECT
public:
    StateMachine(INetworkEngine* engine,
                 int leaseTimeoutSec,
                 int tamperIntervalMs,
                 QObject* parent = nullptr);

    NetworkState state() const { return m_state; }

    void initializeOpen();
    void applyBlock(int overrideLeaseSec = -1);
    void applyAllow();
    void refreshLease();
    void onShutdown();

signals:
    void stateChanged(netguard::NetworkState newState);

private slots:
    void onLeaseTimeout();

private:
    INetworkEngine* m_engine = nullptr;
    TamperGuard* m_tamperGuard = nullptr;
    QTimer m_leaseTimer;
    int m_defaultLeaseSec = 180;
    NetworkState m_state = NetworkState::Open;
};

} // namespace netguard
