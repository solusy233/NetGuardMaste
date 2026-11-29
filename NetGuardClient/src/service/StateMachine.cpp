#include "service/StateMachine.h"

#include <QDebug>

namespace netguard {

StateMachine::StateMachine(INetworkEngine* engine,
                           int leaseTimeoutSec,
                           int tamperIntervalMs,
                           QObject* parent)
    : QObject(parent)
    , m_engine(engine)
    , m_tamperGuard(new TamperGuard(engine, tamperIntervalMs, this))
    , m_defaultLeaseSec(qMax(10, leaseTimeoutSec)) {
    m_leaseTimer.setSingleShot(true);
    connect(&m_leaseTimer, &QTimer::timeout, this, &StateMachine::onLeaseTimeout);
}

void StateMachine::initializeOpen() {
    m_tamperGuard->stop();
    m_leaseTimer.stop();
    m_state = NetworkState::Open;
    if (m_engine) {
        m_engine->cleanupAndRestore();
    }
    emit stateChanged(m_state);
}

void StateMachine::applyBlock(int overrideLeaseSec) {
    const int leaseSec = overrideLeaseSec > 0 ? overrideLeaseSec : m_defaultLeaseSec;
    const bool transitioning = (m_state != NetworkState::Blocked);
    m_state = NetworkState::Blocked;

    if (m_engine) {
        if (transitioning) {
            m_engine->applyBlock();
        } else {
            m_engine->enforceBlackholeIfTampered();
        }
    }

    m_tamperGuard->start();
    m_leaseTimer.start(leaseSec * 1000);

    if (transitioning) {
        qInfo() << "StateMachine -> BLOCKED (lease" << leaseSec << "s)";
        emit stateChanged(m_state);
    }
}

void StateMachine::applyAllow() {
    m_tamperGuard->stop();
    m_leaseTimer.stop();

    const bool transitioning = (m_state != NetworkState::Open);
    m_state = NetworkState::Open;

    if (m_engine) {
        m_engine->restoreOpen();
    }

    if (transitioning) {
        qInfo() << "StateMachine -> OPEN";
        emit stateChanged(m_state);
    }
}

void StateMachine::refreshLease() {
    if (m_state == NetworkState::Blocked && m_leaseTimer.isActive()) {
        m_leaseTimer.start(m_leaseTimer.interval());
    }
}

void StateMachine::onShutdown() {
    qInfo() << "StateMachine shutdown cleanup -> OPEN";
    applyAllow();
}

void StateMachine::onLeaseTimeout() {
    if (m_state == NetworkState::Blocked) {
        qWarning() << "Lease timeout reached; Fail-Open restoring OPEN state";
        applyAllow();
    }
}

} // namespace netguard
