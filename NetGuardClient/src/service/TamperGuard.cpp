#include "service/TamperGuard.h"
#include "service/NetworkEngine.h"

namespace netguard {

TamperGuard::TamperGuard(INetworkEngine* engine, int checkIntervalMs, QObject* parent)
    : QObject(parent)
    , m_engine(engine) {
    m_timer.setInterval(qMax(200, checkIntervalMs));
    connect(&m_timer, &QTimer::timeout, this, &TamperGuard::onTick);
}

void TamperGuard::start() {
    if (!m_timer.isActive()) {
        m_timer.start();
    }
}

void TamperGuard::stop() {
    if (m_timer.isActive()) {
        m_timer.stop();
    }
}

void TamperGuard::onTick() {
    if (m_engine) {
        m_engine->enforceBlackholeIfTampered();
    }
}

} // namespace netguard
