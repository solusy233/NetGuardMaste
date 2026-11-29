#pragma once

#include <QObject>
#include <QTimer>

namespace netguard {

class INetworkEngine;

class TamperGuard : public QObject {
    Q_OBJECT
public:
    TamperGuard(INetworkEngine* engine, int checkIntervalMs, QObject* parent = nullptr);

    void start();
    void stop();
    bool isActive() const { return m_timer.isActive(); }

private slots:
    void onTick();

private:
    INetworkEngine* m_engine = nullptr;
    QTimer m_timer;
};

} // namespace netguard
