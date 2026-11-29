#pragma once

#include <QObject>
#include <QString>
#include <functional>

namespace netguard {

class ServiceHost : public QObject {
    Q_OBJECT
public:
    using RunCallback = std::function<int(int argc, char* argv[], ServiceHost* host)>;

    explicit ServiceHost(QObject* parent = nullptr);
    ~ServiceHost() override = default;

    static int run(int argc, char* argv[], RunCallback callback);
    static bool installService(const QString& binaryPath, QString* errorOut = nullptr);
    static bool uninstallService(QString* errorOut = nullptr);

signals:
    void stopRequested();
    void sessionChanged(quint32 eventType, quint32 sessionId);
};

} // namespace netguard
