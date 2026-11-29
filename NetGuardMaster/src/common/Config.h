#pragma once

#include <QString>

namespace netguard {

struct AppConfig {
    QString staticMasterHost = QStringLiteral("192.168.1.10");
    quint16 masterPort = 8080;
    quint16 udpDiscoveryPort = 9999;
    QString beaconDomain;
    QString pskHmac = QStringLiteral("shared-secret-key");
    // Default SHA-256 of "admin123" for initial deployment; override in config.json.
    QString adminExitPwdHash = QStringLiteral("240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9");
    int leaseTimeoutSec = 180;
    int tamperCheckIntervalMs = 2000;

    static QString defaultConfigPath();
    static AppConfig loadFromFile(const QString& path, bool* ok = nullptr);
    bool saveToFile(const QString& path) const;
    static bool applyReadOnlyAcl(const QString& path);
};

} // namespace netguard
