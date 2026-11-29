#include "common/Config.h"

#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonDocument>
#include <QJsonObject>

#ifdef Q_OS_WIN
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>
#endif

namespace netguard {

QString AppConfig::defaultConfigPath() {
    return QStringLiteral("C:/ProgramData/NetGuard/config.json");
}

AppConfig AppConfig::loadFromFile(const QString& path, bool* ok) {
    AppConfig cfg;
    QFile file(path);
    if (!file.open(QIODevice::ReadOnly | QIODevice::Text)) {
        if (ok) *ok = false;
        return cfg;
    }

    QJsonParseError err;
    const QJsonDocument doc = QJsonDocument::fromJson(file.readAll(), &err);
    if (err.error != QJsonParseError::NoError || !doc.isObject()) {
        if (ok) *ok = false;
        return cfg;
    }

    const QJsonObject obj = doc.object();
    if (obj.contains(QStringLiteral("static_master_host"))) {
        cfg.staticMasterHost = obj.value(QStringLiteral("static_master_host")).toString(cfg.staticMasterHost);
    }
    if (obj.contains(QStringLiteral("master_port"))) {
        const int port = obj.value(QStringLiteral("master_port")).toInt(cfg.masterPort);
        if (port > 0 && port <= 65535) cfg.masterPort = static_cast<quint16>(port);
    }
    if (obj.contains(QStringLiteral("udp_discovery_port"))) {
        const int port = obj.value(QStringLiteral("udp_discovery_port")).toInt(cfg.udpDiscoveryPort);
        if (port > 0 && port <= 65535) cfg.udpDiscoveryPort = static_cast<quint16>(port);
    }
    if (obj.contains(QStringLiteral("beacon_domain"))) {
        cfg.beaconDomain = obj.value(QStringLiteral("beacon_domain")).toString();
    }
    if (obj.contains(QStringLiteral("psk_hmac"))) {
        cfg.pskHmac = obj.value(QStringLiteral("psk_hmac")).toString(cfg.pskHmac);
    }
    if (obj.contains(QStringLiteral("admin_exit_pwd_hash"))) {
        cfg.adminExitPwdHash = obj.value(QStringLiteral("admin_exit_pwd_hash")).toString(cfg.adminExitPwdHash).toLower();
    }
    if (obj.contains(QStringLiteral("lease_timeout_sec"))) {
        cfg.leaseTimeoutSec = qMax(10, obj.value(QStringLiteral("lease_timeout_sec")).toInt(cfg.leaseTimeoutSec));
    }
    if (obj.contains(QStringLiteral("tamper_check_interval_ms"))) {
        cfg.tamperCheckIntervalMs = qMax(200, obj.value(QStringLiteral("tamper_check_interval_ms")).toInt(cfg.tamperCheckIntervalMs));
    }

    if (ok) *ok = true;
    return cfg;
}

bool AppConfig::saveToFile(const QString& path) const {
    const QFileInfo fi(path);
    QDir().mkpath(fi.absolutePath());

    QJsonObject obj;
    obj.insert(QStringLiteral("static_master_host"), staticMasterHost);
    obj.insert(QStringLiteral("master_port"), static_cast<int>(masterPort));
    obj.insert(QStringLiteral("udp_discovery_port"), static_cast<int>(udpDiscoveryPort));
    if (!beaconDomain.isEmpty()) {
        obj.insert(QStringLiteral("beacon_domain"), beaconDomain);
    }
    obj.insert(QStringLiteral("psk_hmac"), pskHmac);
    obj.insert(QStringLiteral("admin_exit_pwd_hash"), adminExitPwdHash);
    obj.insert(QStringLiteral("lease_timeout_sec"), leaseTimeoutSec);
    obj.insert(QStringLiteral("tamper_check_interval_ms"), tamperCheckIntervalMs);

    QFile file(path);
    if (!file.open(QIODevice::WriteOnly | QIODevice::Truncate | QIODevice::Text)) {
        return false;
    }
    file.write(QJsonDocument(obj).toJson(QJsonDocument::Indented));
    file.close();
    return true;
}

bool AppConfig::applyReadOnlyAcl(const QString& path) {
#ifdef Q_OS_WIN
    // Grant SYSTEM & Administrators Full Control, Users Read-Only; disable inheritance.
    PSECURITY_DESCRIPTOR sd = nullptr;
    const wchar_t* sddl = L"D:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)";
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, SDDL_REVISION_1, &sd, nullptr)) {
        return false;
    }

    PACL dacl = nullptr;
    BOOL daclPresent = FALSE;
    BOOL daclDefaulted = FALSE;
    bool ok = false;
    if (GetSecurityDescriptorDacl(sd, &daclPresent, &dacl, &daclDefaulted) && daclPresent) {
        std::wstring wpath = QDir::toNativeSeparators(path).toStdWString();
        DWORD res = SetNamedSecurityInfoW(
            const_cast<LPWSTR>(wpath.c_str()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            nullptr,
            nullptr,
            dacl,
            nullptr
        );
        ok = (res == ERROR_SUCCESS);
    }
    LocalFree(sd);
    return ok;
#else
    Q_UNUSED(path);
    return true;
#endif
}

} // namespace netguard
