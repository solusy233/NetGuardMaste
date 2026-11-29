#include "service/NetworkEngine.h"

#include <QDebug>
#include <QLibrary>
#include <QProcess>
#include <QSettings>

#ifdef Q_OS_WIN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#endif

namespace netguard {

namespace {
constexpr const char* kEdgePolicyReg = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Microsoft\\Edge";
constexpr const char* kChromePolicyReg = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Google\\Chrome";
constexpr const char* kFirefoxDohPolicyReg = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Policies\\Mozilla\\Firefox\\DNSOverHTTPS";
constexpr const char* kTcpipInterfacesReg = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces";
constexpr const char* kTcpip6InterfacesReg = "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Tcpip6\\Parameters\\Interfaces";

bool isStaticDnsConfiguredInReg(const QString& regRoot, const QString& guid) {
    QSettings reg(regRoot + QLatin1Char('\\') + guid, QSettings::NativeFormat);
    const QString ns = reg.value(QStringLiteral("NameServer")).toString().trimmed();
    return !ns.isEmpty();
}
} // namespace

QList<WinNetworkEngine::AdapterInfo> WinNetworkEngine::enumerateActiveAdapters() const {
    QList<AdapterInfo> result;
#ifdef Q_OS_WIN
    ULONG bufLen = 16384;
    QByteArray buffer;
    ULONG ret = ERROR_BUFFER_OVERFLOW;
    for (int attempt = 0; attempt < 3 && ret == ERROR_BUFFER_OVERFLOW; ++attempt) {
        buffer.resize(static_cast<int>(bufLen));
        ret = GetAdaptersAddresses(
            AF_UNSPEC,
            GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS,
            nullptr,
            reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data()),
            &bufLen
        );
    }
    if (ret != NO_ERROR) {
        return result;
    }

    for (PIP_ADAPTER_ADDRESSES aa = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buffer.data());
         aa != nullptr;
         aa = aa->Next) {
        if (aa->OperStatus != IfOperStatusUp) {
            continue;
        }
        if (aa->IfType == IF_TYPE_SOFTWARE_LOOPBACK || aa->IfType == IF_TYPE_TUNNEL) {
            continue;
        }

        AdapterInfo info;
        info.ifIndex = aa->IfIndex;
        info.ipv6IfIndex = aa->Ipv6IfIndex;
        info.guid = QString::fromLatin1(aa->AdapterName);
        info.hasGateway = (aa->FirstGatewayAddress != nullptr);

        for (PIP_ADAPTER_DNS_SERVER_ADDRESS dns = aa->FirstDnsServerAddress;
             dns != nullptr;
             dns = dns->Next) {
            char addrBuf[INET6_ADDRSTRLEN] = {};
            const sockaddr* sa = dns->Address.lpSockaddr;
            if (!sa) continue;
            if (sa->sa_family == AF_INET) {
                const auto* sin = reinterpret_cast<const sockaddr_in*>(sa);
                if (inet_ntop(AF_INET, const_cast<void*>(static_cast<const void*>(&sin->sin_addr)), addrBuf, sizeof(addrBuf))) {
                    info.currentIpv4Dns.append(QString::fromLatin1(addrBuf));
                }
            } else if (sa->sa_family == AF_INET6) {
                const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(sa);
                if (inet_ntop(AF_INET6, const_cast<void*>(static_cast<const void*>(&sin6->sin6_addr)), addrBuf, sizeof(addrBuf))) {
                    info.currentIpv6Dns.append(QString::fromLatin1(addrBuf));
                }
            }
        }
        // Skip idle virtual/host-only adapters with neither gateway nor DNS unless already tracked in backup.
        if (!info.hasGateway && info.currentIpv4Dns.isEmpty() && info.currentIpv6Dns.isEmpty() && !m_backups.contains(info.guid)) {
            continue;
        }
        result.append(info);
    }
#endif
    return result;
}

void WinNetworkEngine::snapshotAdapterIfNeeded(const AdapterInfo& info) {
    if (m_backups.contains(info.guid)) {
        return;
    }
    AdapterDnsBackup backup;
    backup.ifIndex = info.ifIndex;
    backup.ipv6IfIndex = info.ipv6IfIndex;
    backup.adapterGuid = info.guid;
    backup.ipv4Dhcp = !isStaticDnsConfiguredInReg(QString::fromLatin1(kTcpipInterfacesReg), info.guid);
    backup.ipv6Dhcp = !isStaticDnsConfiguredInReg(QString::fromLatin1(kTcpip6InterfacesReg), info.guid);
    if (!backup.ipv4Dhcp) {
        backup.ipv4Dns = info.currentIpv4Dns;
    }
    if (!backup.ipv6Dhcp) {
        backup.ipv6Dns = info.currentIpv6Dns;
    }
    m_backups.insert(info.guid, backup);
}

void WinNetworkEngine::setBlackholeOnAdapter(const AdapterInfo& info) {
    if (info.ifIndex != 0) {
        runNetsh({
            QStringLiteral("interface"), QStringLiteral("ipv4"), QStringLiteral("set"),
            QStringLiteral("dnsservers"), QStringLiteral("name=%1").arg(info.ifIndex),
            QStringLiteral("static"), QStringLiteral("127.0.0.1"), QStringLiteral("validate=no")
        });
    }
    if (info.ipv6IfIndex != 0) {
        runNetsh({
            QStringLiteral("interface"), QStringLiteral("ipv6"), QStringLiteral("set"),
            QStringLiteral("dnsservers"), QStringLiteral("name=%1").arg(info.ipv6IfIndex),
            QStringLiteral("static"), QStringLiteral("::1"), QStringLiteral("validate=no")
        });
    }
}

void WinNetworkEngine::restoreAdapter(const AdapterDnsBackup& backup) {
    if (backup.ifIndex != 0) {
        if (backup.ipv4Dhcp || backup.ipv4Dns.isEmpty()) {
            runNetsh({
                QStringLiteral("interface"), QStringLiteral("ipv4"), QStringLiteral("set"),
                QStringLiteral("dnsservers"), QStringLiteral("name=%1").arg(backup.ifIndex),
                QStringLiteral("dhcp")
            });
        } else {
            runNetsh({
                QStringLiteral("interface"), QStringLiteral("ipv4"), QStringLiteral("set"),
                QStringLiteral("dnsservers"), QStringLiteral("name=%1").arg(backup.ifIndex),
                QStringLiteral("static"), backup.ipv4Dns.first(), QStringLiteral("validate=no")
            });
            for (int i = 1; i < backup.ipv4Dns.size(); ++i) {
                runNetsh({
                    QStringLiteral("interface"), QStringLiteral("ipv4"), QStringLiteral("add"),
                    QStringLiteral("dnsservers"), QStringLiteral("name=%1").arg(backup.ifIndex),
                    backup.ipv4Dns.at(i), QStringLiteral("validate=no")
                });
            }
        }
    }

    const quint32 v6Idx = (backup.ipv6IfIndex != 0) ? backup.ipv6IfIndex : backup.ifIndex;
    if (v6Idx != 0) {
        if (backup.ipv6Dhcp || backup.ipv6Dns.isEmpty()) {
            runNetsh({
                QStringLiteral("interface"), QStringLiteral("ipv6"), QStringLiteral("set"),
                QStringLiteral("dnsservers"), QStringLiteral("name=%1").arg(v6Idx),
                QStringLiteral("dhcp")
            });
        } else {
            runNetsh({
                QStringLiteral("interface"), QStringLiteral("ipv6"), QStringLiteral("set"),
                QStringLiteral("dnsservers"), QStringLiteral("name=%1").arg(v6Idx),
                QStringLiteral("static"), backup.ipv6Dns.first(), QStringLiteral("validate=no")
            });
        }
    }
}

void WinNetworkEngine::setBrowserDohDisabled(bool disabled) {
    const QStringList roots = {
        QString::fromLatin1(kEdgePolicyReg),
        QString::fromLatin1(kChromePolicyReg)
    };
    for (const QString& root : roots) {
        QSettings reg(root, QSettings::NativeFormat);
        if (disabled) {
            reg.setValue(QStringLiteral("DnsOverHttpsMode"), QStringLiteral("off"));
        } else {
            reg.remove(QStringLiteral("DnsOverHttpsMode"));
        }
    }

    QSettings firefoxDoh(QString::fromLatin1(kFirefoxDohPolicyReg), QSettings::NativeFormat);
    if (disabled) {
        firefoxDoh.setValue(QStringLiteral("Enabled"), 0);
        firefoxDoh.setValue(QStringLiteral("Locked"), 1);
    } else {
        firefoxDoh.remove(QStringLiteral("Enabled"));
        firefoxDoh.remove(QStringLiteral("Locked"));
    }
}

void WinNetworkEngine::flushDnsCache() {
#ifdef Q_OS_WIN
    using DnsFlushFn = BOOL(WINAPI*)();
    QLibrary dnsapi(QStringLiteral("dnsapi"));
    if (auto fn = reinterpret_cast<DnsFlushFn>(dnsapi.resolve("DnsFlushResolverCache"))) {
        fn();
        return;
    }
    QProcess::execute(QStringLiteral("ipconfig"), {QStringLiteral("/flushdns")});
#endif
}

bool WinNetworkEngine::runNetsh(const QStringList& args) {
    QProcess proc;
#ifdef Q_OS_WIN
    proc.setCreateProcessArgumentsModifier([](QProcess::CreateProcessArguments* cpArgs) {
        cpArgs->flags |= CREATE_NO_WINDOW;
    });
#endif
    proc.start(QStringLiteral("netsh"), args);
    if (!proc.waitForFinished(5000)) {
        proc.kill();
        return false;
    }
    return proc.exitStatus() == QProcess::NormalExit && proc.exitCode() == 0;
}

void WinNetworkEngine::cleanupAndRestore() {
    // On startup, restore any adapter left with blackhole DNS back to DHCP and clear DoH policy.
    const auto adapters = enumerateActiveAdapters();
    for (const AdapterInfo& info : adapters) {
        const bool hasBlackholeV4 = info.currentIpv4Dns.contains(QStringLiteral("127.0.0.1"));
        const bool hasBlackholeV6 = info.currentIpv6Dns.contains(QStringLiteral("::1"));
        if (hasBlackholeV4 && info.ifIndex != 0) {
            runNetsh({
                QStringLiteral("interface"), QStringLiteral("ipv4"), QStringLiteral("set"),
                QStringLiteral("dnsservers"), QStringLiteral("name=%1").arg(info.ifIndex),
                QStringLiteral("dhcp")
            });
        }
        if (hasBlackholeV6 && info.ipv6IfIndex != 0) {
            runNetsh({
                QStringLiteral("interface"), QStringLiteral("ipv6"), QStringLiteral("set"),
                QStringLiteral("dnsservers"), QStringLiteral("name=%1").arg(info.ipv6IfIndex),
                QStringLiteral("dhcp")
            });
        }
    }
    setBrowserDohDisabled(false);
    flushDnsCache();
    m_backups.clear();
}

void WinNetworkEngine::applyBlock() {
    const auto adapters = enumerateActiveAdapters();
    for (const AdapterInfo& info : adapters) {
        snapshotAdapterIfNeeded(info);
        setBlackholeOnAdapter(info);
    }
    setBrowserDohDisabled(true);
    flushDnsCache();
}

void WinNetworkEngine::restoreOpen() {
    for (auto it = m_backups.cbegin(); it != m_backups.cend(); ++it) {
        restoreAdapter(it.value());
    }
    m_backups.clear();
    setBrowserDohDisabled(false);
    flushDnsCache();
}

void WinNetworkEngine::enforceBlackholeIfTampered() {
    bool fixedAny = false;
    const auto adapters = enumerateActiveAdapters();
    for (const AdapterInfo& info : adapters) {
        snapshotAdapterIfNeeded(info);
        const bool v4Ok = (info.currentIpv4Dns.size() == 1 && info.currentIpv4Dns.first() == QStringLiteral("127.0.0.1"));
        const bool v6Ok = info.currentIpv6Dns.isEmpty() ||
                          (info.currentIpv6Dns.size() == 1 && info.currentIpv6Dns.first() == QStringLiteral("::1"));
        if (!v4Ok || !v6Ok) {
            qInfo() << "TamperGuard detected DNS deviation on adapter" << info.guid << "-> re-applying blackhole";
            setBlackholeOnAdapter(info);
            fixedAny = true;
        }
    }
    if (fixedAny) {
        setBrowserDohDisabled(true);
        flushDnsCache();
    }
}

} // namespace netguard
