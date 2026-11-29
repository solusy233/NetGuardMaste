#pragma once

#include <QHash>
#include <QString>
#include <QStringList>

namespace netguard {

class INetworkEngine {
public:
    virtual ~INetworkEngine() = default;
    virtual void cleanupAndRestore() = 0;
    virtual void applyBlock() = 0;
    virtual void restoreOpen() = 0;
    virtual void enforceBlackholeIfTampered() = 0;
};

class WinNetworkEngine : public INetworkEngine {
public:
    WinNetworkEngine() = default;

    void cleanupAndRestore() override;
    void applyBlock() override;
    void restoreOpen() override;
    void enforceBlackholeIfTampered() override;

private:
    struct AdapterDnsBackup {
        quint32 ifIndex = 0;
        quint32 ipv6IfIndex = 0;
        QString adapterGuid;
        QStringList ipv4Dns;
        QStringList ipv6Dns;
        bool ipv4Dhcp = true;
        bool ipv6Dhcp = true;
    };

    struct AdapterInfo {
        quint32 ifIndex = 0;
        quint32 ipv6IfIndex = 0;
        QString guid;
        QStringList currentIpv4Dns;
        QStringList currentIpv6Dns;
        bool hasGateway = false;
    };

    QList<AdapterInfo> enumerateActiveAdapters() const;
    void snapshotAdapterIfNeeded(const AdapterInfo& info);
    void setBlackholeOnAdapter(const AdapterInfo& info);
    void restoreAdapter(const AdapterDnsBackup& backup);
    void setBrowserDohDisabled(bool disabled);
    void flushDnsCache();
    bool runNetsh(const QStringList& args);

    QHash<QString, AdapterDnsBackup> m_backups;
};

} // namespace netguard
