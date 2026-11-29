#include "common/Config.h"
#include "service/DiscoveryClient.h"
#include "service/ServiceHost.h"
#include "service/ServiceRunner.h"
#include "ui/IpcClient.h"
#include "ui/TrayAndWindow.h"

#include <QApplication>
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QStringList>

#include <cstdio>

#ifdef Q_OS_WIN
#include <windows.h>
#endif

namespace {
#ifdef Q_OS_WIN
class SingleInstanceGuard {
public:
    explicit SingleInstanceGuard(const wchar_t* name) {
        m_handle = CreateMutexW(nullptr, FALSE, name);
        if (m_handle && GetLastError() == ERROR_ALREADY_EXISTS) {
            m_alreadyRunning = true;
        }
    }
    ~SingleInstanceGuard() {
        if (m_handle) {
            CloseHandle(m_handle);
        }
    }
    bool isAlreadyRunning() const { return m_alreadyRunning; }

private:
    HANDLE m_handle = nullptr;
    bool m_alreadyRunning = false;
};
#endif
} // namespace

int main(int argc, char* argv[]) {
    bool isService = false;
    bool isUi = false;
    bool installSvc = false;
    bool uninstallSvc = false;
    bool initConfig = false;
    bool enableWatchdog = true;
    QString masterIpOverride;
    quint16 masterPortOverride = 0;
    QString findIpTarget;
    QString configPath = netguard::AppConfig::defaultConfigPath();

    for (int i = 1; i < argc; ++i) {
        const QString arg = QString::fromLocal8Bit(argv[i]);
        if (arg == QLatin1String("--service")) {
            isService = true;
        } else if (arg == QLatin1String("--ui")) {
            isUi = true;
        } else if (arg == QLatin1String("--install-service")) {
            installSvc = true;
        } else if (arg == QLatin1String("--uninstall-service")) {
            uninstallSvc = true;
        } else if (arg == QLatin1String("--init-config")) {
            initConfig = true;
        } else if (arg == QLatin1String("--no-watchdog")) {
            enableWatchdog = false;
        } else if (arg == QLatin1String("--config") && i + 1 < argc) {
            configPath = QString::fromLocal8Bit(argv[++i]);
        } else if (arg == QLatin1String("--master-ip") && i + 1 < argc) {
            masterIpOverride = QString::fromLocal8Bit(argv[++i]);
        } else if (arg == QLatin1String("--master-port") && i + 1 < argc) {
            masterPortOverride = static_cast<quint16>(QString::fromLocal8Bit(argv[++i]).toUInt());
        } else if ((arg == QLatin1String("--find-ip") || arg == QLatin1String("--probe-ip")) && i + 1 < argc) {
            findIpTarget = QString::fromLocal8Bit(argv[++i]);
        }
    }

    if (!findIpTarget.isEmpty()) {
        QCoreApplication app(argc, argv);
        bool loaded = false;
        netguard::AppConfig config = netguard::AppConfig::loadFromFile(configPath, &loaded);
        if (masterPortOverride > 0) config.masterPort = masterPortOverride;
        quint16 foundPort = 0;
        QString detail;
        const bool found = netguard::DiscoveryClient::probeMasterByIp(
            findIpTarget, config.masterPort, config.udpDiscoveryPort, config.pskHmac, &foundPort, &detail
        );
        std::printf("%s\n", qPrintable(detail));
        return found ? 0 : 1;
    }

    if (initConfig) {
        netguard::AppConfig cfg;
        if (!cfg.saveToFile(configPath)) {
            std::fprintf(stderr, "Failed to save config to %s\n", qPrintable(configPath));
            return 1;
        }
        netguard::AppConfig::applyReadOnlyAcl(configPath);
        std::printf("Initialized config at %s\n", qPrintable(configPath));
        return 0;
    }

    if (installSvc) {
        QCoreApplication app(argc, argv);
        QString err;
        const QString exe = QDir::toNativeSeparators(QCoreApplication::applicationFilePath());
        if (!netguard::ServiceHost::installService(exe, &err)) {
            std::fprintf(stderr, "Install service failed: %s\n", qPrintable(err));
            return 1;
        }
        std::printf("Service installed successfully.\n");
        return 0;
    }

    if (uninstallSvc) {
        QString err;
        if (!netguard::ServiceHost::uninstallService(&err)) {
            std::fprintf(stderr, "Uninstall service failed: %s\n", qPrintable(err));
            return 1;
        }
        std::printf("Service uninstalled successfully.\n");
        return 0;
    }

    if (isService) {
#ifdef Q_OS_WIN
        SingleInstanceGuard svcGuard(L"Local\\NetGuardClientServiceInstance");
        if (svcGuard.isAlreadyRunning()) {
            std::fprintf(stderr, "NetGuardClient service is already running.\n");
            return 0;
        }
#endif
        bool loaded = false;
        netguard::AppConfig config = netguard::AppConfig::loadFromFile(configPath, &loaded);
        if (!masterIpOverride.isEmpty()) config.staticMasterHost = masterIpOverride;
        if (masterPortOverride > 0) config.masterPort = masterPortOverride;
        return netguard::ServiceHost::run(argc, argv, [&](int sArgc, char* sArgv[], netguard::ServiceHost* host) {
            return netguard::runServiceMode(sArgc, sArgv, config, host, enableWatchdog);
        });
    }

    // Default or --ui: run desktop status GUI
    Q_UNUSED(isUi);
#ifdef Q_OS_WIN
    SingleInstanceGuard uiGuard(L"Local\\NetGuardClientUiInstance");
    if (uiGuard.isAlreadyRunning()) {
        HWND existing = FindWindowW(nullptr, L"安阳市第二中学 微机室网络助手 // NetGuard");
        if (existing) {
            ShowWindow(existing, SW_RESTORE);
            SetForegroundWindow(existing);
        }
        return 0;
    }
#endif
#if QT_VERSION < QT_VERSION_CHECK(6, 0, 0)
    QApplication::setAttribute(Qt::AA_EnableHighDpiScaling);
    QApplication::setAttribute(Qt::AA_UseHighDpiPixmaps);
#endif
    QApplication app(argc, argv);
    qRegisterMetaType<netguard::NetworkState>("netguard::NetworkState");
    QApplication::setQuitOnLastWindowClosed(false);

    netguard::IpcClient ipcClient;
    netguard::TrayAndWindow window(&ipcClient);
    window.show();
    ipcClient.connectToService();

    return app.exec();
}
