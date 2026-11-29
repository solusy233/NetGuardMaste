#include "common/Config.h"
#include "master/MasterWindow.h"

#include <QApplication>

int main(int argc, char* argv[]) {
#if QT_VERSION < QT_VERSION_CHECK(6, 0, 0)
    QApplication::setAttribute(Qt::AA_EnableHighDpiScaling);
    QApplication::setAttribute(Qt::AA_UseHighDpiPixmaps);
#endif
    QApplication app(argc, argv);

    QString configPath = netguard::AppConfig::defaultConfigPath();
    for (int i = 1; i < argc; ++i) {
        if (QString::fromLocal8Bit(argv[i]) == QLatin1String("--config") && i + 1 < argc) {
            configPath = QString::fromLocal8Bit(argv[++i]);
        }
    }

    bool ok = false;
    const netguard::AppConfig defaults = netguard::AppConfig::loadFromFile(configPath, &ok);

    netguard::MasterWindow window(defaults, true);
    window.show();
    return app.exec();
}
