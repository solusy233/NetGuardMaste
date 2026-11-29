#pragma once

#include "common/Config.h"
#include "master/MasterServer.h"

#include <QMainWindow>
#include <QPixmap>

class QFrame;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QSpinBox;
class QTableWidget;

namespace netguard {

class MasterWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MasterWindow(const AppConfig& defaults, bool persistSettings = false, QWidget* parent = nullptr);

private slots:
    void onToggleServer();
    void onToggleSettings(bool visible);
    void onBlockAll();
    void onAllowAll();
    void onSearchChanged(const QString& text);
    void onLocateByIp();
    void onBlockFiltered();
    void onAllowFiltered();
    void onTableContextMenu(const QPoint& pos);
    void refreshClientsTable();
    void updatePolicyUi(bool blocked);
    void appendLog(const QString& msg, netguard::MasterLogLevel level = netguard::MasterLogLevel::Info);

private:
    QIcon createMasterIcon() const;
    QWidget* createRowActionWidget(const ClientInfo& client);
    void updateRowActionWidget(int row, const ClientInfo& client);
    void setPixmapHiDpi(QLabel* label, const QPixmap& rawPix, int logicalSize);
    void applyDynamicButtonState(QPushButton* btn, bool isCurrent);
    void saveSettings();
    void setupUi(const AppConfig& defaults);

    MasterServer m_server;
    bool m_persistSettings = false;
    QPixmap m_masterPixmap;
    QPixmap m_openPixmap;
    QPixmap m_blockedPixmap;

    QFrame* m_configPanel = nullptr;
    QSpinBox* m_tcpPortSpin = nullptr;
    QSpinBox* m_udpPortSpin = nullptr;
    QSpinBox* m_leaseSpin = nullptr;
    QLineEdit* m_pskEdit = nullptr;
    QLineEdit* m_searchEdit = nullptr;
    QPushButton* m_startStopBtn = nullptr;
    QPushButton* m_toggleSettingsBtn = nullptr;
    QPushButton* m_blockBtn = nullptr;
    QPushButton* m_allowBtn = nullptr;
    QPushButton* m_locateBtn = nullptr;
    QPushButton* m_blockMatchBtn = nullptr;
    QPushButton* m_allowMatchBtn = nullptr;
    QLabel* m_mascotLabel = nullptr;
    QLabel* m_policyBadge = nullptr;
    QLabel* m_countLabel = nullptr;
    QLabel* m_filterCountLabel = nullptr;
    QTableWidget* m_table = nullptr;
    QPlainTextEdit* m_logEdit = nullptr;
};

} // namespace netguard
