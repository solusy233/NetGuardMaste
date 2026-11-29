#include "master/MasterWindow.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QNetworkInterface>
#include <QPainter>
#include <QPainterPath>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSet>
#include <QSettings>
#include <QSpinBox>
#include <QSplitter>
#include <QStyle>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QWidget>

namespace netguard {

namespace {
QString masterLanIp() {
    QString fallback;
    const auto ifaces = QNetworkInterface::allInterfaces();
    for (const QNetworkInterface& iface : ifaces) {
        if (!(iface.flags() & QNetworkInterface::IsUp) ||
            (iface.flags() & QNetworkInterface::IsLoopBack)) {
            continue;
        }
        const QString hname = iface.humanReadableName().toLower();
        const bool looksVirtual = hname.contains(QLatin1String("clash")) ||
                                  hname.contains(QLatin1String("tun")) ||
                                  hname.contains(QLatin1String("vpn")) ||
                                  hname.contains(QLatin1String("radmin")) ||
                                  hname.contains(QLatin1String("virtual"));
        for (const QNetworkAddressEntry& entry : iface.addressEntries()) {
            if (entry.ip().protocol() == QAbstractSocket::IPv4Protocol) {
                const QString ip = entry.ip().toString();
                if (ip.startsWith(QLatin1String("198.18.")) || ip.startsWith(QLatin1String("169.254."))) {
                    continue;
                }
                if (!looksVirtual && (ip.startsWith(QLatin1String("192.168.")) || ip.startsWith(QLatin1String("10.")) || ip.startsWith(QLatin1String("172.")))) {
                    return ip;
                }
                if (fallback.isEmpty()) fallback = ip;
            }
        }
    }
    return fallback.isEmpty() ? QStringLiteral("127.0.0.1") : fallback;
}
} // namespace

MasterWindow::MasterWindow(const AppConfig& defaults, bool persistSettings, QWidget* parent)
    : QMainWindow(parent)
    , m_persistSettings(persistSettings)
    , m_masterPixmap(QStringLiteral(":/assets/yuno_master.png"))
    , m_openPixmap(QStringLiteral(":/assets/yuno_open.png"))
    , m_blockedPixmap(QStringLiteral(":/assets/yuno_blocked.png")) {
    setupUi(defaults);

    if (m_persistSettings) {
        QSettings ini(QCoreApplication::applicationDirPath() + QStringLiteral("/master_config.ini"), QSettings::IniFormat);
        const int tcpPort = ini.value(QStringLiteral("tcp_port"), defaults.masterPort).toInt();
        const int udpPort = ini.value(QStringLiteral("udp_port"), defaults.udpDiscoveryPort).toInt();
        const int leaseSec = ini.value(QStringLiteral("lease_sec"), defaults.leaseTimeoutSec).toInt();
        const QString psk = ini.value(QStringLiteral("psk_hmac"), defaults.pskHmac).toString();
        const bool expanded = ini.value(QStringLiteral("settings_expanded"), true).toBool();
        if (tcpPort > 0 && tcpPort <= 65535) m_tcpPortSpin->setValue(tcpPort);
        if (udpPort > 0 && udpPort <= 65535) m_udpPortSpin->setValue(udpPort);
        if (leaseSec >= 10 && leaseSec <= 3600) m_leaseSpin->setValue(leaseSec);
        if (!psk.isEmpty()) m_pskEdit->setText(psk);
        m_toggleSettingsBtn->setChecked(expanded);
        onToggleSettings(expanded);
    }

    connect(&m_server, &MasterServer::clientsChanged, this, &MasterWindow::refreshClientsTable);
    connect(&m_server, &MasterServer::policyChanged, this, &MasterWindow::updatePolicyUi);
    connect(&m_server, &MasterServer::logMessage, this, &MasterWindow::appendLog);

    onToggleServer();
}

void MasterWindow::setupUi(const AppConfig& defaults) {
    setWindowTitle(QStringLiteral("安阳市第二中学 微机室网络管控台 // NetGuard Master"));
    resize(1060, 700);
    setMinimumSize(940, 600);
    setWindowIcon(createMasterIcon());

    setStyleSheet(QStringLiteral(
        "QMainWindow { background-color: #F5F7FB; }"
        "QLabel { color: #1E2538; font-family: 'Microsoft YaHei UI', 'Segoe UI', sans-serif; }"
        "QFrame#CardPanel {"
        "  background-color: #FFFFFF;"
        "  border: 1px solid #E2E7F0;"
        "  border-radius: 12px;"
        "}"
        "QFrame#AvatarBox {"
        "  background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #EEF2FF, stop:1 #FDF2F8);"
        "  border: 1px solid #E2E7F0;"
        "  border-radius: 12px;"
        "}"
        "QSpinBox, QLineEdit {"
        "  background-color: #F8FAFC;"
        "  color: #1E2538;"
        "  border: 1px solid #CBD5E1;"
        "  border-radius: 6px;"
        "  padding: 5px 10px;"
        "  font-size: 12px;"
        "}"
        "QSpinBox:disabled, QLineEdit:disabled {"
        "  background-color: #F1F5F9;"
        "  color: #64748B;"
        "  border-color: #E2E8F0;"
        "}"
        "QSpinBox:focus, QLineEdit:focus { border: 1.5px solid #5B6EE1; background-color: #FFFFFF; }"
        "QPushButton { border-radius: 8px; font-weight: bold; font-size: 12px; padding: 8px 14px; }"
        "QPushButton#ToggleBtn {"
        "  background-color: #5B6EE1;"
        "  color: #FFFFFF; border: none;"
        "}"
        "QPushButton#ToggleBtn:hover { background-color: #4B5ED1; }"
        "QPushButton#SettingsToggleBtn {"
        "  background-color: #F8FAFC;"
        "  color: #475569;"
        "  border: 1px solid #CBD5E1;"
        "  padding: 5px 10px;"
        "  font-size: 11px;"
        "}"
        "QPushButton#SettingsToggleBtn:hover { background-color: #EEF2FF; color: #5B6EE1; border-color: #C7D2FE; }"
        "QPushButton#BlockBtn {"
        "  background-color: #E14B78;"
        "  color: #FFFFFF; border: none; font-size: 13px; padding: 10px 18px;"
        "}"
        "QPushButton#BlockBtn:hover { background-color: #CC3D68; }"
        "QPushButton#BlockBtn[isCurrent=\"true\"] {"
        "  background-color: #FFF1F2;"
        "  color: #BE123C;"
        "  border: 1px solid #FDA4AF;"
        "}"
        "QPushButton#AllowBtn {"
        "  background-color: #16A34A;"
        "  color: #FFFFFF; border: none; font-size: 13px; padding: 10px 18px;"
        "}"
        "QPushButton#AllowBtn:hover { background-color: #15803D; }"
        "QPushButton#AllowBtn[isCurrent=\"true\"] {"
        "  background-color: #ECFDF5;"
        "  color: #15803D;"
        "  border: 1px solid #86EFAC;"
        "}"
        "QPushButton[actionType=\"block\"] {"
        "  background-color: #E14B78; color: #FFFFFF; border: none; border-radius: 6px; padding: 2px 10px; font-size: 11px;"
        "}"
        "QPushButton[actionType=\"block\"]:hover { background-color: #CC3D68; }"
        "QPushButton[actionType=\"allow\"] {"
        "  background-color: #16A34A; color: #FFFFFF; border: none; border-radius: 6px; padding: 2px 10px; font-size: 11px;"
        "}"
        "QPushButton[actionType=\"allow\"]:hover { background-color: #15803D; }"
        "QPushButton#MatchActionBlock {"
        "  background-color: #FFF1F2; color: #BE123C; border: 1px solid #FDA4AF; border-radius: 6px; padding: 5px 10px; font-size: 11px;"
        "}"
        "QPushButton#MatchActionBlock:hover:enabled { background-color: #E14B78; color: #FFFFFF; border-color: #E14B78; }"
        "QPushButton#MatchActionBlock:disabled { color: #CBD5E1; border-color: #E2E8F0; background-color: #F8FAFC; }"
        "QPushButton#MatchActionAllow {"
        "  background-color: #ECFDF5; color: #15803D; border: 1px solid #86EFAC; border-radius: 6px; padding: 5px 10px; font-size: 11px;"
        "}"
        "QPushButton#MatchActionAllow:hover:enabled { background-color: #16A34A; color: #FFFFFF; border-color: #16A34A; }"
        "QPushButton#MatchActionAllow:disabled { color: #CBD5E1; border-color: #E2E8F0; background-color: #F8FAFC; }"
        "QTableWidget {"
        "  background-color: #FFFFFF;"
        "  alternate-background-color: #F8FAFC;"
        "  color: #1E2538;"
        "  gridline-color: #E2E7F0;"
        "  border: 1px solid #E2E7F0;"
        "  border-radius: 10px;"
        "  selection-background-color: #EEF2FF;"
        "  selection-color: #1E2538;"
        "}"
        "QHeaderView::section {"
        "  background-color: #F8FAFC;"
        "  color: #1E2538;"
        "  font-weight: bold;"
        "  padding: 9px;"
        "  border: none;"
        "  border-bottom: 1px solid #E2E7F0;"
        "}"
        "QPlainTextEdit {"
        "  background-color: #F8FAFC;"
        "  color: #334155;"
        "  border: 1px solid #E2E7F0;"
        "  border-radius: 10px;"
        "  padding: 8px;"
        "  font-family: 'Consolas', 'Microsoft YaHei UI', monospace;"
        "  font-size: 12px;"
        "}"
        "QSplitter::handle:vertical {"
        "  height: 6px;"
        "  background-color: #E2E7F0;"
        "  border-radius: 3px;"
        "  margin: 2px 48px;"
        "}"
        "QSplitter::handle:vertical:hover {"
        "  background-color: #CBD5E1;"
        "}"
    ));

    auto* central = new QWidget(this);
    auto* root = new QVBoxLayout(central);
    root->setContentsMargins(18, 16, 18, 14);
    root->setSpacing(10);

    // Top Hero Card
    auto* heroCard = new QFrame(central);
    heroCard->setObjectName(QStringLiteral("CardPanel"));
    auto* heroShadow = new QGraphicsDropShadowEffect(heroCard);
    heroShadow->setBlurRadius(18);
    heroShadow->setOffset(0, 4);
    heroShadow->setColor(QColor(30, 37, 56, 16));
    heroCard->setGraphicsEffect(heroShadow);

    auto* heroLayout = new QHBoxLayout(heroCard);
    heroLayout->setContentsMargins(16, 14, 18, 14);
    heroLayout->setSpacing(16);

    auto* avatarBox = new QFrame(heroCard);
    avatarBox->setObjectName(QStringLiteral("AvatarBox"));
    avatarBox->setFixedSize(134, 134);
    auto* avLayout = new QVBoxLayout(avatarBox);
    avLayout->setContentsMargins(6, 6, 6, 6);
    m_mascotLabel = new QLabel(avatarBox);
    m_mascotLabel->setFixedSize(120, 120);
    m_mascotLabel->setAlignment(Qt::AlignCenter);
    setPixmapHiDpi(m_mascotLabel, m_masterPixmap, 120);
    avLayout->addWidget(m_mascotLabel);

    auto* titleCol = new QVBoxLayout();
    titleCol->setSpacing(8);

    auto* titleRow = new QHBoxLayout();
    titleRow->setSpacing(10);
    auto* schoolBadgeLbl = new QLabel(heroCard);
    schoolBadgeLbl->setFixedSize(34, 34);
    setPixmapHiDpi(schoolBadgeLbl, QPixmap(QStringLiteral(":/assets/school_badge.png")), 34);

    auto* titleLbl = new QLabel(QStringLiteral("安阳市第二中学 · 微机室网络管控台"), heroCard);
    titleLbl->setStyleSheet(QStringLiteral("font-size: 20px; font-weight: bold; color: #1E2538;"));
    titleRow->addWidget(schoolBadgeLbl);
    titleRow->addWidget(titleLbl);
    titleRow->addStretch();

    auto* subLbl = new QLabel(QStringLiteral("默认允许全机房正常联网，课堂或测试期间可一键切换离线模式。"), heroCard);
    subLbl->setWordWrap(true);
    subLbl->setStyleSheet(QStringLiteral("font-size: 13px; color: #64708A;"));

    auto* badgeRow = new QHBoxLayout();
    badgeRow->setSpacing(8);
    m_policyBadge = new QLabel(QStringLiteral("当前策略：全机房正常联网 (OPEN)"), heroCard);
    m_policyBadge->setStyleSheet(QStringLiteral(
        "font-size: 11px; font-weight: bold; padding: 5px 10px; border-radius: 6px; "
        "background-color: #E6F7F0; border: 1px solid #B7EBD6; color: #0D7F52;"
    ));
    m_countLabel = new QLabel(QStringLiteral("在线学生机：0 台"), heroCard);
    m_countLabel->setStyleSheet(QStringLiteral(
        "font-size: 11px; font-weight: bold; padding: 5px 10px; border-radius: 6px; "
        "background-color: #EEF2FF; border: 1px solid #D8E0FA; color: #5B6EE1;"
    ));
    auto* localIpBadge = new QLabel(QStringLiteral("本机 IP：%1").arg(masterLanIp()), heroCard);
    localIpBadge->setStyleSheet(QStringLiteral(
        "font-size: 11px; font-weight: bold; padding: 5px 10px; border-radius: 6px; "
        "background-color: #F8FAFC; border: 1px solid #E2E7F0; color: #475569;"
    ));
    m_toggleSettingsBtn = new QPushButton(QStringLiteral("收起设置"), heroCard);
    m_toggleSettingsBtn->setObjectName(QStringLiteral("SettingsToggleBtn"));
    m_toggleSettingsBtn->setCheckable(true);
    m_toggleSettingsBtn->setChecked(true);
    m_toggleSettingsBtn->setCursor(Qt::PointingHandCursor);

    badgeRow->addWidget(m_policyBadge);
    badgeRow->addWidget(m_countLabel);
    badgeRow->addWidget(localIpBadge);
    badgeRow->addWidget(m_toggleSettingsBtn);
    badgeRow->addStretch();

    titleCol->addStretch();
    titleCol->addLayout(titleRow);
    titleCol->addWidget(subLbl);
    titleCol->addLayout(badgeRow);
    titleCol->addStretch();

    auto* actionCol = new QVBoxLayout();
    actionCol->setSpacing(10);
    m_blockBtn = new QPushButton(QStringLiteral("一键禁用外网（仅限校内）"), heroCard);
    m_blockBtn->setObjectName(QStringLiteral("BlockBtn"));
    m_blockBtn->setCursor(Qt::PointingHandCursor);

    m_allowBtn = new QPushButton(QStringLiteral("恢复正常联网（开放外网）"), heroCard);
    m_allowBtn->setObjectName(QStringLiteral("AllowBtn"));
    m_allowBtn->setCursor(Qt::PointingHandCursor);

    actionCol->addStretch();
    actionCol->addWidget(m_blockBtn);
    actionCol->addWidget(m_allowBtn);
    actionCol->addStretch();

    heroLayout->addWidget(avatarBox);
    heroLayout->addLayout(titleCol, 1);
    heroLayout->addLayout(actionCol);

    // Collapsible Config Panel
    m_configPanel = new QFrame(central);
    m_configPanel->setObjectName(QStringLiteral("CardPanel"));
    auto* cfgLayout = new QHBoxLayout(m_configPanel);
    cfgLayout->setContentsMargins(14, 10, 14, 10);
    cfgLayout->setSpacing(10);

    m_tcpPortSpin = new QSpinBox(m_configPanel);
    m_tcpPortSpin->setRange(1, 65535);
    m_tcpPortSpin->setValue(defaults.masterPort);

    m_udpPortSpin = new QSpinBox(m_configPanel);
    m_udpPortSpin->setRange(1, 65535);
    m_udpPortSpin->setValue(defaults.udpDiscoveryPort);

    m_leaseSpin = new QSpinBox(m_configPanel);
    m_leaseSpin->setRange(10, 3600);
    m_leaseSpin->setValue(defaults.leaseTimeoutSec);

    m_pskEdit = new QLineEdit(defaults.pskHmac, m_configPanel);
    m_pskEdit->setEchoMode(QLineEdit::PasswordEchoOnEdit);

    m_startStopBtn = new QPushButton(QStringLiteral("启动主控"), m_configPanel);
    m_startStopBtn->setObjectName(QStringLiteral("ToggleBtn"));
    m_startStopBtn->setCursor(Qt::PointingHandCursor);

    cfgLayout->addWidget(new QLabel(QStringLiteral("TCP 端口"), m_configPanel));
    cfgLayout->addWidget(m_tcpPortSpin);
    cfgLayout->addWidget(new QLabel(QStringLiteral("UDP 发现"), m_configPanel));
    cfgLayout->addWidget(m_udpPortSpin);
    cfgLayout->addWidget(new QLabel(QStringLiteral("失联自动恢复(秒)"), m_configPanel));
    cfgLayout->addWidget(m_leaseSpin);
    cfgLayout->addWidget(new QLabel(QStringLiteral("通信密钥"), m_configPanel));
    cfgLayout->addWidget(m_pskEdit, 1);
    cfgLayout->addWidget(m_startStopBtn);

    // IP Search & Quick Filter Bar
    auto* searchPanel = new QFrame(central);
    searchPanel->setObjectName(QStringLiteral("CardPanel"));
    auto* searchLayout = new QHBoxLayout(searchPanel);
    searchLayout->setContentsMargins(14, 8, 14, 8);
    searchLayout->setSpacing(8);

    auto* searchTitle = new QLabel(QStringLiteral("IP 查找"), searchPanel);
    searchTitle->setStyleSheet(QStringLiteral("font-weight: bold; color: #475569; font-size: 12px;"));

    m_searchEdit = new QLineEdit(searchPanel);
    m_searchEdit->setClearButtonEnabled(true);
    m_searchEdit->setPlaceholderText(QStringLiteral("输入网络 IP、网段 (如 192.168.0.0/24)、主机名或设备 ID 查找..."));

    m_filterCountLabel = new QLabel(QStringLiteral("显示 0 / 0 台"), searchPanel);
    m_filterCountLabel->setStyleSheet(QStringLiteral("font-size: 11px; color: #64748B; padding: 0 4px;"));

    m_locateBtn = new QPushButton(QStringLiteral("定位"), searchPanel);
    m_locateBtn->setObjectName(QStringLiteral("SettingsToggleBtn"));
    m_locateBtn->setCursor(Qt::PointingHandCursor);

    m_blockMatchBtn = new QPushButton(QStringLiteral("禁用匹配"), searchPanel);
    m_blockMatchBtn->setObjectName(QStringLiteral("MatchActionBlock"));
    m_blockMatchBtn->setCursor(Qt::PointingHandCursor);
    m_blockMatchBtn->setEnabled(false);

    m_allowMatchBtn = new QPushButton(QStringLiteral("放行匹配"), searchPanel);
    m_allowMatchBtn->setObjectName(QStringLiteral("MatchActionAllow"));
    m_allowMatchBtn->setCursor(Qt::PointingHandCursor);
    m_allowMatchBtn->setEnabled(false);

    searchLayout->addWidget(searchTitle);
    searchLayout->addWidget(m_searchEdit, 1);
    searchLayout->addWidget(m_filterCountLabel);
    searchLayout->addWidget(m_locateBtn);
    searchLayout->addWidget(m_blockMatchBtn);
    searchLayout->addWidget(m_allowMatchBtn);

    // Vertical QSplitter for Table + Log Console
    auto* splitter = new QSplitter(Qt::Vertical, central);
    splitter->setChildrenCollapsible(false);

    m_table = new QTableWidget(0, 6, splitter);
    m_table->setAlternatingRowColors(true);
    m_table->setHorizontalHeaderLabels({
        QStringLiteral("机位 / 主机名"),
        QStringLiteral("设备 ID"),
        QStringLiteral("内网 IP"),
        QStringLiteral("网络状态"),
        QStringLiteral("最近心跳"),
        QStringLiteral("单独控制")
    });
    m_table->horizontalHeader()->setStretchLastSection(true);
    m_table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    m_table->setColumnWidth(0, 170);
    m_table->setColumnWidth(1, 130);
    m_table->setColumnWidth(2, 145);
    m_table->setColumnWidth(3, 165);
    m_table->setColumnWidth(4, 100);
    m_table->setColumnWidth(5, 110);
    m_table->verticalHeader()->setDefaultSectionSize(40);
    m_table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_table->setSelectionBehavior(QAbstractItemView::SelectRows);
    m_table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_table->setContextMenuPolicy(Qt::CustomContextMenu);
    m_table->verticalHeader()->setVisible(false);

    m_logEdit = new QPlainTextEdit(splitter);
    m_logEdit->setReadOnly(true);
    m_logEdit->setMaximumBlockCount(1000);
    m_logEdit->setMinimumHeight(90);

    splitter->addWidget(m_table);
    splitter->addWidget(m_logEdit);
    splitter->setStretchFactor(0, 3);
    splitter->setStretchFactor(1, 1);

    root->addWidget(heroCard);
    root->addWidget(m_configPanel);
    root->addWidget(searchPanel);
    root->addWidget(splitter, 1);
    setCentralWidget(central);

    connect(m_startStopBtn, &QPushButton::clicked, this, &MasterWindow::onToggleServer);
    connect(m_toggleSettingsBtn, &QPushButton::toggled, this, &MasterWindow::onToggleSettings);
    connect(m_blockBtn, &QPushButton::clicked, this, &MasterWindow::onBlockAll);
    connect(m_allowBtn, &QPushButton::clicked, this, &MasterWindow::onAllowAll);
    connect(m_searchEdit, &QLineEdit::textChanged, this, &MasterWindow::onSearchChanged);
    connect(m_searchEdit, &QLineEdit::returnPressed, this, &MasterWindow::onLocateByIp);
    connect(m_locateBtn, &QPushButton::clicked, this, &MasterWindow::onLocateByIp);
    connect(m_blockMatchBtn, &QPushButton::clicked, this, &MasterWindow::onBlockFiltered);
    connect(m_allowMatchBtn, &QPushButton::clicked, this, &MasterWindow::onAllowFiltered);
    connect(m_table, &QTableWidget::customContextMenuRequested, this, &MasterWindow::onTableContextMenu);
}

void MasterWindow::setPixmapHiDpi(QLabel* label, const QPixmap& rawPix, int logicalSize) {
    if (!label || rawPix.isNull()) return;
    const qreal dpr = label->devicePixelRatioF();
    QPixmap scaled = rawPix.scaled(
        QSize(logicalSize, logicalSize) * dpr,
        Qt::KeepAspectRatio,
        Qt::SmoothTransformation
    );
    scaled.setDevicePixelRatio(dpr);
    label->setPixmap(scaled);
}

void MasterWindow::applyDynamicButtonState(QPushButton* btn, bool isCurrent) {
    if (!btn) return;
    btn->setProperty("isCurrent", isCurrent);
    btn->setEnabled(!isCurrent);
    btn->style()->unpolish(btn);
    btn->style()->polish(btn);
}

QIcon MasterWindow::createMasterIcon() const {
    QPixmap out(64, 64);
    out.fill(Qt::transparent);
    QPainter p(&out);
    p.setRenderHint(QPainter::Antialiasing, true);
    p.setRenderHint(QPainter::SmoothPixmapTransform, true);
    p.setBrush(QColor(QStringLiteral("#FFFFFF")));
    p.setPen(QPen(QColor(QStringLiteral("#5B6EE1")), 4));
    p.drawEllipse(3, 3, 58, 58);

    if (!m_masterPixmap.isNull()) {
        QPainterPath clip;
        clip.addEllipse(6, 6, 52, 52);
        p.setClipPath(clip);
        p.drawPixmap(QRect(6, 6, 52, 52), m_masterPixmap, QRect(80, 12, 352, 352));
    }
    return QIcon(out);
}

void MasterWindow::saveSettings() {
    if (!m_persistSettings) return;
    QSettings ini(QCoreApplication::applicationDirPath() + QStringLiteral("/master_config.ini"), QSettings::IniFormat);
    ini.setValue(QStringLiteral("tcp_port"), m_tcpPortSpin->value());
    ini.setValue(QStringLiteral("udp_port"), m_udpPortSpin->value());
    ini.setValue(QStringLiteral("lease_sec"), m_leaseSpin->value());
    ini.setValue(QStringLiteral("psk_hmac"), m_pskEdit->text());
    ini.setValue(QStringLiteral("settings_expanded"), m_toggleSettingsBtn->isChecked());
    ini.sync();
}

void MasterWindow::onToggleSettings(bool visible) {
    m_configPanel->setVisible(visible);
    m_toggleSettingsBtn->setText(visible ? QStringLiteral("收起设置") : QStringLiteral("展开设置"));
    saveSettings();
}

void MasterWindow::onToggleServer() {
    if (m_server.isRunning()) {
        m_server.stop();
        m_startStopBtn->setText(QStringLiteral("启动主控"));
        m_tcpPortSpin->setEnabled(true);
        m_udpPortSpin->setEnabled(true);
        m_leaseSpin->setEnabled(true);
        m_pskEdit->setEnabled(true);
        m_blockBtn->setEnabled(false);
        m_allowBtn->setEnabled(false);
        return;
    }

    const bool ok = m_server.start(
        static_cast<quint16>(m_tcpPortSpin->value()),
        static_cast<quint16>(m_udpPortSpin->value()),
        m_pskEdit->text(),
        m_leaseSpin->value()
    );
    if (!ok) {
        QMessageBox::warning(this, QStringLiteral("启动失败"), QStringLiteral("无法绑定 TCP 端口，请检查端口是否被占用。"));
        return;
    }

    saveSettings();
    m_startStopBtn->setText(QStringLiteral("停止主控"));
    m_tcpPortSpin->setEnabled(false);
    m_udpPortSpin->setEnabled(false);
    m_leaseSpin->setEnabled(false);
    m_pskEdit->setEnabled(false);
    updatePolicyUi(m_server.isGlobalBlocked());
}

void MasterWindow::onBlockAll() {
    m_server.setGlobalBlocked(true);
}

void MasterWindow::onAllowAll() {
    m_server.setGlobalBlocked(false);
}

QWidget* MasterWindow::createRowActionWidget(const ClientInfo& client) {
    const QString key = !client.clientId.isEmpty() ? client.clientId : client.peerAddress;
    const bool isBlocked = (client.state == NetworkState::Blocked);

    auto* container = new QWidget(m_table);
    auto* layout = new QHBoxLayout(container);
    layout->setContentsMargins(4, 4, 4, 4);
    layout->setAlignment(Qt::AlignCenter);

    auto* actionBtn = new QPushButton(isBlocked ? QStringLiteral("放行") : QStringLiteral("禁外网"), container);
    actionBtn->setObjectName(QStringLiteral("RowActionBtn"));
    actionBtn->setProperty("actionType", isBlocked ? QStringLiteral("allow") : QStringLiteral("block"));
    actionBtn->setProperty("clientKey", key);
    actionBtn->setProperty("isBlockedState", isBlocked);
    actionBtn->setFixedSize(72, 28);
    actionBtn->setCursor(Qt::PointingHandCursor);

    connect(actionBtn, &QPushButton::clicked, this, [this, actionBtn]() {
        const QString k = actionBtn->property("clientKey").toString();
        const bool curBlocked = actionBtn->property("isBlockedState").toBool();
        m_server.setClientBlocked(k, !curBlocked);
    });

    layout->addWidget(actionBtn);
    return container;
}

void MasterWindow::updateRowActionWidget(int row, const ClientInfo& client) {
    QWidget* container = m_table->cellWidget(row, 5);
    if (!container) {
        m_table->setCellWidget(row, 5, createRowActionWidget(client));
        return;
    }
    auto* actionBtn = container->findChild<QPushButton*>(QStringLiteral("RowActionBtn"));
    if (!actionBtn) {
        m_table->setCellWidget(row, 5, createRowActionWidget(client));
        return;
    }
    const QString key = !client.clientId.isEmpty() ? client.clientId : client.peerAddress;
    const bool isBlocked = (client.state == NetworkState::Blocked);
    const bool prevBlocked = actionBtn->property("isBlockedState").toBool();
    const QString prevKey = actionBtn->property("clientKey").toString();

    if (prevKey != key || prevBlocked != isBlocked) {
        actionBtn->setProperty("clientKey", key);
        actionBtn->setProperty("isBlockedState", isBlocked);
        actionBtn->setText(isBlocked ? QStringLiteral("放行") : QStringLiteral("禁外网"));
        actionBtn->setProperty("actionType", isBlocked ? QStringLiteral("allow") : QStringLiteral("block"));
        actionBtn->style()->unpolish(actionBtn);
        actionBtn->style()->polish(actionBtn);
    }
}

void MasterWindow::onTableContextMenu(const QPoint& pos) {
    const auto selected = m_table->selectionModel()->selectedRows();
    if (selected.isEmpty()) {
        return;
    }

    QMenu menu(this);
    menu.setStyleSheet(QStringLiteral(
        "QMenu { background-color: #FFFFFF; color: #1E2538; border: 1px solid #E2E7F0; border-radius: 6px; padding: 4px; }"
        "QMenu::item { padding: 7px 18px; border-radius: 4px; }"
        "QMenu::item:selected { background-color: #EEF2FF; color: #5B6EE1; }"
    ));
    auto* blockSel = menu.addAction(QStringLiteral("对选中学生机禁用外网（仅限校内）"));
    auto* allowSel = menu.addAction(QStringLiteral("恢复选中学生机正常联网"));
    QAction* chosen = menu.exec(m_table->viewport()->mapToGlobal(pos));
    if (!chosen) return;

    const bool block = (chosen == blockSel);
    for (const QModelIndex& idx : selected) {
        const QString key = m_table->item(idx.row(), 0)->data(Qt::UserRole).toString();
        if (!key.isEmpty()) {
            m_server.setClientBlocked(key, block);
        }
    }
}

void MasterWindow::onSearchChanged(const QString& /*text*/) {
    refreshClientsTable();
}

void MasterWindow::onLocateByIp() {
    refreshClientsTable();
    if (m_table->rowCount() > 0) {
        m_table->selectRow(0);
        m_table->scrollToItem(m_table->item(0, 0));
        m_table->setFocus();
    } else if (!m_searchEdit->text().trimmed().isEmpty()) {
        appendLog(QStringLiteral("未找到匹配 \"%1\" 的在线学生机").arg(m_searchEdit->text().trimmed()),
                  MasterLogLevel::Info);
    }
}

void MasterWindow::onBlockFiltered() {
    const QString query = m_searchEdit->text().trimmed();
    if (!query.isEmpty()) {
        m_server.setFilteredBlocked(query, true);
    }
}

void MasterWindow::onAllowFiltered() {
    const QString query = m_searchEdit->text().trimmed();
    if (!query.isEmpty()) {
        m_server.setFilteredBlocked(query, false);
    }
}

void MasterWindow::refreshClientsTable() {
    QSet<QString> selectedKeys;
    for (const QModelIndex& idx : m_table->selectionModel()->selectedRows()) {
        if (QTableWidgetItem* it = m_table->item(idx.row(), 0)) {
            selectedKeys.insert(it->data(Qt::UserRole).toString());
        }
    }

    const QList<ClientInfo> all = m_server.clients();
    const QString query = m_searchEdit ? m_searchEdit->text().trimmed() : QString();
    const QList<ClientInfo> list = m_server.clientsMatching(query);

    m_countLabel->setText(QStringLiteral("在线学生机：%1 台").arg(all.size()));
    if (m_filterCountLabel) {
        m_filterCountLabel->setText(query.isEmpty()
            ? QStringLiteral("显示 %1 台").arg(all.size())
            : QStringLiteral("匹配 %1 / %2 台").arg(list.size()).arg(all.size()));
    }
    const bool hasActiveFilterMatches = !query.isEmpty() && !list.isEmpty() && m_server.isRunning();
    if (m_blockMatchBtn) m_blockMatchBtn->setEnabled(hasActiveFilterMatches);
    if (m_allowMatchBtn) m_allowMatchBtn->setEnabled(hasActiveFilterMatches);

    // Incremental row sync to avoid destroying/recreating action QPushButtons on every heartbeat.
    QSet<QString> desiredKeys;
    for (const ClientInfo& c : list) {
        desiredKeys.insert(!c.clientId.isEmpty() ? c.clientId : c.peerAddress);
    }

    // Remove departed rows from bottom to top
    for (int r = m_table->rowCount() - 1; r >= 0; --r) {
        QTableWidgetItem* it = m_table->item(r, 0);
        const QString k = it ? it->data(Qt::UserRole).toString() : QString();
        if (!desiredKeys.contains(k)) {
            m_table->removeRow(r);
        }
    }

    // Update or insert rows in sorted order
    for (int i = 0; i < list.size(); ++i) {
        const ClientInfo& c = list.at(i);
        const QString key = !c.clientId.isEmpty() ? c.clientId : c.peerAddress;

        // Locate existing row at or after index i
        int foundRow = -1;
        for (int r = i; r < m_table->rowCount(); ++r) {
            QTableWidgetItem* it = m_table->item(r, 0);
            if (it && it->data(Qt::UserRole).toString() == key) {
                foundRow = r;
                break;
            }
        }

        if (foundRow < 0) {
            m_table->insertRow(i);
            auto* hostItem = new QTableWidgetItem(c.hostname);
            hostItem->setData(Qt::UserRole, key);
            m_table->setItem(i, 0, hostItem);

            const QString shortId = c.clientId.size() > 10 ? (c.clientId.left(8) + QStringLiteral("...")) : c.clientId;
            auto* idItem = new QTableWidgetItem(shortId);
            idItem->setToolTip(c.clientId);
            idItem->setData(Qt::UserRole, c.clientId);
            m_table->setItem(i, 1, idItem);

            m_table->setItem(i, 2, new QTableWidgetItem(c.peerAddress));
            m_table->setItem(i, 3, new QTableWidgetItem());
            m_table->setItem(i, 4, new QTableWidgetItem());
            m_table->setCellWidget(i, 5, createRowActionWidget(c));
        } else if (foundRow != i) {
            // Order shifted due to new client insertion: remove & re-insert cleanly
            m_table->removeRow(foundRow);
            m_table->insertRow(i);
            auto* hostItem = new QTableWidgetItem(c.hostname);
            hostItem->setData(Qt::UserRole, key);
            m_table->setItem(i, 0, hostItem);

            const QString shortId = c.clientId.size() > 10 ? (c.clientId.left(8) + QStringLiteral("...")) : c.clientId;
            auto* idItem = new QTableWidgetItem(shortId);
            idItem->setToolTip(c.clientId);
            idItem->setData(Qt::UserRole, c.clientId);
            m_table->setItem(i, 1, idItem);

            m_table->setItem(i, 2, new QTableWidgetItem(c.peerAddress));
            m_table->setItem(i, 3, new QTableWidgetItem());
            m_table->setItem(i, 4, new QTableWidgetItem());
            m_table->setCellWidget(i, 5, createRowActionWidget(c));
        } else {
            m_table->item(i, 0)->setText(c.hostname);
            const QString shortId = c.clientId.size() > 10 ? (c.clientId.left(8) + QStringLiteral("...")) : c.clientId;
            m_table->item(i, 1)->setText(shortId);
            m_table->item(i, 1)->setToolTip(c.clientId);
            m_table->item(i, 1)->setData(Qt::UserRole, c.clientId);
            m_table->item(i, 2)->setText(c.peerAddress);
        }

        QTableWidgetItem* stateItem = m_table->item(i, 3);
        stateItem->setText(c.state == NetworkState::Blocked
            ? QStringLiteral("仅限内网 (BLOCKED)")
            : QStringLiteral("正常联网 (OPEN)"));
        stateItem->setForeground(c.state == NetworkState::Blocked
            ? QColor(QStringLiteral("#C82D5C"))
            : QColor(QStringLiteral("#0D7F52")));
        m_table->item(i, 4)->setText(c.lastSeen.toString(QStringLiteral("HH:mm:ss")));
        updateRowActionWidget(i, c);

        if (selectedKeys.contains(key)) {
            m_table->selectRow(i);
        }
    }
}

void MasterWindow::updatePolicyUi(bool blocked) {
    applyDynamicButtonState(m_allowBtn, !blocked);
    applyDynamicButtonState(m_blockBtn, blocked);

    if (blocked) {
        setPixmapHiDpi(m_mascotLabel, m_blockedPixmap, 120);
        m_policyBadge->setText(QStringLiteral("当前策略：全机房仅限内网 (BLOCKED)"));
        m_policyBadge->setStyleSheet(QStringLiteral(
            "font-size: 11px; font-weight: bold; padding: 5px 10px; border-radius: 6px; "
            "background-color: #FDECEF; border: 1px solid #F7C2D0; color: #C82D5C;"
        ));
    } else {
        setPixmapHiDpi(m_mascotLabel, m_masterPixmap, 120);
        m_policyBadge->setText(QStringLiteral("当前策略：全机房正常联网 (OPEN)"));
        m_policyBadge->setStyleSheet(QStringLiteral(
            "font-size: 11px; font-weight: bold; padding: 5px 10px; border-radius: 6px; "
            "background-color: #E6F7F0; border: 1px solid #B7EBD6; color: #0D7F52;"
        ));
    }
}

void MasterWindow::appendLog(const QString& msg, MasterLogLevel level) {
    const QString timeStr = QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss"));
    QString color = QStringLiteral("#334155");
    if (level == MasterLogLevel::Block) {
        color = QStringLiteral("#E11D48");
    } else if (level == MasterLogLevel::Allow) {
        color = QStringLiteral("#16A34A");
    }

    const QString html = QStringLiteral(
        "<span style='color:#94A3B8;'>[%1]</span> "
        "<span style='color:%2;'>%3</span>"
    ).arg(timeStr, color, msg.toHtmlEscaped());
    m_logEdit->appendHtml(html);
}

} // namespace netguard
