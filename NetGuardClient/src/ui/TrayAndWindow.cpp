#include "ui/TrayAndWindow.h"
#include "ui/AdminAuthDialog.h"
#include "ui/IpcClient.h"

#include <QApplication>
#include <QCloseEvent>
#include <QFrame>
#include <QGraphicsDropShadowEffect>
#include <QHBoxLayout>
#include <QHostAddress>
#include <QHostInfo>
#include <QLabel>
#include <QMenu>
#include <QNetworkInterface>
#include <QPainter>
#include <QPainterPath>
#include <QPushButton>
#include <QVBoxLayout>
#include <QWidget>

namespace netguard {

namespace {
QString localHostAndIpLabel() {
    const QString host = QHostInfo::localHostName();
    QString lanIp;
    QString fallbackIp;
    const auto ifaces = QNetworkInterface::allInterfaces();
    for (const QNetworkInterface& iface : ifaces) {
        if (!(iface.flags() & QNetworkInterface::IsUp) ||
            (iface.flags() & QNetworkInterface::IsLoopBack)) {
            continue;
        }
        // Skip virtual VPN/tunnel adapters by friendly name when a physical NIC exists.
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
                    lanIp = ip;
                    break;
                }
                if (fallbackIp.isEmpty()) {
                    fallbackIp = ip;
                }
            }
        }
        if (!lanIp.isEmpty()) break;
    }
    const QString ip = !lanIp.isEmpty() ? lanIp : fallbackIp;
    return ip.isEmpty() ? host : QStringLiteral("%1 · %2").arg(host, ip);
}
} // namespace

TrayAndWindow::TrayAndWindow(IpcClient* ipc, QWidget* parent)
    : QMainWindow(parent)
    , m_ipc(ipc)
    , m_openPixmap(QStringLiteral(":/assets/yuno_open.png"))
    , m_blockedPixmap(QStringLiteral(":/assets/yuno_blocked.png")) {
    setupUi();
    setupTray();
    applyStateVisuals(NetworkState::Open, false);

    connect(m_ipc, &IpcClient::stateUpdated, this, &TrayAndWindow::onStateUpdated);
    connect(m_ipc, &IpcClient::ipcConnectedChanged, this, &TrayAndWindow::onIpcConnectedChanged);
}

void TrayAndWindow::setupUi() {
    setWindowTitle(QStringLiteral("安阳市第二中学 微机室网络助手 // NetGuard"));
    setFixedSize(476, 575);
    setWindowIcon(createTrayAvatarIcon(NetworkState::Open));

    setStyleSheet(QStringLiteral(
        "QMainWindow { background-color: #F5F7FB; }"
        "QLabel { color: #1E2538; font-family: 'Microsoft YaHei UI', 'Segoe UI', sans-serif; }"
        "QFrame#MainCard {"
        "  background-color: #FFFFFF;"
        "  border: 1px solid #E2E7F0;"
        "  border-radius: 12px;"
        "}"
        "QFrame#MascotStage {"
        "  background: qlineargradient(x1:0, y1:0, x2:1, y2:1, stop:0 #EEF2FF, stop:1 #FDF2F8);"
        "  border: 1px solid #E2E7F0;"
        "  border-radius: 12px;"
        "}"
        "QFrame#TelemetryTile {"
        "  background-color: #FFFFFF;"
        "  border: 1px solid #E2E7F0;"
        "  border-radius: 10px;"
        "}"
        "QPushButton#TrayHideBtn {"
        "  background-color: #5B6EE1;"
        "  color: #FFFFFF;"
        "  font-size: 13px;"
        "  font-weight: bold;"
        "  border: none;"
        "  border-radius: 10px;"
        "  padding: 10px 20px;"
        "}"
        "QPushButton#TrayHideBtn:hover { background-color: #4B5ED1; }"
        "QPushButton#TrayHideBtn:pressed { background-color: #3F51B5; }"
    ));

    auto* central = new QWidget(this);
    auto* root = new QVBoxLayout(central);
    root->setContentsMargins(18, 16, 18, 14);
    root->setSpacing(12);

    // Header with School Badge
    auto* headerRow = new QHBoxLayout();
    headerRow->setSpacing(8);

    auto* schoolPill = new QFrame(central);
    schoolPill->setStyleSheet(QStringLiteral(
        "QFrame { background-color: #EEF2FF; border: 1px solid #C7D2FE; border-radius: 8px; }"
    ));
    auto* pillLayout = new QHBoxLayout(schoolPill);
    pillLayout->setContentsMargins(6, 3, 10, 3);
    pillLayout->setSpacing(6);

    auto* badgeIcon = new QLabel(schoolPill);
    badgeIcon->setFixedSize(22, 22);
    const QPixmap badgeRaw(QStringLiteral(":/assets/school_badge.png"));
    if (!badgeRaw.isNull()) {
        const qreal dpr = badgeIcon->devicePixelRatioF();
        QPixmap badgeScaled = badgeRaw.scaled(QSize(22, 22) * dpr, Qt::KeepAspectRatio, Qt::SmoothTransformation);
        badgeScaled.setDevicePixelRatio(dpr);
        badgeIcon->setPixmap(badgeScaled);
    }

    auto* brandTag = new QLabel(QStringLiteral("安阳市第二中学 · 微机室网络助手"), schoolPill);
    brandTag->setStyleSheet(QStringLiteral(
        "font-size: 11px; font-weight: bold; color: #1E3A8A; border: none; background: transparent;"
    ));
    pillLayout->addWidget(badgeIcon);
    pillLayout->addWidget(brandTag);

    auto* hostTag = new QLabel(localHostAndIpLabel(), central);
    hostTag->setToolTip(localHostAndIpLabel());
    hostTag->setStyleSheet(QStringLiteral(
        "font-size: 10px; color: #64748B; background-color: #FFFFFF; "
        "border: 1px solid #E2E7F0; border-radius: 6px; padding: 4px 8px;"
    ));
    headerRow->addWidget(schoolPill);
    headerRow->addStretch();
    headerRow->addWidget(hostTag);

    // Main Card
    auto* mainCard = new QFrame(central);
    mainCard->setObjectName(QStringLiteral("MainCard"));
    auto* shadow = new QGraphicsDropShadowEffect(mainCard);
    shadow->setBlurRadius(18);
    shadow->setOffset(0, 4);
    shadow->setColor(QColor(30, 37, 56, 18));
    mainCard->setGraphicsEffect(shadow);

    auto* cardLayout = new QVBoxLayout(mainCard);
    cardLayout->setContentsMargins(16, 16, 16, 16);
    cardLayout->setSpacing(12);

    auto* mascotStage = new QFrame(mainCard);
    mascotStage->setObjectName(QStringLiteral("MascotStage"));
    auto* stageLayout = new QVBoxLayout(mascotStage);
    stageLayout->setContentsMargins(10, 10, 10, 10);

    m_mascotLabel = new QLabel(mascotStage);
    m_mascotLabel->setFixedSize(210, 210);
    m_mascotLabel->setAlignment(Qt::AlignCenter);
    stageLayout->addWidget(m_mascotLabel, 0, Qt::AlignCenter);

    m_statusBadge = new QLabel(mainCard);
    m_statusBadge->setAlignment(Qt::AlignCenter);

    m_detailLabel = new QLabel(mainCard);
    m_detailLabel->setWordWrap(true);
    m_detailLabel->setAlignment(Qt::AlignCenter);
    m_detailLabel->setStyleSheet(QStringLiteral("font-size: 12px; color: #64708A; line-height: 1.4;"));

    cardLayout->addWidget(mascotStage);
    cardLayout->addWidget(m_statusBadge);
    cardLayout->addWidget(m_detailLabel);

    // Telemetry Row
    auto* tileRow = new QHBoxLayout();
    tileRow->setSpacing(10);

    auto* masterTile = new QFrame(central);
    masterTile->setObjectName(QStringLiteral("TelemetryTile"));
    auto* masterLayout = new QVBoxLayout(masterTile);
    masterLayout->setContentsMargins(12, 10, 12, 10);
    masterLayout->setSpacing(4);
    auto* masterTitle = new QLabel(QStringLiteral("主控端连接"), masterTile);
    masterTitle->setStyleSheet(QStringLiteral("font-size: 11px; color: #64708A;"));
    m_masterLabel = new QLabel(QStringLiteral("未连接（默认放行）"), masterTile);
    m_masterLabel->setStyleSheet(QStringLiteral("font-size: 12px; font-weight: bold; color: #1E2538;"));
    masterLayout->addWidget(masterTitle);
    masterLayout->addWidget(m_masterLabel);

    auto* ipcTile = new QFrame(central);
    ipcTile->setObjectName(QStringLiteral("TelemetryTile"));
    auto* ipcLayout = new QVBoxLayout(ipcTile);
    ipcLayout->setContentsMargins(12, 10, 12, 10);
    ipcLayout->setSpacing(4);
    auto* ipcTitle = new QLabel(QStringLiteral("本地守护服务"), ipcTile);
    ipcTitle->setStyleSheet(QStringLiteral("font-size: 11px; color: #64708A;"));
    m_ipcLabel = new QLabel(QStringLiteral("连接中…"), ipcTile);
    m_ipcLabel->setStyleSheet(QStringLiteral("font-size: 12px; font-weight: bold; color: #64708A;"));
    ipcLayout->addWidget(ipcTitle);
    ipcLayout->addWidget(m_ipcLabel);

    tileRow->addWidget(masterTile, 1);
    tileRow->addWidget(ipcTile, 1);

    auto* hideBtn = new QPushButton(QStringLiteral("最小化至系统托盘"), central);
    hideBtn->setObjectName(QStringLiteral("TrayHideBtn"));
    hideBtn->setCursor(Qt::PointingHandCursor);
    connect(hideBtn, &QPushButton::clicked, this, &QWidget::hide);

    auto* lockNote = new QLabel(QStringLiteral("关闭窗口将隐藏至托盘后台运行，退出需验证机房管理员密码"), central);
    lockNote->setAlignment(Qt::AlignCenter);
    lockNote->setStyleSheet(QStringLiteral("font-size: 11px; color: #64748B;"));

    root->addLayout(headerRow);
    root->addWidget(mainCard, 1);
    root->addLayout(tileRow);
    root->addWidget(hideBtn);
    root->addWidget(lockNote);

    setCentralWidget(central);
}

void TrayAndWindow::setupTray() {
    m_trayIcon = new QSystemTrayIcon(createTrayAvatarIcon(NetworkState::Open), this);
    m_trayIcon->setToolTip(QStringLiteral("微机室网络助手 - 正常联网"));

    auto* menu = new QMenu(this);
    menu->setStyleSheet(QStringLiteral(
        "QMenu { background-color: #FFFFFF; color: #1E2538; border: 1px solid #E2E7F0; border-radius: 6px; padding: 4px; }"
        "QMenu::item { padding: 7px 18px; border-radius: 4px; }"
        "QMenu::item:selected { background-color: #EEF2FF; color: #5B6EE1; }"
    ));
    auto* showAction = menu->addAction(QStringLiteral("显示网络状态窗口"));
    menu->addSeparator();
    auto* exitAction = menu->addAction(QStringLiteral("管理员退出验证..."));

    connect(showAction, &QAction::triggered, this, [this]() {
        showNormal();
        raise();
        activateWindow();
    });
    connect(exitAction, &QAction::triggered, this, &TrayAndWindow::onAdminExitTriggered);
    connect(m_trayIcon, &QSystemTrayIcon::activated, this, &TrayAndWindow::onTrayActivated);

    m_trayIcon->setContextMenu(menu);
    m_trayIcon->show();
}

QIcon TrayAndWindow::createTrayAvatarIcon(NetworkState state) const {
    QPixmap out(64, 64);
    out.fill(Qt::transparent);
    QPainter p(&out);
    p.setRenderHint(QPainter::Antialiasing, true);
    p.setRenderHint(QPainter::SmoothPixmapTransform, true);

    const QColor ringColor = (state == NetworkState::Blocked)
        ? QColor(QStringLiteral("#E14B78"))
        : QColor(QStringLiteral("#12A168"));

    p.setBrush(QColor(QStringLiteral("#FFFFFF")));
    p.setPen(QPen(ringColor, 4));
    p.drawEllipse(3, 3, 58, 58);

    const QPixmap& src = (state == NetworkState::Blocked) ? m_blockedPixmap : m_openPixmap;
    if (!src.isNull()) {
        QPainterPath clip;
        clip.addEllipse(6, 6, 52, 52);
        p.setClipPath(clip);
        p.drawPixmap(QRect(6, 6, 52, 52), src, QRect(80, 12, 352, 352));
    }
    return QIcon(out);
}

void TrayAndWindow::closeEvent(QCloseEvent* event) {
    if (m_adminExitApproved) {
        event->accept();
        return;
    }
    event->ignore();
    hide();
    if (m_trayIcon && m_trayIcon->isVisible()) {
        m_trayIcon->showMessage(
            QStringLiteral("微机室网络助手"),
            QStringLiteral("程序已隐藏至系统托盘后台运行"),
            QSystemTrayIcon::Information,
            2000
        );
    }
}

void TrayAndWindow::applyStateVisuals(NetworkState state, bool masterConnected) {
    m_currentState = state;
    m_masterConnected = masterConnected;

    const QPixmap& targetPm = (state == NetworkState::Blocked) ? m_blockedPixmap : m_openPixmap;
    if (!targetPm.isNull()) {
        const qreal dpr = m_mascotLabel->devicePixelRatioF();
        QPixmap scaled = targetPm.scaled(
            QSize(204, 204) * dpr,
            Qt::KeepAspectRatio,
            Qt::SmoothTransformation
        );
        scaled.setDevicePixelRatio(dpr);
        m_mascotLabel->setPixmap(scaled);
    }

    const QIcon avatar = createTrayAvatarIcon(state);
    setWindowIcon(avatar);
    if (m_trayIcon) {
        m_trayIcon->setIcon(avatar);
    }

    if (state == NetworkState::Blocked) {
        if (m_trayIcon) {
            m_trayIcon->setToolTip(QStringLiteral("微机室网络助手 - 教学管控中（仅限校内网）"));
        }
        m_statusBadge->setText(QStringLiteral("教学管控中（仅限校内网）"));
        m_statusBadge->setStyleSheet(QStringLiteral(
            "font-size: 14px; font-weight: bold; padding: 8px 14px; border-radius: 8px; "
            "background-color: #FDECEF; border: 1px solid #F7C2D0; color: #C82D5C;"
        ));
        m_detailLabel->setText(QStringLiteral("已进入课堂离线模式，外网网页暂停访问，校内网盘与教学资源可正常使用。"));
    } else {
        if (m_trayIcon) {
            m_trayIcon->setToolTip(QStringLiteral("微机室网络助手 - 正常联网（外网已开放）"));
        }
        m_statusBadge->setText(QStringLiteral("正常联网（外网已开放）"));
        m_statusBadge->setStyleSheet(QStringLiteral(
            "font-size: 14px; font-weight: bold; padding: 8px 14px; border-radius: 8px; "
            "background-color: #E6F7F0; border: 1px solid #B7EBD6; color: #0D7F52;"
        ));
        m_detailLabel->setText(QStringLiteral("当前为正常上机模式，可自由访问校内网盘及外部网页。"));
    }

    if (masterConnected) {
        const QString host = m_ipc ? m_ipc->masterHost() : QString();
        m_masterLabel->setText(host.isEmpty()
            ? QStringLiteral("已连接")
            : QStringLiteral("已连接 (%1)").arg(host));
        m_masterLabel->setStyleSheet(QStringLiteral("font-size: 12px; font-weight: bold; color: #0D7F52;"));
    } else {
        m_masterLabel->setText(QStringLiteral("未连接（默认放行）"));
        m_masterLabel->setStyleSheet(QStringLiteral("font-size: 12px; font-weight: bold; color: #5B6EE1;"));
    }
}

void TrayAndWindow::onStateUpdated(NetworkState state, bool masterConnected, const QString& /*message*/) {
    applyStateVisuals(state, masterConnected);
}

void TrayAndWindow::onIpcConnectedChanged(bool connected) {
    if (connected) {
        m_ipcLabel->setText(QStringLiteral("运行正常"));
        m_ipcLabel->setStyleSheet(QStringLiteral("font-size: 12px; font-weight: bold; color: #0D7F52;"));
    } else {
        m_ipcLabel->setText(QStringLiteral("连接中…"));
        m_ipcLabel->setStyleSheet(QStringLiteral("font-size: 12px; font-weight: bold; color: #64708A;"));
    }
}

void TrayAndWindow::onTrayActivated(QSystemTrayIcon::ActivationReason reason) {
    if (reason == QSystemTrayIcon::DoubleClick || reason == QSystemTrayIcon::Trigger) {
        showNormal();
        raise();
        activateWindow();
    }
}

void TrayAndWindow::onAdminExitTriggered() {
    AdminAuthDialog dlg(m_ipc, this);
    if (dlg.exec() == QDialog::Accepted) {
        allowAdminExitAndQuit();
    }
}

void TrayAndWindow::allowAdminExitAndQuit() {
    m_adminExitApproved = true;
    if (m_trayIcon) {
        m_trayIcon->hide();
    }
    close();
    QApplication::quit();
}

} // namespace netguard
