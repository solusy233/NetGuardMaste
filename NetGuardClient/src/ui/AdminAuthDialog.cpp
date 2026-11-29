#include "ui/AdminAuthDialog.h"
#include "ui/IpcClient.h"

#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPixmap>
#include <QPushButton>
#include <QVBoxLayout>

namespace netguard {

AdminAuthDialog::AdminAuthDialog(IpcClient* ipc, QWidget* parent)
    : QDialog(parent)
    , m_ipc(ipc) {
    setWindowTitle(QStringLiteral("机房管理员退出验证"));
    setModal(true);
    setFixedWidth(380);
    setStyleSheet(QStringLiteral(
        "QDialog { background-color: #F5F7FB; color: #1E2538; font-family: 'Microsoft YaHei UI', 'Segoe UI', sans-serif; }"
        "QLabel { color: #1E2538; }"
        "QLineEdit { background-color: #FFFFFF; color: #1E2538; border: 1px solid #CBD5E1; border-radius: 8px; padding: 8px 12px; font-size: 13px; }"
        "QLineEdit:focus { border: 1.5px solid #5B6EE1; }"
        "QPushButton { border-radius: 8px; padding: 8px 16px; font-weight: bold; font-size: 12px; }"
        "QPushButton#CancelBtn { background-color: #FFFFFF; color: #64708A; border: 1px solid #CBD5E1; }"
        "QPushButton#CancelBtn:hover { background-color: #F8FAFC; color: #1E2538; }"
        "QPushButton#SubmitBtn { background-color: #E14B78; color: #FFFFFF; border: none; }"
        "QPushButton#SubmitBtn:hover { background-color: #CC3D68; }"
    ));

    auto* layout = new QVBoxLayout(this);
    layout->setContentsMargins(20, 18, 20, 18);
    layout->setSpacing(12);

    auto* topRow = new QHBoxLayout();
    auto* iconLbl = new QLabel(this);
    QPixmap pm(QStringLiteral(":/assets/yuno_blocked.png"));
    if (!pm.isNull()) {
        iconLbl->setPixmap(pm.scaled(64, 64, Qt::KeepAspectRatio, Qt::SmoothTransformation));
    }
    auto* titleCol = new QVBoxLayout();
    auto* title = new QLabel(QStringLiteral("管理员身份验证"), this);
    title->setStyleSheet(QStringLiteral("font-size: 15px; font-weight: bold; color: #1E2538;"));
    auto* prompt = new QLabel(QStringLiteral("请输入机房管理员密码以退出网络助手程序："), this);
    prompt->setWordWrap(true);
    prompt->setStyleSheet(QStringLiteral("font-size: 12px; color: #64708A;"));
    titleCol->addWidget(title);
    titleCol->addWidget(prompt);
    topRow->addWidget(iconLbl);
    topRow->addLayout(titleCol, 1);

    m_pwdEdit = new QLineEdit(this);
    m_pwdEdit->setEchoMode(QLineEdit::Password);
    m_pwdEdit->setPlaceholderText(QStringLiteral("请输入管理员密码..."));

    m_errorLabel = new QLabel(this);
    m_errorLabel->setStyleSheet(QStringLiteral("color: #C82D5C; font-size: 12px;"));
    m_errorLabel->hide();

    auto* btnRow = new QHBoxLayout();
    btnRow->addStretch();
    auto* cancelBtn = new QPushButton(QStringLiteral("取消"), this);
    cancelBtn->setObjectName(QStringLiteral("CancelBtn"));
    m_submitBtn = new QPushButton(QStringLiteral("验证并退出"), this);
    m_submitBtn->setObjectName(QStringLiteral("SubmitBtn"));
    m_submitBtn->setDefault(true);
    btnRow->addWidget(cancelBtn);
    btnRow->addWidget(m_submitBtn);

    layout->addLayout(topRow);
    layout->addWidget(m_pwdEdit);
    layout->addWidget(m_errorLabel);
    layout->addLayout(btnRow);

    connect(cancelBtn, &QPushButton::clicked, this, &QDialog::reject);
    connect(m_submitBtn, &QPushButton::clicked, this, &AdminAuthDialog::onSubmit);
    connect(m_ipc, &IpcClient::adminExitResult, this, &AdminAuthDialog::onExitResult);
}

void AdminAuthDialog::onSubmit() {
    m_errorLabel->hide();
    m_submitBtn->setEnabled(false);
    m_ipc->requestAdminExit(m_pwdEdit->text());
}

void AdminAuthDialog::onExitResult(bool approved, const QString& reason) {
    m_submitBtn->setEnabled(true);
    if (approved) {
        accept();
    } else {
        m_errorLabel->setText(reason.isEmpty() ? QStringLiteral("密码验证失败，请重试") : reason);
        m_errorLabel->show();
        m_pwdEdit->selectAll();
        m_pwdEdit->setFocus();
    }
}

} // namespace netguard
