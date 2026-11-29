#pragma once

#include <QDialog>

class QLabel;
class QLineEdit;
class QPushButton;

namespace netguard {

class IpcClient;

class AdminAuthDialog : public QDialog {
    Q_OBJECT
public:
    explicit AdminAuthDialog(IpcClient* ipc, QWidget* parent = nullptr);

private slots:
    void onSubmit();
    void onExitResult(bool approved, const QString& reason);

private:
    IpcClient* m_ipc = nullptr;
    QLineEdit* m_pwdEdit = nullptr;
    QLabel* m_errorLabel = nullptr;
    QPushButton* m_submitBtn = nullptr;
};

} // namespace netguard
