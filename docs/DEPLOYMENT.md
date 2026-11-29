# 微机室部署与运维指南

## 1. 配置文件说明

默认路径：`C:\ProgramData\NetGuard\config.json`（由 `NetGuardClient.exe --init-config` 生成，NTFS ACL 限制为仅 `SYSTEM` 和 `Administrators` 可写，普通用户只读）。

```json
{
  "static_master_host": "192.168.1.10",
  "master_port": 8080,
  "udp_discovery_port": 9999,
  "beacon_domain": "",
  "psk_hmac": "shared-secret-key",
  "admin_exit_pwd_hash": "240be518fabd2724ddb6f04eeb1da5967448d7e831c08c8fa822809f74c720a9",
  "lease_timeout_sec": 180,
  "tamper_check_interval_ms": 2000
}
```

### 修改默认密钥与管理员密码
在 PowerShell 中计算新的管理员密码 SHA-256 十六进制摘要（小写）：
```powershell
$pwd = "YourStrongAdminPassword"
$bytes = [System.Text.Encoding]::UTF8.GetBytes($pwd)
$hash = [System.Security.Cryptography.SHA256]::Create().ComputeHash($bytes)
($hash | ForEach-Object { $_.ToString("x2") }) -join ""
```
将结果写入 `config.json` 的 `admin_exit_pwd_hash`，同时修改 `psk_hmac`（主控台输入相同的通信密钥）。

---

## 2. 防火墙与端口放行

教师主控机需放行以下入站端口（Windows Defender 防火墙）：
- **TCP 8080**（或自定义的 `master_port`）：接收学生机反向长连接。
- **UDP 9999**（或自定义的 `udp_discovery_port`）：接收并回复学生机局域网发现信标。

---

## 3. 常见部署与排障命令

### 安装并启动学生机服务（需管理员权限）
```powershell
NetGuardClient.exe --init-config
NetGuardClient.exe --install-service
net start NetGuardClientService
```

### 停止并卸载学生机服务（停服前自动清理 DNS 与 DoH 策略）
```powershell
net stop NetGuardClientService
NetGuardClient.exe --uninstall-service
```

### 按 IP 探测主控端连通性
```powershell
NetGuardClient.exe --find-ip 192.168.0.102
```

### 跨网段 / 代理 TUN 环境下联调提示
- 若学生机开启了代理软件的 TUN 虚拟网卡（如 `198.18.0.1`），客户端会自动识别未完成签名 `HELLO` 握手的假连接并屏蔽 60 秒，随后改用 UDP 发现连接真实主控机。
- 跨 VLAN 无法使用 UDP 广播时，可在 `config.json` 配置真实主控 IP `static_master_host`，或启动服务时传入 `--master-ip <主控IP>`。
- 在 `NetGuardMaster` 顶部的 **IP 查找栏** 中支持直接输入单个 IP（`192.168.0.102`）、IP 片段（`.102`）或 CIDR 网段（`192.168.0.0/24`）快速筛选并对匹配机器批量禁用/放行。
