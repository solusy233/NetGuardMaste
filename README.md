# 安阳市第二中学微机室网络管控系统 (NetGuard Qt C++)

一套面向 Windows 学校微机室场景的轻量级网络管控系统，由两个独立的 Qt C++（兼容 Qt 6 与 Qt 5.15.2 / Windows 7 SP1）CMake 工程组成：

- **`NetGuardClient`（学生机被控端）**：单可执行文件双进程隔离架构（`--service` 运行于 Session 0 `SYSTEM` 权限，`--ui` 运行于活动用户桌面标准权限），遵循 **默认放行（Fail-Open）** 原则。
- **`NetGuardMaster`（教师机主控台）**：提供全局一键断/通网、单机独立控制、按网络 IP / CIDR 网段实时检索与批量管控、心跳租约续期与彩色语义日志。

---

## 核心特性

1. **默认放行（Fail-Open）与零残留**：
   - 未连接控制端、程序重启、控制端异常退出或断联超过 `lease_timeout_sec`（默认 180 秒）时，自动回归 `OPEN` 正常联网状态。
   - `BLOCKED` 状态仅驻留于服务内存，**绝不写入磁盘或注册表**，断电或服务停止前自动还原网卡 DNS/DHCP 与浏览器 DoH 策略。
2. **抗篡改与防绕过**：
   - `BLOCKED` 态下激活 `TamperGuard`（默认每 2000ms 巡检一次活动网卡），手动修改 DNS 后 2 秒内自动覆写回 `127.0.0.1` / `::1` 并刷新 DNS 缓存。
   - 同步设置 Edge / Chrome `DnsOverHttpsMode = "off"` 策略，防止通过 DoH 绕过 DNS 拦截。
3. **三级级联寻址与 TUN 假握手绕过**：
   - 一级直连（`static_master_host` / 内存缓存 IP，1.5s 超时）→ 二级签名 UDP 局域网广播（读取包头源地址 `RemoteEndpoint`，不信任载荷 IP）→ 三级内网域名兜底。
   - 若遇到本机 TUN/VPN 虚拟网卡伪造 TCP 握手导致未通过 `HELLO` 签名验签，自动拉黑该无效目标 60 秒并立即降级走 UDP 发现。
4. **按网络 IP 查找与单机/批量管控**：
   - 主控端支持实时按 **IP、CIDR 网段（如 `192.168.0.0/24`）、主机名、设备 ID** 搜索过滤、一键定位、单独控制单台学生机及批量禁/放行匹配设备。
   - 被控端支持 `--master-ip <IP>` 跨网段直连指定主控端，并提供 `--find-ip <IP>` 命令行探测工具。
5. **防关闭、防强杀与权限隔离**：
   - `UiWatchdog` 通过 `WTSGetActiveConsoleSessionId` + `WTSQueryUserToken` + `CreateProcessAsUserW` 跨 Session 拉起桌面界面，`--ui` 被强杀后 1 秒内自动重现。
   - 点击窗口关闭或 `Alt+F4` 仅隐藏至系统托盘；退出需经本地命名管道交由服务端校验管理员密码 SHA-256 摘要。

---

## 目录结构

```text
.
├── NetGuardClient/          # 学生机被控端独立 CMake 工程
│   ├── CMakeLists.txt
│   ├── resources.qrc
│   ├── assets/              # Q 版常服立绘资源 (yuno_open.png, yuno_blocked.png)
│   ├── src/
│   │   ├── main.cpp
│   │   ├── common/          # Config, Crypto (HMAC-SHA256/Nonce), Protocol
│   │   ├── service/         # ServiceHost, NetworkEngine, StateMachine, TamperGuard, DiscoveryClient, MasterLink, UiWatchdog, IpcServer
│   │   └── ui/              # IpcClient, TrayAndWindow, AdminAuthDialog
│   └── tests/ClientTests.cpp
├── NetGuardMaster/          # 教师机主控台独立 CMake 工程
│   ├── CMakeLists.txt
│   ├── resources.qrc
│   ├── assets/              # 主控台立绘资源 (yuno_master.png, yuno_open.png, yuno_blocked.png)
│   ├── src/
│   │   ├── common/
│   │   └── master/          # MasterServer, MasterWindow, master_main.cpp
│   └── tests/MasterTests.cpp
├── .github/workflows/       # Windows 7 SP1 x64 (Qt 5.15.2 MinGW 8.1) 自动构建流水线
└── docs/
    ├── ARCHITECTURE.md      # 架构设计、状态机与通信协议契约
    └── DEPLOYMENT.md        # 机房部署、服务注册、Win7 兼容与排障指南
```

---

## 构建与测试

### 环境要求
- **Windows 10 / 11 (x64)**：推荐 Qt 6.5+（已验证 Qt 6.9.1 MinGW 64-bit，需包含 `Core`、`Network`、`Widgets`、`Test`）+ CMake 3.21+ + Ninja / MinGW
- **Windows 7 SP1 (x64) 兼容构建**：需使用 **Qt 5.15.2 (`win64_mingw81` / MinGW 8.1.0)**（Qt 6 运行库依赖 Win8+ 的 `WaitOnAddress` API，无法在 Win7 启动；仓库 CMake 已自动针对 Qt 5 启用 `_WIN32_WINNT=0x0601` 兼容目标并内置 [`.github/workflows/build-win7.yml`](file:///.github/workflows/build-win7.yml)）

> **不想本地装 Qt 5.15.2？** 直接在 GitHub 仓库的 **Actions → Build Windows 7 SP1 x64 (Qt 5.15.2)** 中下载构建成品 `NetGuard-Win7-SP1-x64`（内含便携免安装版 `NetGuardClient-Win7-x64.zip` 与 `NetGuardMaster-Win7-x64.zip`）。

### 编译被控端 (`NetGuardClient`)
```powershell
# Windows 10/11 (Qt 6)
cmake -S NetGuardClient -B NetGuardClient/build -G Ninja -DCMAKE_PREFIX_PATH="C:/Qt/6.9.1/mingw_64"
cmake --build NetGuardClient/build
ctest --test-dir NetGuardClient/build --output-on-failure

# Windows 7 SP1 兼容包 (Qt 5.15.2 MinGW 8.1)
cmake -S NetGuardClient -B NetGuardClient/build-win7 -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="C:/Qt/5.15.2/mingw81_64"
cmake --build NetGuardClient/build-win7 -j 4
ctest --test-dir NetGuardClient/build-win7 --output-on-failure
```

### 编译主控端 (`NetGuardMaster`)
```powershell
# Windows 10/11 (Qt 6)
cmake -S NetGuardMaster -B NetGuardMaster/build -G Ninja -DCMAKE_PREFIX_PATH="C:/Qt/6.9.1/mingw_64"
cmake --build NetGuardMaster/build
ctest --test-dir NetGuardMaster/build --output-on-failure

# Windows 7 SP1 兼容包 (Qt 5.15.2 MinGW 8.1)
cmake -S NetGuardMaster -B NetGuardMaster/build-win7 -G "MinGW Makefiles" -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="C:/Qt/5.15.2/mingw81_64"
cmake --build NetGuardMaster/build-win7 -j 4
ctest --test-dir NetGuardMaster/build-win7 --output-on-failure
```

---

## 快速使用

### 1. 启动主控端
直接运行 `NetGuardMaster.exe`，默认监听 TCP `8080` 端口与 UDP `9999` 发现端口，通信密钥默认 `shared-secret-key`。

### 2. 被控端常用命令（管理员权限）
```powershell
# 初始化默认配置文件 C:\ProgramData\NetGuard\config.json（并设置普通用户只读 ACL）
NetGuardClient.exe --init-config

# 注册并启动 Windows 系统服务（Session 0 开机自启）
NetGuardClient.exe --install-service
net start NetGuardClientService

# 临时调试运行服务（无需安装系统服务）
NetGuardClient.exe --service

# 指定主控端网络 IP 启动（跨网段/VLAN 场景）
NetGuardClient.exe --service --master-ip 192.168.10.5

# 按网络 IP 探测主控端是否在线
NetGuardClient.exe --find-ip 192.168.10.5
```

> 默认管理员退出密码为 `admin123`（对应 `config.json` 中 `admin_exit_pwd_hash`），**正式部署前请务必修改密码哈希与 `psk_hmac`**。详细说明请参阅 [部署与运维指南](docs/DEPLOYMENT.md) 和 [架构与协议规范](docs/ARCHITECTURE.md)。
