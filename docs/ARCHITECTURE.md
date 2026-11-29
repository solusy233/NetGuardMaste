# 架构设计与协议规范

## 1. 核心架构不变量

1. **Fail-Open 默认放行**：服务启动、未连接主控、主控正常退出或失联超过 `lease_timeout_sec`（默认 180 秒）时，网络状态必须处于 `OPEN`。
2. **禁止持久化管控态**：`BLOCKED` 状态仅驻留于服务内存 `StateMachine` 中，严禁写入磁盘或注册表；任何崩溃或重启均回归 `OPEN`。
3. **双进程权限隔离**：
   - `NetGuardClient.exe --service`：运行于 Session 0 的 `LocalSystem`，负责网络配置、看门狗、主控连接与本地命名管道鉴权。
   - `NetGuardClient.exe --ui`：运行于当前物理控制台用户的标准权限桌面会话，仅展示只读状态并在管理员退出时向服务请求口令校验。
4. **单向控制信任链**：所有外部 UDP/TCP 报文均校验 HMAC-SHA256 签名（规范化 JSON 键排序）、30 秒时间戳窗口及 `NonceReplayGuard` 防重放缓存。

---

## 2. 模块职责划分

| 进程 | 模块 | 核心职责 |
| --- | --- | --- |
| **守护服务 (`--service`)** | `ServiceHost` | 对接 Windows SCM，响应 `STOP` / `SHUTDOWN` / `SESSIONCHANGE`；未在 SCM 下运行时回退控制台调试模式。 |
| | `DiscoveryClient` | 三级级联寻址（直连缓存/静态 IP → 签名 UDP 广播与回环探测 → 内网域名兜底），含假握手屏蔽与 `--find-ip` 探测。 |
| | `MasterLink` | 维护反向 TCP 长连接与心跳，要求先完成合法签名 `HELLO` 握手才会上报已连接。 |
| | `StateMachine` | 唯一状态真理源，管理 `OPEN` / `BLOCKED` 流转与租约倒计时自愈。 |
| | `NetworkEngine` | 内存备份活动网卡 DNS/DHCP 配置，封锁时写入 `127.0.0.1` / `::1`、刷新 DNS 缓存、关闭 Edge/Chrome DoH 策略。 |
| | `TamperGuard` | 仅在 `BLOCKED` 态每 `tamper_check_interval_ms`（默认 2000ms）巡检活动网卡，防止学生手动改回 DNS。 |
| | `UiWatchdog` | 500ms 监测桌面会话与 `--ui` 进程，通过 `WTSQueryUserToken` + `CreateProcessAsUserW` 跨 Session 拉起，强杀 1s 内恢复。 |
| | `IpcServer` | 基于 `\\.\pipe\NetGuardLocalIpc` 推送只读状态，校验管理员密码 SHA-256 摘要并审批退出。 |
| **桌面界面 (`--ui`)** | `IpcClient` | 连接本地命名管道并自动重连。 |
| | `TrayAndWindow` | 拦截关闭与 `Alt+F4`（最小化至托盘），展示当前联网状态与本机 IP。 |
| | `AdminAuthDialog` | 收集管理员退出密码并交由服务进程校验。 |
| **主控端 (`NetGuardMaster`)** | `MasterServer` | 监听 TCP 控制端口与 UDP 发现端口，维护单机策略覆盖表 `m_clientPolicies`，响应广播与下发控制指令。 |
| | `MasterWindow` | 提供全局与单机控制、IP/CIDR 检索过滤、运行期设置锁定/折叠及语义高亮日志。 |

---

## 3. 外部控制协议与本地 IPC 契约

### 3.1 TCP 帧格式
所有 TCP 控制报文均采用 **4 字节大端长度前缀 + UTF-8 JSON**：
```text
[ uint32_be length ][ JSON payload bytes ]
```

### 3.2 签名报文结构
```json
{
  "type": "CMD_BLOCK | CMD_ALLOW | HEARTBEAT | HELLO | STATE_REPORT | DISCOVER | BEACON_REPLY",
  "ts": 1764324000,
  "nonce": "uuid-v4",
  "payload": { "...": "..." },
  "sig": "hex(HMAC_SHA256(psk, type + ts + nonce + canonical_json(payload)))"
}
```
- `canonical_json(payload)` 对所有嵌套 JSON 对象按 key 字典序递归排序后序列化为紧凑格式。
- 下行与上行报文均强制检查 `|now - ts| < 30` 与 60 秒窗口内的 Nonce 唯一性。
- UDP 发现回复 `BEACON_REPLY` 载荷仅包含 `{"port": 8080}`，客户端直接从 UDP 数据包头读取发送方 IP（`senderAddr`），规避多网卡与虚拟网卡干扰。

### 3.3 本地命名管道 IPC（`\\.\pipe\NetGuardLocalIpc`）
- **服务 → GUI (`STATE_PUSH`)**：推送 `state`（`OPEN` / `BLOCKED`）、`master_connected`（bool）、`master_host`（string）及提示文案。
- **GUI → 服务 (`ADMIN_EXIT_REQUEST`)**：提交密码明文由服务进程与 `admin_exit_pwd_hash` 做常量时间比对；通过后服务挂起 `UiWatchdog` 并返回 `ADMIN_EXIT_APPROVED`。
