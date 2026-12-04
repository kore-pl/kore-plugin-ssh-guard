# kore-plugin-ssh-guard

语言：[简体中文](docs/DETAIL.md) · [English](docs/DETAIL.en.md) · [Español](docs/DETAIL.es.md) · [Français](docs/DETAIL.fr.md) · [Deutsch](docs/DETAIL.de.md) · [Русский](docs/DETAIL.ru.md) · [Português](docs/DETAIL.pt.md)

kore 的 **SSH 加固插件**（配置审计 + 攻击统计 + 封禁视图）。`info.json.depth_level = "production"`、
`lifecycle = "lazy"`。0.2.0 完成 L1 → L1.5：从"注入文本审计骨架"升级为"真实日志统计 + 防护源检测 + root 动作声明"；
0.2.1 修三项技术债：fail2ban 状态读取统一走 root 通道（声明不再空置）、路径口径统一为唯一绝对路径、
`fail2ban-unbanip` 由不可逆改为可逆（恢复性动作不再强制一次性 confirm 令牌）。
0.2.2 补最后两块：**封禁/解封真正经内核提权通道执行**（不再是"只声明不执行"）+ **方法级 capability 声明**（8 条）。

## 定位与边界（先说清楚不做什么）

- **配置审计只读**：`ssh-guard.status` 的审计部分从请求内联参数或宿主预注入的 `KORE_SSHD_CONFIG` 文本读取配置给建议；
  **绝不打开、绝不改写**真实 `/etc/ssh/sshd_config`。
- **日志只读 + 尾部限读**：攻击统计只解析 `/var/log/auth.log`（或 `journalctl -u ssh`）的尾部 **1 MiB**，
  不写任何日志文件、不改系统状态。
- **用户名不外泄**：聚合视图与 `raw_tail` 都经过脱敏，用户名一律替换为 `***`；
  **IP 是唯一允许展示的敏感值**（只计数不取名）。
- **不内置二进制**：不捆绑 fail2ban / iptables / nftables / sshd 等任何执行器。
  fail2ban 状态（只读）与封禁/解封（写）**都经内核 root-action 通道**执行 `info.json` 里声明的固定 argv；
  插件进程**不再直呼** `fail2ban-client`，自身永不提权（ADR-0018）。
- 唯一依赖 `github.com/pengtang1024/kore/pkg/pluginapi`（v0.1.3，含 root_actions schema 自检；其余为标准库）。

## 方法表

| 方法（裸名 / 全名） | 行为 |
| --- | --- |
| `ssh-guard.status` / `status` | 只读配置审计（5 条规则，`checks`/`total`/`issues`/`applied:false`）**+ 防护源检测** `protection`（fail2ban 状态经 `fail2ban-status` root 动作读取） |
| `ssh-guard.attempts {since?, source?, raw_limit?}` / `attempts` | SSH 攻击尝试统计：`{total, failed, invalid_users, successful_logins, unique_ips, top_ips, timeline_hourly, kinds, raw_tail, truncated}`；`kinds` 是按失败类型的分布（`failed_password` 密码认证失败 / `invalid_user` 用户名探测 / `too_many_attempts` 重复认证超限，含 `count` 与占 `failed` 的 `ratio` 百分比） |
| `ssh-guard.bans {source?}` / `bans` | 当前封禁/可疑 IP 清单：fail2ban 经 root 通道可读时取 sshd jail；否则按可疑阈值从日志推断 |
| `ssh-guard.config.get` / `config.get` | 读运行配置（日志路径 / 日志源 / 可疑阈值 / 原始行上限） |
| `ssh-guard.config.set {...}` / `config.set` | 进程内改写运行配置（校验后生效；lazy 生命周期**不落盘**，进程退出回到环境变量/缺省值） |
| `ssh-guard.environment` / `environment` | **只读环境盘点（0.7.0，D1/D3/D5/D10）**：sshd 路径与版本（`sshd -V`）、服务状态（`systemctl is-active ssh\|sshd`）、`sshd -T` 生效子集与监听端口、主配置可读性与 `sshd_config.d` Include 检测、发行版升级提示；`control_supported=false` 并说明 sshd 为受保护服务（ADR-0073），不启停/重载 |
| `ssh-guard.ban.add {ip, confirm}` / `ban.add` | **真实封禁**：经 `fail2ban-banip` root 动作执行 `fail2ban-client set sshd banip <ip>`；不可逆动作，必须带一次性 `confirm` 令牌；执行后回读封禁清单（`verified`）。**白名单 IP 直接拒绝（`E_CONFLICT`）**，命令不下发 |
| `ssh-guard.ban.remove {ip}` / `ban.remove` | **真实解封**：经 `fail2ban-unbanip` root 动作执行 `fail2ban-client set sshd unbanip <ip>`；恢复性动作，无需令牌；执行后回读（`verified`） |
| `ssh-guard.ban.list {limit?, offset?, address?, source?}` / `ban.list` | **可分页封禁清单（0.4.0 起为真实实现）**：每条给 `address` / `source`（`fail2ban` 真封 · `log` 日志推断）/ `rule`（触发规则）/ `banned_at` + `banned_at_source`（`observed` 本插件亲测 · `log` 推断 · `unknown`）/ `remaining_s`（未知为 null，不编造）/ `whitelisted`；`whitelisted` 字段统计"白名单里却仍被封着"的条数 |
| `ssh-guard.whitelist` / `whitelist` | **白名单现状（只读）**：`{entries[], count, persisted, path, candidates[], current_ip, current_whitelisted, banned_whitelisted[], log_source}`；`candidates` 是最近成功 SSH 登录的来源 IP（"你的 IP 是哪条"的候选），`banned_whitelisted` 是自锁告警 |
| `ssh-guard.whitelist.add {ip, note?}` / `whitelist.add` | 加入白名单（保护性配置，无需 confirm 令牌；幂等）。落盘 `<KORE_PLUGIN_DATA>/whitelist.json`（0600，临时文件 + rename）；返回 `{ip, added, whitelist}` |
| `ssh-guard.whitelist.remove {ip}` / `whitelist.remove` | 移出白名单（幂等）；返回 `{ip, removed, whitelist}` |
| `ssh-guard.suggest` / `suggest` | **只读建议态（dry_run=true，不写宿主）**：按 `{disable_password_auth?, disable_root_login?, port?, max_auth_tries?}` 渲染 `/etc/ssh/sshd_config.d/kore-ssh-guard-hardening.conf` 建议文本，并返回 `path_hint`、`diff_from_current`（可读主配置时）、`risk[]`（含回滚说明）、`apply_commands[]`（cp -a 备份 → install/tee 写入 → `sshd -t` → `systemctl reload sshd`）、`verify_commands[]`（`sshd -T`） |
| `kore.ping` / `kore.reload` / `kore.shutdown` | 协议必选方法；`kore.reload` 无外部配置，`config_digest` 为空 |

### 防护源检测（status.protection）

```json
{"available": true, "engine": "sshd", "fail2ban_installed": false,
 "fail2ban_active": false, "banned_count": 0, "failed_24h": 0, "log_source": "journal", "hint": "..."}
```

- `engine = "fail2ban"`：经内核 root-action 通道执行声明的 `fail2ban-status`
  （固定 argv `/usr/bin/fail2ban-client status sshd`）成功；`banned_count` 取自 sshd jail 的 Currently banned。
- `engine = "sshd"`：fail2ban 未安装、提权通道不可用或通道执行失败，**以 sshd 日志统计为降级源，不报错**；
  `failed_24h` 来自日志解析（最近 24h 的失败尝试 + 用户名探测），hint 说明降级原因与下一步。
- `engine = "none"`：日志源与 fail2ban 都不可用，`available=false` + hint 给可操作路径（安装 fail2ban / 修提权通道 / 加入 adm 组）。
- **状态读取不再进程内直呼客户端**：读 fail2ban socket 需要 root，插件进程按设计永不为 root，
  进程内直呼在非 root 下本就不该成功；统一走声明动作后，探测结果与提权语义一致。
- `version` 字段：经 root 通道的 `status sshd` 输出不含版本号，0.2.1 起该字段留空（schema 兼容，不编造）；
  需要版本请在宿主执行 `fail2ban-client --version`。
- 通道三要素（`KORE_KERNEL_SOCK` / `KORE_PLUGIN_TOKEN` / `KORE_PLUGIN_ID`）缺一时无法读取状态，
  hint 会指明缺失的通道与动作 id（不会静默显示成"没有封禁"）。

### 攻击统计（attempts）

- 日志源：`source ∈ {auto, auth, journal}`（缺省 `auto`：auth.log 可读则用，否则降级 journalctl）。
  auth.log 不可读**不报错**，返回空统计 + 说明。
- 解析行型（两种格式都支持）：
  - `Failed password for [invalid user] USER from IP port P ssh2` → 失败尝试
  - `Invalid user USER from IP` → 用户名探测（计入 failed）
  - `Accepted password|publickey for USER from IP ...` → 成功登录
  - rsyslog ISO 时间戳（`2026-11-17T11:39:29.279845+08:00`）、journalctl short-iso、经典 syslog（`Nov 17 10:00:02`，无年份按当前年补齐）。
- 窗口：`since` RFC3339，缺省最近 24h，最早 7 天前；`raw_limit` 0..500（缺省 200，0 = 不回原始行）。
- `raw_tail` 每行已脱敏（用户名 → `***`）；日志超过 1 MiB 时 `truncated=true` 并只统计尾部。
- 已知限制：rsyslog 的 "message repeated N times" 合并行按 1 行计数（不展开）；
  本地化输出（非英文标签）的 fail2ban 状态解析失败时如实返回 0，不编造数据。

### 封禁/可疑 IP（bans）

- fail2ban 活跃：解析 `fail2ban-client status sshd` 的 `Banned IP list`（`reason` 注明来源）。
- 否则降级推断：单 IP **单自然小时**失败次数 ≥ `suspicious_threshold`（缺省 10）→ 可疑候选，
  `reason` 写明命中依据，`last_seen` 为该 IP 最后一次失败时间。
- `ssh-guard.bans` 是**只读视图**，`applied` 恒为 `false`（封禁执行的真相在 `ban.add`/`ban.remove` 的结果里，
  且以 `fail2ban-status` 回读为准）。

## sshd 加固建议（suggest，0.3.0）

**这是建议态，不是自动下发**：内核当前没有受控文件写原语，`sshd -t` / `systemctl reload sshd` 也不在
ADR-0022 的形状表里，插件以非 root 运行无法写 `/etc/ssh`。真机下发待 v1.1（需 ADR-0022 增补受控写原语）。

`ssh-guard.suggest` 只做三件事，且全部只读（`system:read`，`dry_run` 恒 `true`）：

1. **渲染建议配置**：`config_text` 是分段注释的 drop-in 文本（`/etc/ssh/sshd_config.d/kore.conf`），
   `path_hint` 说明主文件是否已 `Include /etc/ssh/sshd_config.d/*.conf`；读得到主配置时附
   `diff_from_current`（当前值 vs 建议值），读不到则说明原因。
2. **给风险提示**（每条含怎么回滚）：改 `port` → 先放行新端口并 `ssh -p` 验证；禁密码 → 确认已有可用密钥
   且当前不是唯一密码会话；禁 root → 确认有可 sudo 的普通用户；`max_auth_tries` 过低 → 自动化客户端会被提前断开。
3. **给可复制命令**：`apply_commands[]` 是 `cp -a` 时间戳备份 → 写 drop-in（0644 root:root）→ `sshd -t`
   → `systemctl reload sshd` 的完整序列，`verify_commands[]` 用 `sshd -T | grep` 回读最终生效值。

## 封禁执行（ban.add / ban.remove，0.2.2）

插件进程以非 root 运行（ADR-0018：插件永不提权），封禁/解封**只经内核提权通道**执行 `info.json`
声明的固定 argv——插件进程既不 exec sudo、也不直呼 `fail2ban-client`：

```
ssh-guard.ban.add {"ip":"203.0.113.7","confirm":"<一次性令牌>"}
  → 内核 systemd-run -- /usr/bin/fail2ban-client set sshd banip 203.0.113.7
  → fail2ban-status 回读 → {"applied":true,"verified":true,"banned":[...],"banned_count":N,...}

ssh-guard.ban.remove {"ip":"203.0.113.7"}
  → /usr/bin/fail2ban-client set sshd unbanip 203.0.113.7 → 回读 → {"applied":true,"verified":true}
```

- **argv 形状由协议锁死**：`banip` / `unbanip` 的追加参数只能是 `shapeIPOrCIDR`
  （`pkg/pluginapi/rootpolicy.go`）；插件侧再用 `net.ParseIP` 收窄成**纯 IP 字面量**
  （拒绝 CIDR、通配 `*`、`all`、分号、空格、换行、`$()`、反引号），通过后归一化（`ip.String()`）
  作为**唯一**追加参数下发。两道防线：插件先拒绝，内核 SDK 再复核。
- **不可逆动作要令牌**：`ban.add` 缺少 `confirm` 时直接 `E_UNAUTHORIZED` + hint
  （给出 `GET /api/v1/plugins/ssh-guard/root-action/fail2ban-banip/confirm-token` 的取用路径），
  **不发起任何命令**；令牌由管理员会话签发（插件 bearer 无权自签），插件只转发给内核核销。
- **结果口径**：`applied` = 命令已执行且退出码 0；`verified` = 执行后经 `fail2ban-status` 回读，
  封禁清单与预期一致。回读不可用或与预期不符时 `verified=false` + `note` 说明原因，**不假装生效**。
- **降权边界**：非 root / 无 systemd / 通道三要素（`KORE_KERNEL_SOCK`、`KORE_PLUGIN_TOKEN`、
  `KORE_PLUGIN_ID`）缺一时如实返回 `E_NEED_ROOT` / `E_NO_SYSTEMD` + 可操作 hint，不静默失败。

## 方法级 capability（method_capabilities，0.2.2）

`info.json` 逐方法声明宿主特权能力（协议 PLUGIN-PROTOCOL §3.1.2.1，写法照 `site` / `db-mysql`）：
内核按方法取用，命中即单独生效，未声明的方法回退插件级 `capabilities`（`system:admin`）。

| 类别 | 方法 | 能力 |
| --- | --- | --- |
| 只读（8） | `status` / `attempts` / `bans` / `ban.list` / `suggest` / `config.get` / `whitelist` / `environment`（0.7.0 新增） | `system:read` |
| 写（5） | `ban.add` / `ban.remove` / `config.set` / `whitelist.add` / `whitelist.remove` | `system:admin` |

收益：只读调用（含配置读取）按 `system:read` 判定，不再按插件级 `system:admin` 写 `invoke.*` 审计
（§3.5 #12）；写方法仍按 admin 审计。`method_capabilities` 与 `methods.go` 的 `businessVerb` 白名单
由单测（`banwrite_test.go:TestMethodCapabilitiesMatchMethods`）双向锁定，新增/删除方法时两处必须同改。

## root 动作声明（ADR-0018）

`info.json` 声明 `requires_root: true` 与 3 个 `root_actions`（固定 argv、不经 shell），
**三条都在代码里有真实执行点**（`fail2ban-status` 用于 status/bans 的状态读取 + 写操作后的回读校验，
`fail2ban-banip`/`fail2ban-unbanip` 由 ban.add/ban.remove 真实执行；由
`TestFail2banPathsMatchInfoJSON` 双向锁定）：

| action id | argv | irreversible | 代码调用点 |
| --- | --- | --- | --- |
| `fail2ban-status` | `/usr/bin/fail2ban-client status sshd` | 否 | `protection.go:probeFail2ban` 经内核通道读取；`methods.go:verifyBan` 写后回读 |
| `fail2ban-banip` | `/usr/bin/fail2ban-client set sshd banip`（追加 IP） | 是 | `methods.go:handleBanWrite`（ban.add）经 `rootActionFunc` 真实执行 |
| `fail2ban-unbanip` | `/usr/bin/fail2ban-client set sshd unbanip`（追加 IP） | **否** | `methods.go:handleBanWrite`（ban.remove）经 `rootActionFunc` 真实执行 |

### irreversible 语义（内核核实，0.2.1 调整）

内核 `pluginapi.RootAction.Irreversible=true` 时，执行前必须携带一次性 `confirm` 令牌
（5 分钟、绑定 `plugin_id+action_id`、单次有效）；缺失/过期/绑定不符/已用 → `E_UNAUTHORIZED` +
`root.action` deny 审计（`internal/core/privilege/service.go` 核销、`internal/core/httpapi/handlers_rootaction.go`
签发）。它**不是**身份边界：调用方仍需 `system:admin` 或目标插件 bearer，root/systemd 检查与审计不变。

- `fail2ban-banip` 保留 `irreversible: true`：封禁可能立刻影响合法访问者，值得二次确认。
- `fail2ban-unbanip` 改为可逆：解封是恢复性动作，可再次封禁回滚，不满足 ADR「不可回滚」定义；
  强制一次性令牌只给正常运维（误封恢复）增加阻力。
- 影响面：对 `fail2ban-unbanip` 调 confirm-token 端点会返回 `E_INVALID`（内核既有行为），UI 不得再为它申请令牌；
  解封仍走 `system:admin` + 审计 + systemd 提权，建议 UI 自己保留一次「确认解封」弹窗。

### 路径口径（唯一绝对路径）

`info.json` 与代码**共用同一个常量** `/usr/bin/fail2ban-client`（`protection.go:fail2banClientPath`）：

- `argv[0]` 必须是绝对路径或协议命令白名单名；`fail2ban-client` **不在** `RootCommandAllowlist` 内
  （`nginx/ufw/iptables/systemctl/crontab/chmod/chown/docker`），所以声明侧只能用绝对路径。
- 进程内只用 `exec.LookPath(该绝对路径)` 判断「声明路径是否存在且可执行」（**不执行命令、不向 PATH 回退**）；
  真正的执行只发生在内核侧 `systemd-run -- <声明 argv>`，两处逐字相同。
- 声明路径不存在 → `fail2ban_installed=false` + hint（含 `ln -s <实际路径> /usr/bin/fail2ban-client`），
  不再出现「进程内探测成功、提权动作却因路径不同失败」的语义分裂。
- 代价：装在 `/usr/local/bin` 等路径的发行版默认报"未安装（声明路径不存在）"，需要一次符号链接或改用发行版包；
  换来的是两条通道口径一致、失败可预期。

**诚实声明**：本机 kored 以非 root 运行且 fail2ban 未安装，`ban.add`/`ban.remove` 恒返回 `E_NEED_ROOT` +
可操作 hint；真实执行依赖内核提权通道（systemd transient unit，见
[kore ADR-0018](../kore/docs/DECISIONS/0018-privilege-model.md)），本仓只验证拒绝路径与通道客户端契约。

## 环境变量

| 变量 | 必填 | 说明 |
| --- | --- | --- |
| `KORE_PLUGIN_SOCK` | 是 | 主壳创建的 UDS 路径 |
| `KORE_PLUGIN_ID` | 否 | 内核登记 id，缺省取内嵌 `info.json.id` |
| `KORE_PLUGIN_TOKEN` | 否 | 内核注入令牌：随 `kore.hello` 上报，并作为 root-action 通道的 bearer |
| `KORE_KERNEL_SOCK` | 否 | 内核 UDS 路径（root-action 通道）；缺省表示内核未启用通道，fail2ban 状态读取按降级处理 |
| `KORE_SSHD_CONFIG` | 否 | 宿主预注入的 sshd 配置文本；请求内联 `sshd_config` 优先 |
| `KORE_SSHGUARD_LOG_PATH` | 否 | sshd 日志文件路径，缺省 `/var/log/auth.log` |
| `KORE_SSHGUARD_LOG_SOURCE` | 否 | `auto`（缺省）/ `auth` / `journal` |
| `KORE_SSHGUARD_THRESHOLD` | 否 | 可疑 IP 阈值（单小时失败次数），缺省 10，1..10000 |
| `KORE_SSHGUARD_RAW_TAIL` | 否 | attempts 原始行回传上限，缺省 200，0..500 |
| `KORE_LOG_LEVEL` | 否 | `debug`/`info`/`warn`/`error`，缺省 `warn`；日志只写 stderr |

`stdout` 只留给协议帧，任何日志都不得写 stdout。

## 构建与打包

```bash
make build   # CGO_ENABLED=0 GOAMD64=v1 go build -trimpath -buildvcs=false -ldflags="-s -w" -o bin/ssh-guard .
make dist    # 产出 dist/ssh-guard-0.6.0.tar.gz（info.json + bin/ssh-guard + SHA256SUMS）与同名 .sha256
make check   # gofmt → go vet → go test -timeout 200s
```

`dist` 确定性打包：显式列条目、`--sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner`、`gzip -9n`，
首条目固定为 `info.json`。`size_bytes` 回填最终 tar.gz 的实际字节数并迭代到不动点（偏差 ≤2 字节）。
两次 `make dist` 的 tarball sha256 完全一致。

## 测试

- 根目录单测：`net.Pipe` 模拟主壳侧，覆盖握手、全部业务方法、日志解析（真实格式的
  `Failed password` / `Invalid user` / `Accepted` 行）、IP 聚合与 top 排序、小时时间线、
  无日志降级、可疑 IP 阈值（集中爆破命中 / 分散不命中）、用户名脱敏、配置契约。
- 0.2.2 新增（`banwrite_test.go`）：方法级 capability 表驱动（8 条、键域 `ssh-guard.`、只读/写分类、
  与 `businessVerb` 双向对齐）、封禁执行链路（`banip` → 只追加 IP → `fail2ban-status` 回读 → `verified`）、
  `ban.add` 缺 confirm → `E_UNAUTHORIZED` 且零命令、`ban.remove` 无令牌可执行、11 类 IP 注入串全部
  `E_INVALID` 且不触发通道、SDK `ValidateRootAppendedArgv` 形状复核（合法 IP 通过 / 注入串被拒）、
  内核错误码保留（E_NEED_ROOT / E_NO_SYSTEMD / E_UNAUTHORIZED / E_INTERNAL）、退出码非 0 → 显式失败、
  回读不可用与回读不符两条降级路径、`status.config_source`（request / host / none）+ 降级 note。
- 0.2.1 新增：root-action 通道四态（成功 / 通道未注入 / 通道报 E_NEED_ROOT / 非零退出码）、
  通道客户端真实 UDS+HTTP 契约（bearer、action_id、退出码、错误体）、声明↔代码一致性
  （`info.json` 每条 root action 的 id 与 argv[0] 必须与代码常量逐字一致）、`irreversible`
  confirm 需求集合（status=false / banip=true / unbanip=false）与 manifest 版本防漂移。
- `tests/fault/`：真实二进制 + UDS 的黑盒故障注入。**故障类已测三类**：`kill -9`、hello 超时、
  磁盘满（**合成故障**：UDS 桩回 507 + `E_UPSTREAM`，不是真实 `ENOSPC`）；另有垃圾帧（解码失败即断开）、
  超帧前缀（> 8 MiB 立即拒绝）、受控写失败、非法输入、权限与内核账本错误类用例。
- **cgroup 超限仍待补**：`tests/fault/cgroup_test.go` 在支持 systemd 用户委托的宿主上用
  `systemd-run --user --scope` 跑 cgroup v2 `pids.max` 真限制（断言可读 runtime 错误 + 非 0 退出），
  否则显式降级为 SIGKILL 合成桩模拟 OOM kill（只证明监控侧可读、不静默）；真实 `memory.max` OOM
  与 `PLUGIN-CATALOG §6.1 ②`「四类各 1 次、行为符合 §8 DoD」判据**未验证，不得据此称四类齐备**。
- **产品分级仍为「基础级」，不是生产级**：`depth_level = production`（0.6.0 起，与索引 / `security`
  预设一致）只是**元数据轴**，不等于产品分级升级；由于故障四类未达标 + G14 真写宿主 `/etc/ssh` +
  reload 未执行，产品名录维持 **18 生产级 / 2 基础级**（`ssh-guard` / `integrity`）。
  `tests/boundary/` 覆盖并发 / 资源耗尽 / 异常输入 / 权限四类边界；运行时不改加固与回滚逻辑。

本地联调依赖**不提交**的 `go.work`（`use .` + `use ../kore/pkg/pluginapi`）；跨仓 `replace` 禁止写入 `go.mod`（G-17）。

## 未完成项（v1.1+）

- `sshd_config` 读取与原子写入、`sshd -t` 校验、变更回滚：**被内核命令白名单阻塞**——协议
  `RootCommandPolicies`（`pkg/pluginapi/rootpolicy.go`）没有 `sshd` / `cat` / 写文件的形状，
  插件侧无法声明这样的 root action；需要先在 kore 侧扩协议（新 policy + ADR），插件才能跟进。
  当前 `status` 只审计注入文本（`params.sshd_config` 或 `KORE_SSHD_CONFIG`），`config_source=none` 时显式降级。
- 封禁执行已在 0.2.2 落地（`banip` / `unbanip` 经提权通道真实执行 + 回读校验）；
  仅"提权成功路径的真机 e2e"仍依赖 root + systemd 环境（本仓单测用替身通道覆盖 argv 与回读）。
- 封禁持久化视图与 fail2ban 联动策略配置（当前 config.set 不落盘）。
- 生产级故障注入：方法级（`suggest` / `ban.*` 等）kill / timeout / 磁盘只读用例；以及预设"开箱可用"标记。
- 真实 cgroup 超限：当前只有 cgroup v2 `pids.max` 真限制 + 显式标注的 OOM 合成桩，真实 `memory.max` OOM
  与宿主级 cgroup 委托验证仍未做。

<!-- oss:begin -->
## 开源与贡献

[![CI](https://github.com/kore-pl/kore-plugin-ssh-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/kore-pl/kore-plugin-ssh-guard/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Go 1.26](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)](go.mod)

本仓库是 **kore** 的 `SSH 加固插件`（id `ssh-guard`），独立仓库、独立版本线、独立 CI：GitHub Actions 只手动触发（`workflow_dispatch`），按版本 tag 自动触发在 Gitea Actions（`.gitea/workflows/ci.yml`，push `v*` + 手动）。内核与协议见 [kore](https://github.com/kore-pl/kore)。

- **许可**：MIT（inbound = outbound，不要求 CLA）；提交用 `git commit -s` 签 DCO。
- **贡献**：[CONTRIBUTING.md](CONTRIBUTING.md)（构建、门禁、发版、边界）。
- **安全**：[SECURITY.md](SECURITY.md)——漏洞不要开公开 issue。
- **行为准则**：[CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md)。
- **兼容性**：`protocol: kore.plugin.v1` · `requires_kore: >=0.1.12 <0.2.0` · `lifecycle: lazy` · 深度等级 `production`。
- **验证方式**：本地 `make check` 优先（GitHub CI 只手动触发，Gitea CI 按版本 tag 触发；发布前 `make dist` 连跑两次核对 sha 一致）。
- **发布产物**：`make dist` → `dist/ssh-guard-0.6.0.tar.gz` + `.sha256`（位级可复现，连跑两次 sha 相同）。
- **相关仓库**：[索引 kore-plugins](https://github.com/kore-pl/kore-plugins) · [协议文档](https://github.com/kore-pl/kore/blob/main/docs/PLUGIN-PROTOCOL.md) · [SDK 指南](https://github.com/kore-pl/kore/blob/main/docs/PLUGIN-SDK.md)



如果你觉得这个插件有用，欢迎给仓库点个 ⭐ Star —— 你的支持是持续维护的动力。

<!-- oss:end -->
