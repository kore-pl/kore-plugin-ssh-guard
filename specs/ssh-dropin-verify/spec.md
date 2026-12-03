# SPEC：ssh-guard sshd drop-in 真实校验与失败回滚 + D1–D10 补缺

> 状态: ready（用户已授权自主推进，无需逐项确认） · 范围: 仅本仓 `kore-plugin-ssh-guard`
> 复用: `docs/DESIGN-SSH-DROPIN.md`（§2.3 校验定位、§3 安全门、§5 P3 证据口径）
> 不碰: 内核仓库 `kore`（含 `pkg/pluginapi`）、宿主 `/etc/ssh` 的常驻改动、reload/restart sshd

## 1. 目标与边界

### 1.1 目标
1. `ssh-guard.apply-hardening` 在写盘前用真实 `sshd -t` 校验片段；校验失败**不写**。
2. 写盘后用真实 `sshd -T` 复核请求项是否真的生效；不生效或解析失败**自动回滚**（恢复写入前内容；原本不存在则删除），并把结果如实回给调用方。
3. `ssh-guard.rollback-hardening` 保持现有内核账本链路（不改协议）。
4. 新增 `ssh-guard.environment`，补齐 D1（发现版本）/D3（配置）/D5（启停只读）/D10（升级提示）。
5. 提供真实宿主机可复现证据（脚本 + 实跑输出），全程不 reload sshd。

### 1.2 明确不做
- 不改内核 `pkg/pluginapi`，不新增 `sshd` 命令型 root_action（`sshd` 不在 `RootCommandPolicies`，声明会被 schema 校验拒绝）。
- 不实现 sshd start/stop/restart/reload（受保护 unit，ADR-0073）；`environment.control_supported=false` 并给出原因。
- 不宣称 `sshd -t` 是安全门；安全门仍是内核 `sshd.dropin.v1` allowlist。
- 不 push、不打 tag。

## 2. 设计决策

### D-1 校验位置：插件侧非 root 只读执行
`/usr/sbin/sshd -t -h <临时公钥对私钥> -f <staging 片段>`；`-T` 同理对 `/etc/ssh/sshd_config`。
本机已实证：非 root 带 `-h` 可执行；不带 `-h` 报 `no hostkeys available`。
临时主机密钥由 `/usr/bin/ssh-keygen -q -t ed25519 -N "" -f <path>` 生成，落在
`KORE_PLUGIN_DATA`（缺省 `os.TempDir()`），复用不重建。

### D-2 失败策略
| 场景 | 行为 |
| --- | --- |
| `sshd`/`ssh-keygen` 不存在 | 跳过校验，`verified=false` + `verify_note` 明示；**不阻断**写入（无法用不存在的工具证明失败） |
| `sshd -t` exit != 0 | **不写**，返回 `E_UPSTREAM`，detail 带 stderr 与修复提示 |
| 写入后 `sshd -T` exit != 0 | 自动回滚 + `E_UPSTREAM` |
| 写入后生效值与请求不符 | 自动回滚 + `E_UPSTREAM`，detail 列出期望/实际 |
| 回滚动作本身失败 | 返回 `E_UPSTREAM`，明示「已写入但复核失败且回滚失败」，绝不报成功 |

### D-3 自动回滚目标
写前若 drop-in 已存在且可读 → 记录原字节；失败时用 `file_write` 写回原字节。
写前不存在 → 用 `file_delete` 删除。
写前已存在但不可读 → 不自动删除（避免破坏原配置），返回错误并要求管理员走账本回滚。

### D-4 结果可观测
`hardeningApplyResult` 新增：`verified`、`verify_note`、`rolled_back`、`precheck`。
`environment` 只读、不触发任何写或服务控制。

### D-5 方法命名
方法键只用 `ssh-guard.environment`（内核 `methodActionPattern` 拒绝连字符键）。

## 3. 精确改动清单

| 文件 | 改动 |
| --- | --- |
| `hardening.go` | 新增可注入变量 `guardFileDelete`、`sshdValidateFragment`、`sshdEffectiveConfig`、`sshdBinaryPath`、`sshKeygenPath`、`runSSHDProbe`；新增 `sshdCheckResult`、`ensureCheckHostKey`、`validateFragmentWithSSHD`、`effectiveSSHDConfig`、`parseEffectiveSSHD`、`verifyApplied`、`rollbackWrittenDropIn`；`handleApplyHardening` 串入前校验/后复核/回滚；结果结构加 4 字段 |
| `environment.go`（新） | `handleEnvironment`、`environmentResult`、`probeSSHDVersion`、`probeServiceActive`、`probeMainConfig`；复用 `runSSHDProbe` |
| `methods.go` | dispatch 增 `case "environment"`；`businessVerb` 白名单增 `environment` |
| `info.json` | `version` 0.7.0；`method_capabilities` 增 `ssh-guard.environment: system:read`；description 补「写前 sshd -t、写后 sshd -T，失败自动回滚」 |
| `manifest.json` | `version` 0.7.0 |
| `CHANGELOG.md` | 0.7.0 条目（feat） |
| `hardening_test.go` | 新增 sshd 探针与删除通道替身；覆盖：写前拒绝、写后不一致回滚、写后成功 verified、原文件恢复、不可读不删除 |
| `environment_test.go`（新） | 覆盖 sshd 缺失/存在、服务 active/inactive、主配置可读/不可读、effective 解析 |
| `tests/real/dropin-e2e.sh`（新） | 真实宿主机可复现脚本：写 → `sshd -t` → `sshd -T` → 删除 → `sshd -t`，坏片段对照 |
| `docs/DROPIN-EVIDENCE.md`（新） | 记录实跑命令、退出码、关键输出与边界声明 |

### 3.1 `handleApplyHardening` 新流程（伪代码）
```
parse/validate params
content := renderSuggestConfig(p)
pre := validateFragmentWithSSHD(content)
if pre.Supported && pre.ExitCode != 0 -> E_UPSTREAM（不写）
before, existed, readable := snapshotDropIn()
out := call(write, name, content)
if out.ExitCode != 0 -> E_UPSTREAM
eff := effectiveSSHDConfig()
if eff.Supported {
    if eff.ExitCode != 0 || mismatch(eff, p) {
        rbErr := rollbackWrittenDropIn(before, existed, readable)
        -> 失败时 E_UPSTREAM（含回滚状态）
    }
    verified = true
}
response = {applied:true, verified, verify_note, precheck, rolled_back:false, ...}
```

## 4. 验证与证据

1. `gofmt -l .` 空输出；`GOWORK=off go vet ./...`；`GOWORK=off go test -timeout 200s ./...`。
2. 边界/故障包：`go test ./tests/...`（必要时 `-race`，按 Makefile `race` 目标）。
3. 真实机器证据：`bash tests/real/dropin-e2e.sh`（内部 sudo），记录：
   - 写入 `kore-ssh-guard-evidence.conf` → `sudo sshd -t` exit 0；
   - `sudo sshd -T | grep maxauthtries` 显示期望值；
   - 删除 → `sudo sshd -t` exit 0；
   - 坏片段（`PasswordAuthentication maybe`）→ `sshd -t` exit 255，删除后恢复 0；
   - 全程无 reload/restart。
4. 提交：仅本仓精确 `git add`；`git commit -s`；格式 `feat(ssh-guard): ...`；不 push。

## 5. 验收判据
- 三处校验路径都有单测，坏片段零写入，复核不一致必回滚且结果如实。
- `environment` 在 sshd 存在/不存在两种宿主都返回结构化结果，不 panic、不伪造 active。
- 真实证据文档含命令、退出码、输出摘要，并写明「未 reload、容器/真机边界」。
- 全部校验命令 exit 0；提交仅本仓。
