# ssh-guard drop-in 真实落盘 / 校验 / 回滚证据

> 采集时间: 2026-12-04 · 宿主: Ubuntu / OpenSSH_10.2p1 Ubuntu-2ubuntu3.8 · uid 1000（sudo -n 可用）
> 复现命令: `bash tests/real/dropin-e2e.sh`（内部 sudo；trap 清理临时 drop-in；**不 reload/restart sshd**）

## 0. 结论

| 断言 | 实测 |
| --- | --- |
| 合法片段落盘后整棵配置可解析 | `sshd -t` exit 0 |
| 片段真的生效（不是被主配置覆盖） | `sshd -T` 由 `maxauthtries 6` 变为 `maxauthtries 3` |
| 删除片段后恢复原状 | `sshd -t` exit 0，`sshd -T` 回到 `maxauthtries 6` |
| 坏片段会被 sshd 拒绝 | `PasswordAuthentication maybe` → exit 255，`unsupported option "maybe"` |
| 坏片段清理后配置恢复 | `sshd -t` exit 0 |
| sshd 运行状态 | 全程未 reload/restart |

## 1. 实跑输出（原文摘录）

```
## 0. 环境
+ /usr/sbin/sshd -V
OpenSSH_10.2p1 Ubuntu-2ubuntu3.8, OpenSSL 3.5.5 27 Jan 2026
exit=0
+ id -u
1000
exit=0

## 1. 基线：sshd -t / 生效 maxauthtries
+ sudo -n /usr/sbin/sshd -t -f /etc/ssh/sshd_config
exit=0
maxauthtries 6

## 2. 写入合法 drop-in
# kore ssh-guard evidence
MaxAuthTries 3

## 3. 写后 sshd -t（整棵配置）
exit=0

## 4. 写后 sshd -T 生效值
maxauthtries 3

## 5. 删除 drop-in 并再次校验
exit=0
maxauthtries 6

## 6. 坏片段对照：PasswordAuthentication maybe 必须失败
/etc/ssh/sshd_config.d/kore-ssh-guard-evidence.conf line 1: unsupported option "maybe".
exit=255

PASS: 合法片段 exit=0 / 坏片段 exit=255 / 删除后恢复 exit=0；未 reload sshd
```

## 2. 插件内的等价校验路径（非 root）

插件进程不提权，写前/写后校验都以非 root 执行：

- 写前：`/usr/sbin/sshd -t -h <KORE_PLUGIN_DATA/.kore-sshd-check-key> -f <staging 片段>`
- 写后：`/usr/sbin/sshd -T -h <同一密钥> -f /etc/ssh/sshd_config`
- 临时主机密钥由 `ssh-keygen -q -t ed25519 -N "" -f <path>` 生成并复用；不带 `-h` 时非 root 会报
  `no hostkeys available`，因此 `-h` 是必需项。

单测用替身覆盖三类路径（`hardening_test.go`）：
写前失败零写入、写后生效值不符自动回滚（删除新文件 / 写回原字节）、原文件不可读时拒绝破坏性删除。

## 3. 插件进程真机验证（environment，非替身）

`GOWORK=off go test -run TestEnvironmentRealHostProcess -v ./tests/boundary`（真二进制 + 真实宿主）：

```
sshd=OpenSSH_10.2p1 Ubuntu-2ubuntu3.8, OpenSSL 3.5.5 27 Jan 2026
unit=ssh state=active port=22 include=true note=""
effective=map[kbdinteractiveauthentication:no maxauthtries:6 passwordauthentication:yes
             permitrootlogin:prohibit-password port:22 pubkeyauthentication:yes]
PASS
```

覆盖：`sshd -V` 版本、`systemctl is-active ssh` 状态、`sshd -T` 生效子集与端口、主配置 Include 检测；
`control_supported=false` 且原因含 ADR-0073。无 `/usr/sbin/sshd` 的环境自动 `t.Skip`，不伪造结果。

## 4. 跨发行版取证（容器）

| 发行版 / sshd | Include 位置 | 写后 `sshd -t` | 写后生效值 | 删除后 | 坏片段 |
| --- | --- | --- | --- | --- | --- |
| Ubuntu 26.04 / OpenSSH_10.2p1 | 主配置顶部 | 0 | `maxauthtries 3` | 6 | 255 |
| Rocky Linux 9 / OpenSSH_9.9p1 | `Include /etc/ssh/sshd_config.d/*.conf`（第 15 行） | 0 | 3 | 6 | 255 |
| openSUSE Leap 15.6 / OpenSSH_9.6p1 | `/etc/ssh/sshd_config.d/*.conf` + `/usr/etc/ssh/sshd_config.d/*.conf` | 0 | 3 | 6 | 255 |

自定义「无 Include」对照（Rocky，drop-in 已存在）：

```
== no-include config: sshd -t ==
rc=0
== no-include effective ==
maxauthtries 6      # drop-in 未生效（主配置没有 Include）
== with include effective ==
maxauthtries 3
```

结论：drop-in 写盘与语法校验在三类布局都成立；但**无 Include 时 drop-in 静默不生效**，
这正是插件写后 `sshd -T` 复核并自动回滚的触发条件，不会报「加固成功」。

## 5. 边界与未覆盖

- 跨发行版取证是**容器**（无 systemd/PAM 长时验证），不是完整真机安装；SUSE 双 Include 路径只验证了 `/etc` 侧。
- 未执行 reload，因此未证明「运行中的 sshd 进程已切换配置」；只证明落盘配置可解析且 `-T` 生效值正确。
- 自动回滚在插件侧完成；内核账本回滚（`rollback-hardening`）仍由既有 root-action 链路负责，本证据未重复验证内核侧。
- `sshd -t` 只证明语法/可解析，不证明安全；安全门仍是内核 `sshd.dropin.v1` allowlist。
