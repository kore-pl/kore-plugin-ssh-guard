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

## 3. 边界与未覆盖

- 本证据是**单机真机**（非跨发行版矩阵）；RHEL/SUSE/自定义 sshd 布局未逐个取证。
- 未执行 reload，因此未证明「运行中的 sshd 进程已切换配置」；只证明落盘配置可解析且 `-T` 生效值正确。
- 自动回滚在插件侧完成；内核账本回滚（`rollback-hardening`）仍由既有 root-action 链路负责，本证据未重复验证内核侧。
- `sshd -t` 只证明语法/可解析，不证明安全；安全门仍是内核 `sshd.dropin.v1` allowlist。
