# TASKS：ssh-guard drop-in 校验/回滚 + D1–D10

- [ ] T1 `hardening.go`：加入可注入 sshd 探针与删除通道，实现写前 `sshd -t`、写后 `sshd -T` 复核、失败自动回滚（恢复或删除），结果加 `verified/verify_note/rolled_back/precheck`。
- [ ] T2 `environment.go` + `methods.go` + `info.json`：新增只读 `ssh-guard.environment`（D1 版本、D3 配置/Include、D5 服务状态、D10 升级提示、control_supported=false 原因），接通 dispatch 与 method_capabilities。
- [ ] T3 单测：`hardening_test.go` 增探针替身与 5 类场景；新增 `environment_test.go`。
- [ ] T4 验证：`gofmt -l .`、`go vet ./...`、`go test ./...`，必要时 `tests/...` 与 `-race`。
- [ ] T5 真实证据：新增 `tests/real/dropin-e2e.sh` 与 `docs/DROPIN-EVIDENCE.md`，实跑并记录退出码/输出，不 reload。
- [ ] T6 版本与提交：`info.json`/`manifest.json` 0.7.0、`CHANGELOG.md`；精确 `git add` + `git commit -s`（不 push）。
