// 异常输入 / 上游故障（invalid input / malformed；内核 root-action 错误类）：
// 内核账本回滚的每种失败形态都必须 fail-closed——错误码按 outcome 精确映射、
// 文案带上内核 summary 与 hint，且响应里绝不出现 rolled_back=true。
//
// 覆盖 task-464 要求的四种内核返回：not_found / rejected_unsafe / failed（含 executed=true
// 但撤销中途失败）/ 未知 outcome，以及协议层 4xx（code+message+hint）原样透传。
// 另外证明插件不再读本地 <state>/changes.jsonl（D2 坏链路）：即便放一份损坏且指向
// /etc/passwd 的假账本，也不能影响回滚判定、不能被回显。
package fault_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// ledgerBody 拼一个内核 200 回包；executed 反映内核是否真的执行了撤销动作。
func ledgerBody(executed bool, outcome, summary, hint string) string {
	ledger := map[string]any{
		"found":       true,
		"entry_count": 1,
		"outcome":     outcome,
	}
	if summary != "" {
		ledger["summary"] = summary
	}
	if hint != "" {
		ledger["hint"] = hint
	}
	payload := map[string]any{"executed": executed, "ledger": ledger}
	raw, err := json.Marshal(payload)
	if err != nil {
		panic(err)
	}
	return string(raw)
}

// TestKernelLedgerNotFoundOutcome 内核找不到可回滚条目：E_NOTFOUND + summary，不得报成功。
func TestKernelLedgerNotFoundOutcome(t *testing.T) {
	stub := startKernelStub(t, func(kernelCall) (int, string) {
		return 200, ledgerBody(false, "not_found", "未找到本插件的 drop-in 变更记录", "确认片段是否由本插件写入")
	})
	h, _ := startPluginEnv(t, channelEnv(stub, "tok-kernel")...)

	resp := h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"tok"}`)
	err := requireError(t, resp, pluginapi.E_NOTFOUND,
		"内核账本回滚未成功（outcome=not_found）：未找到本插件的 drop-in 变更记录")
	if detail := requireDetail(t, err); detail.Hint != "确认片段是否由本插件写入" {
		t.Fatalf("detail.hint=%q，期望透传内核 hint", detail.Hint)
	}
	if detail := requireDetail(t, err); detail.RootAction != "ledger-rollback-execute" {
		t.Fatalf("detail.root_action=%q，期望 ledger-rollback-execute", detail.RootAction)
	}
	if strings.Contains(string(resp.Result), "rolled_back") {
		t.Fatalf("not_found 却返回了 rolled_back：%s", resp.Result)
	}
	shutdown(t, h)
}

// TestKernelLedgerRejectedUnsafeOutcome 内核判定条目越界（rejected_unsafe）：E_INVALID，
// 不执行、不伪造成功——这是"内核拒绝执行不受信 purge_op"的安全出口。
func TestKernelLedgerRejectedUnsafeOutcome(t *testing.T) {
	stub := startKernelStub(t, func(kernelCall) (int, string) {
		return 200, ledgerBody(false, "rejected_unsafe", "账本条目指向 sshd 配置目录之外，拒绝回滚", "该条目不受信，请联系管理员核查")
	})
	h, _ := startPluginEnv(t, channelEnv(stub, "tok-kernel")...)

	resp := h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"tok"}`)
	err := requireError(t, resp, pluginapi.E_INVALID,
		"内核账本回滚未成功（outcome=rejected_unsafe）：账本条目指向 sshd 配置目录之外，拒绝回滚")
	if detail := requireDetail(t, err); detail.Hint != "该条目不受信，请联系管理员核查" {
		t.Fatalf("detail.hint=%q，期望透传内核 hint", detail.Hint)
	}
	if strings.Contains(string(resp.Result), "rolled_back") {
		t.Fatalf("rejected_unsafe 却返回了 rolled_back：%s", resp.Result)
	}
	shutdown(t, h)
}

// TestKernelRollbackMidwayFailure 撤销动作执行到一半失败（executed=true 但 outcome=failed，
// 如 file.restore 备份被替换）：仍必须 E_UPSTREAM，不得因为 executed 就当成成功。
func TestKernelRollbackMidwayFailure(t *testing.T) {
	stub := startKernelStub(t, func(kernelCall) (int, string) {
		return 200, ledgerBody(true, "failed", "file.restore 失败：备份文件已被替换", "检查 /var/backups 下的备份后人工处理")
	})
	h, _ := startPluginEnv(t, channelEnv(stub, "tok-kernel")...)

	resp := h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"tok"}`)
	err := requireError(t, resp, pluginapi.E_UPSTREAM,
		"内核账本回滚未成功（outcome=failed）：file.restore 失败：备份文件已被替换")
	if detail := requireDetail(t, err); detail.Hint != "检查 /var/backups 下的备份后人工处理" {
		t.Fatalf("detail.hint=%q，期望透传内核 hint", detail.Hint)
	}
	// 半吊子状态必须暴露：不能返回 rolled_back / operation。
	if body := string(resp.Result); strings.Contains(body, "rolled_back") || strings.Contains(body, "ledger_purge_op") {
		t.Fatalf("撤销中途失败却返回了成功字段：%s", body)
	}
	shutdown(t, h)
}

// TestKernelLedgerUnknownOutcome 内核返回本插件不认识的 outcome：E_INTERNAL 显式拒绝，
// 不猜、不降级为成功（内核升级后的新枚举必须由代码显式支持）。
func TestKernelLedgerUnknownOutcome(t *testing.T) {
	stub := startKernelStub(t, func(kernelCall) (int, string) {
		return 200, ledgerBody(false, "exploded", "内核内部错误", "")
	})
	h, _ := startPluginEnv(t, channelEnv(stub, "tok-kernel")...)

	resp := h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"tok"}`)
	requireError(t, resp, pluginapi.E_INTERNAL,
		"内核通用账本回滚返回未知 outcome=exploded，不伪造回滚成功")
	if strings.Contains(string(resp.Result), "rolled_back") {
		t.Fatalf("未知 outcome 却返回了 rolled_back：%s", resp.Result)
	}
	shutdown(t, h)
}

// TestKernelLedgerMissingResult 内核 200 但没带具名 ledger 结果：E_INTERNAL，未执行回滚。
func TestKernelLedgerMissingResult(t *testing.T) {
	stub := startKernelStub(t, func(kernelCall) (int, string) {
		return 200, `{"executed":true}`
	})
	h, _ := startPluginEnv(t, channelEnv(stub, "tok-kernel")...)

	resp := h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"tok"}`)
	requireError(t, resp, pluginapi.E_INTERNAL,
		"内核通用账本回滚未返回具名账本结果，未执行回滚")
	if strings.Contains(string(resp.Result), "rolled_back") {
		t.Fatalf("缺具名结果却返回了 rolled_back：%s", resp.Result)
	}
	shutdown(t, h)
}

// TestKernelProtocolErrorPassthrough 内核 4xx 带 code/message/hint：错误码与文案原样透传，
// 不包装成"未知错误"、不吞掉可操作 hint（如 confirm 过期、权限不足）。
func TestKernelProtocolErrorPassthrough(t *testing.T) {
	stub := startKernelStub(t, func(kernelCall) (int, string) {
		return 409, `{"code":"E_INVALID","message":"confirm 令牌已过期或已被核销","hint":"请重新获取一次性令牌后再试"}`
	})
	h, _ := startPluginEnv(t, channelEnv(stub, "tok-kernel")...)

	resp := h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"expired-token"}`)
	err := requireError(t, resp, pluginapi.E_INVALID,
		"内核通用账本回滚被拒绝：confirm 令牌已过期或已被核销")
	if detail := requireDetail(t, err); detail.Hint != "请重新获取一次性令牌后再试" {
		t.Fatalf("detail.hint=%q，期望透传内核 hint", detail.Hint)
	}
	if strings.Contains(string(resp.Result), "rolled_back") {
		t.Fatalf("协议错误却返回了 rolled_back：%s", resp.Result)
	}
	shutdown(t, h)
}

// TestCorruptLocalLedgerNotTrusted 本地 <state>/changes.jsonl 损坏且内容恶意（半行 JSON +
// 指向 /etc/passwd 的假条目）时：插件不读、不信、不回显，回滚请求仍只走内核通道
// （无通道时稳定 E_NEED_ROOT），既不 panic 也不误回滚。
func TestCorruptLocalLedgerNotTrusted(t *testing.T) {
	stateDir := t.TempDir()
	corrupt := "{\"target\":\"/etc/passwd\",\"purge_op\":\"file.remove\"}\n" + // 半行之后的残片
		"{\"target\":\"/etc/ssh/sshd_config.d/kore-ssh-guard-hardening.conf\",\"purge_op\":"
	if err := os.WriteFile(filepath.Join(stateDir, "changes.jsonl"), []byte(corrupt), 0o600); err != nil {
		t.Fatalf("写损坏账本夹具失败: %v", err)
	}

	h, stderr := startPluginEnv(t,
		"KORE_STATE_DIR="+stateDir,
		"KORE_PLUGIN_DATA="+t.TempDir(),
	)

	// 无 root 通道：回滚仍按协议 fail-closed（而不是去读本地账本"推断"回滚结果）。
	err := requireError(t, h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"tok"}`),
		pluginapi.E_NEED_ROOT, "此操作需要内核受控文件通道", "未改动任何文件")
	if detail := requireDetail(t, err); detail.RootAction != "ledger-rollback-execute" {
		t.Fatalf("detail.root_action=%q，期望 ledger-rollback-execute", detail.RootAction)
	}
	// 损坏账本里的恶意路径不得出现在任何响应/日志里。
	resp := h.call(t, "ssh-guard.status", "")
	if strings.Contains(string(resp.Result), "/etc/passwd") {
		t.Fatalf("响应回显了本地账本里的路径：%s", resp.Result)
	}
	if logs := stderr.String(); strings.Contains(logs, "/etc/passwd") || strings.Contains(logs, "panic") {
		t.Fatalf("stderr 泄露本地账本内容或发生 panic：%s", logs)
	}
	shutdown(t, h)
}
