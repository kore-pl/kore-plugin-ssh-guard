// 资源耗尽（耗尽 / exhaust / ENOSPC / 磁盘满 / disk full）类故障注入：
// 宿主磁盘写不动时，插件必须 fail-closed——受控写报错、账本回滚报错、
// 白名单落盘失败如实降级（本次运行内生效 + 原因），任何一个环节都不许伪造成功。
//
// 注入点在**内核 root-action 通道边界**：用 UDS HTTP 桩回 507 + E_UPSTREAM（ENOSPC），
// 或回 200 + outcome=failed，真机语义与内核返回一致的错误形状。
package fault_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// enospcBody 是内核在磁盘写不动时的典型错误体（code + message + hint）。
const enospcBody = `{"code":"E_UPSTREAM","message":"受控写失败：No space left on device","hint":"释放磁盘空间后重试"}`

// TestDiskFullControlledWriteFailure 受控写遇到 ENOSPC：E_INTERNAL + 明确报错，绝不 applied=true。
func TestDiskFullControlledWriteFailure(t *testing.T) {
	stub := startKernelStub(t, func(kernelCall) (int, string) { return 507, enospcBody })
	h, _ := startPluginEnv(t, channelEnv(stub, "tok-disk")...)

	resp := h.call(t, "ssh-guard.apply-hardening", `{"disable_password_auth":true,"port":2222}`)
	err := requireError(t, resp, pluginapi.E_INTERNAL,
		"内核受控文件通道调用失败：",
		pluginapi.E_UPSTREAM+": 受控写失败：No space left on device")
	if strings.Contains(string(resp.Result), "applied") {
		t.Fatalf("磁盘满却返回了 applied 结果：%s", resp.Result)
	}
	requireDetail(t, err)

	// 通道请求必须仍然按契约发出：单层文件名 + 与 suggest 同源的正文。
	calls := stub.recorded()
	if len(calls) != 1 {
		t.Fatalf("内核桩收到 %d 次请求，期望 1 次", len(calls))
	}
	if got, _ := calls[0].Body["action_id"].(string); got != "sshd-dropin-write" {
		t.Fatalf("action_id=%q，期望 sshd-dropin-write", got)
	}
	args, _ := calls[0].Body["args"].([]any)
	if len(args) != 1 || args[0] != "kore-ssh-guard-hardening.conf" {
		t.Fatalf("args=%v，期望 [kore-ssh-guard-hardening.conf]", calls[0].Body["args"])
	}
	content, _ := calls[0].Body["content"].(string)
	if !strings.Contains(content, "PasswordAuthentication no") || !strings.Contains(content, "Port 2222") {
		t.Fatalf("受控写正文缺少加固片段：%q", content)
	}
	shutdown(t, h)
}

// TestDiskFullLedgerChannelFailure 账本回滚通道报 ENOSPC：错误码与内核 hint 原样透传。
func TestDiskFullLedgerChannelFailure(t *testing.T) {
	stub := startKernelStub(t, func(kernelCall) (int, string) { return 507, enospcBody })
	h, _ := startPluginEnv(t, channelEnv(stub, "tok-disk")...)

	resp := h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"tok"}`)
	err := requireError(t, resp, pluginapi.E_UPSTREAM, "内核通用账本回滚被拒绝：")
	if detail := requireDetail(t, err); detail.Hint != "释放磁盘空间后重试" {
		t.Fatalf("detail.hint=%q，期望透传内核 hint", detail.Hint)
	}
	if detail := requireDetail(t, err); detail.RootAction != "ledger-rollback-execute" {
		t.Fatalf("detail.root_action=%q，期望 ledger-rollback-execute", detail.RootAction)
	}
	shutdown(t, h)
}

// TestDiskFullLedgerOutcomeFailed 内核账本回滚判定 failed（磁盘满导致撤销未执行）：
// 必须 E_UPSTREAM + 内核 summary，且**不返回** rolled_back=true。
func TestDiskFullLedgerOutcomeFailed(t *testing.T) {
	stub := startKernelStub(t, func(kernelCall) (int, string) {
		return 200, `{"executed":false,"ledger":{"found":true,"entry_count":1,"summary":"磁盘空间不足，回滚未执行","outcome":"failed","hint":"释放磁盘空间后重试"}}`
	})
	h, _ := startPluginEnv(t, channelEnv(stub, "tok-disk")...)

	resp := h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"tok"}`)
	err := requireError(t, resp, pluginapi.E_UPSTREAM,
		"内核账本回滚未成功（outcome=failed）：磁盘空间不足，回滚未执行")
	if detail := requireDetail(t, err); detail.Hint != "释放磁盘空间后重试" {
		t.Fatalf("detail.hint=%q，期望透传内核 hint", detail.Hint)
	}
	if strings.Contains(string(resp.Result), "rolled_back") {
		t.Fatalf("回滚失败却返回了 rolled_back 结果：%s", resp.Result)
	}
	shutdown(t, h)
}

// TestDiskFullWhitelistPersistDegraded 白名单落盘通道不可写（磁盘满 / 只读盘的等价故障）：
// 内存里照样生效，但结果必须带 note 说明"仅在本次运行内生效 + 原因"，不假装已持久化。
func TestDiskFullWhitelistPersistDegraded(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.Chmod(dataDir, 0o500); err != nil {
		t.Fatalf("压制数据目录写权限失败: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dataDir, 0o700) })

	logPath := filepath.Join(t.TempDir(), "auth.log")
	fixture := "Nov 30 10:00:00 host sshd[1]: Failed password for root from 198.51.100.9 port 50000 ssh2\n"
	if err := os.WriteFile(logPath, []byte(fixture), 0o600); err != nil {
		t.Fatalf("写日志夹具失败: %v", err)
	}

	h, _ := startPluginEnv(t,
		"KORE_PLUGIN_DATA="+dataDir,
		"KORE_SSHGUARD_LOG_SOURCE=auth",
		"KORE_SSHGUARD_LOG_PATH="+logPath,
	)

	var added struct {
		IP        string `json:"ip"`
		Added     bool   `json:"added"`
		Note      string `json:"note"`
		Whitelist struct {
			Count     int  `json:"count"`
			Persisted bool `json:"persisted"`
		} `json:"whitelist"`
	}
	if err := json.Unmarshal(requireOK(t, h.call(t, "ssh-guard.whitelist.add", `{"ip":"203.0.113.9","note":"磁盘故障注入"}`)), &added); err != nil {
		t.Fatalf("白名单加入结果解析失败: %v", err)
	}
	if !added.Added {
		t.Fatalf("白名单未加入：%+v", added)
	}
	if added.IP != "203.0.113.9" {
		t.Fatalf("白名单 IP=%q，期望归一化后的 203.0.113.9", added.IP)
	}
	for _, want := range []string{"保存到磁盘失败", "本次运行内生效", "插件重启后会丢失", "请检查插件数据目录权限"} {
		if !strings.Contains(added.Note, want) {
			t.Fatalf("降级 note=%q，期望包含 %q", added.Note, want)
		}
	}
	if added.Whitelist.Count != 1 {
		t.Fatalf("白名单条数=%d，期望 1（内存已生效）", added.Whitelist.Count)
	}
	// 落盘失败不得被谎报成"已持久化"：目录不可写时磁盘上不应出现白名单文件。
	if _, err := os.Stat(filepath.Join(dataDir, "whitelist.json")); err == nil {
		t.Fatal("数据目录不可写却写成了 whitelist.json")
	}

	var removed struct {
		Removed bool `json:"removed"`
	}
	if err := json.Unmarshal(requireOK(t, h.call(t, "ssh-guard.whitelist.remove", `{"ip":"203.0.113.9"}`)), &removed); err != nil {
		t.Fatalf("白名单移除结果解析失败: %v", err)
	}
	if !removed.Removed {
		t.Fatalf("白名单移除失败：%+v", removed)
	}
	shutdown(t, h)
}
