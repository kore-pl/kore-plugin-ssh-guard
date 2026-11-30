// 边界用例：权限（权限不足 / unauthorized / 只读操作 / 需要 root 的路径）。
//
// 插件进程自身永不提权：写宿主文件必须走内核 root-action 通道。没有通道时，
// 全部写操作必须 fail-closed 返回 E_NEED_ROOT（并给出可操作 hint），而只读操作照常可用；
// 同时校验边界处不泄露插件令牌（错误体、stderr 都不得出现 token 原文）。
package boundary

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// tokenBoundary 是注入给插件进程的假令牌，用来断言"边界不回显凭据"。
const tokenBoundary = "boundary-secret-token-should-never-leak"

// TestBoundaryPermissionDenied 无 root 通道时的写操作必须 E_NEED_ROOT；
// 只读操作（status/ban.list）不受影响，凭据不回显。
func TestBoundaryPermissionDenied(t *testing.T) {
	h := startPlugin(t, "KORE_PLUGIN_TOKEN="+tokenBoundary)

	// 只读路径（read-only）：没有 root 权限也应照常返回。
	requireOK(t, h.call(t, "ssh-guard.status", ""))
	requireOK(t, h.call(t, "ssh-guard.ban.list", ""))
	requireOK(t, h.call(t, "ssh-guard.attempts", ""))
	requireOK(t, h.call(t, "ssh-guard.config.get", ""))

	// 写路径（需要 root）：通道未注入 → E_NEED_ROOT + 明确"未改动任何文件"。
	detail := requireError(t, h.call(t, "ssh-guard.apply-hardening", `{"disable_password_auth":true}`),
		pluginapi.E_NEED_ROOT,
		"此操作需要内核受控文件通道", "未改动任何文件")
	if detail.RootAction != "sshd-dropin-write" {
		t.Fatalf("apply detail.root_action=%q，期望 sshd-dropin-write", detail.RootAction)
	}
	if !strings.Contains(detail.Hint, "root") {
		t.Fatalf("apply detail.hint=%q，期望指引 root 启动内核", detail.Hint)
	}

	// 回滚：缺 confirm 一次性令牌 → E_UNAUTHORIZED；带上令牌后 → E_NEED_ROOT。
	detail = requireError(t, h.call(t, "ssh-guard.rollback-hardening", `{}`),
		pluginapi.E_UNAUTHORIZED, "回滚是不可逆动作", "缺少 confirm 一次性令牌")
	if !strings.Contains(detail.Hint, "/confirm-token") {
		t.Fatalf("回滚 detail.hint=%q，期望指向 confirm-token 端点", detail.Hint)
	}
	detail = requireError(t, h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"tok"}`),
		pluginapi.E_NEED_ROOT, "未改动任何文件")
	if detail.RootAction != "ledger-rollback-execute" {
		t.Fatalf("回滚 detail.root_action=%q，期望 ledger-rollback-execute", detail.RootAction)
	}

	// 封禁/解封同样需要宿主 root：不得在插件侧直接跑 fail2ban。
	detail = requireError(t, h.call(t, "ssh-guard.ban.add", `{"ip":"198.51.100.7","confirm":"tok"}`),
		pluginapi.E_NEED_ROOT, "ban.add 需要宿主 root 权限", "未执行任何命令")
	if detail.RootAction != "fail2ban-banip" {
		t.Fatalf("ban.add detail.root_action=%q，期望 fail2ban-banip", detail.RootAction)
	}
	detail = requireError(t, h.call(t, "ssh-guard.ban.remove", `{"ip":"198.51.100.7","confirm":"tok"}`),
		pluginapi.E_NEED_ROOT, "ban.remove 需要宿主 root 权限")
	if detail.RootAction != "fail2ban-unbanip" {
		t.Fatalf("ban.remove detail.root_action=%q，期望 fail2ban-unbanip", detail.RootAction)
	}

	// 凭据边界：令牌只在 hello 帧里出现，错误文案与 stderr 都不得回显。
	if stderr := h.stderr.String(); strings.Contains(stderr, tokenBoundary) {
		t.Fatalf("stderr 泄露了插件令牌：%s", stderr)
	}
	if resp := h.call(t, "ssh-guard.status", ""); strings.Contains(string(resp.Result), tokenBoundary) {
		t.Fatalf("响应结果泄露了插件令牌：%s", resp.Result)
	}

	h.shutdown(t)
}

// TestBoundaryReadOnlySurface 只读面在无 root 时保持完整可用（权限分层：读不收窄）。
func TestBoundaryReadOnlySurface(t *testing.T) {
	h := startPlugin(t)
	var result struct {
		Whitelist struct {
			Count int `json:"count"`
		} `json:"whitelist"`
	}
	if err := json.Unmarshal(requireOK(t, h.call(t, "ssh-guard.whitelist", "")), &result); err != nil {
		t.Fatalf("whitelist 结果解析失败: %v", err)
	}
	if result.Whitelist.Count != 0 {
		t.Fatalf("空数据目录下白名单条数=%d，期望 0", result.Whitelist.Count)
	}
	h.shutdown(t)
}
