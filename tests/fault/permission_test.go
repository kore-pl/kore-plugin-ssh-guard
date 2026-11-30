// 权限（permission / unauthorized / need_root）类故障注入：
// 插件按 ADR-0018 永不提权——提权通道三要素缺失时必须 E_NEED_ROOT + 可操作 hint，
// 不可逆动作缺一次性令牌时必须 E_UNAUTHORIZED；通道侧拒绝（HTTP 403）时不得
// 改写成成功，也不得把令牌写进日志。
//
// 断言口径：错误码精确相等 + 文案/Detail 关键片段 + 失败响应不带 result。
package fault_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestPermissionNoChannel 通道三要素缺失：所有需要 root 的动作都必须 E_NEED_ROOT/E_UNAUTHORIZED。
func TestPermissionNoChannel(t *testing.T) {
	h, _ := startPluginEnv(t)

	// 受控写：没有通道 → E_NEED_ROOT，且明确告知"未改动任何文件"。
	apply := h.call(t, "ssh-guard.apply-hardening", `{"port":2222}`)
	applyErr := requireError(t, apply, pluginapi.E_NEED_ROOT, "此操作需要内核受控文件通道", "未改动任何文件")
	applyDetail := requireDetail(t, applyErr)
	if applyDetail.RootAction != "sshd-dropin-write" {
		t.Fatalf("apply detail.root_action=%q，期望 sshd-dropin-write", applyDetail.RootAction)
	}
	if !strings.Contains(applyDetail.Hint, "插件进程自身永不提权") {
		t.Fatalf("apply hint 未说明不提权口径：%q", applyDetail.Hint)
	}

	// 回滚缺一次性令牌：E_UNAUTHORIZED，hint 必须给出取令牌的端点（可操作）。
	rollbackNoConfirm := h.call(t, "ssh-guard.rollback-hardening", `{}`)
	rollbackErr := requireError(t, rollbackNoConfirm, pluginapi.E_UNAUTHORIZED,
		"回滚是不可逆动作（ledger-rollback-execute）", "缺少 confirm 一次性令牌，未执行")
	rollbackDetail := requireDetail(t, rollbackErr)
	if !strings.Contains(rollbackDetail.Hint, "/confirm-token") {
		t.Fatalf("回滚 hint 未给出取令牌端点：%q", rollbackDetail.Hint)
	}
	if rollbackDetail.RootAction != "ledger-rollback-execute" {
		t.Fatalf("回滚 detail.root_action=%q，期望 ledger-rollback-execute", rollbackDetail.RootAction)
	}

	// 带令牌但通道不存在：仍必须 E_NEED_ROOT（不允许"假装执行"）。
	rollbackNoChannel := h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"tok-from-kernel"}`)
	rollbackChannelErr := requireError(t, rollbackNoChannel, pluginapi.E_NEED_ROOT, "此操作需要内核受控文件通道")
	if detail := requireDetail(t, rollbackChannelErr); detail.RootAction != "ledger-rollback-execute" {
		t.Fatalf("回滚通道缺失 detail.root_action=%q", detail.RootAction)
	}

	// 封禁/解封：E_NEED_ROOT，文案点名具体动作（fail2ban-banip / fail2ban-unbanip）。
	banAdd := h.call(t, "ssh-guard.ban.add", `{"ip":"203.0.113.7","confirm":"tok"}`)
	banAddErr := requireError(t, banAdd, pluginapi.E_NEED_ROOT, "ban.add 需要宿主 root 权限", "未执行任何命令")
	if detail := requireDetail(t, banAddErr); detail.RootAction != "fail2ban-banip" {
		t.Fatalf("ban.add detail.root_action=%q，期望 fail2ban-banip", detail.RootAction)
	}
	banRemove := h.call(t, "ssh-guard.ban.remove", `{"ip":"203.0.113.7"}`)
	banRemoveErr := requireError(t, banRemove, pluginapi.E_NEED_ROOT, "ban.remove 需要宿主 root 权限")
	if detail := requireDetail(t, banRemoveErr); detail.RootAction != "fail2ban-unbanip" {
		t.Fatalf("ban.remove detail.root_action=%q，期望 fail2ban-unbanip", detail.RootAction)
	}

	// 失败后插件仍存活（权限拒绝不是崩溃路径）。
	shutdown(t, h)
}

// TestPermissionKernelDenies 通道存在但内核拒绝（HTTP 403 E_UNAUTHORIZED）：
// 账本回滚必须原样透传 E_UNAUTHORIZED + 内核 hint；受控写必须 fail-closed（无 result），
// 且令牌不得出现在 stderr。
func TestPermissionKernelDenies(t *testing.T) {
	const token = "kore-plugin-token-perm-test"
	stub := startKernelStub(t, func(kernelCall) (int, string) {
		body, _ := json.Marshal(map[string]string{
			"code":    pluginapi.E_UNAUTHORIZED,
			"message": "当前插件未获 system:admin，拒绝执行 root 动作",
			"hint":    "请由管理员在插件详情页授予 system:admin 后重试",
		})
		return 403, string(body)
	})
	h, stderr := startPluginEnv(t, channelEnv(stub, token)...)

	// 账本回滚：协议错误码与 hint 原样透传（ledgerChannelError 白名单）。
	rollback := h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"tok"}`)
	rollbackErr := requireError(t, rollback, pluginapi.E_UNAUTHORIZED, "内核通用账本回滚被拒绝：")
	rollbackDetail := requireDetail(t, rollbackErr)
	if rollbackDetail.Hint != "请由管理员在插件详情页授予 system:admin 后重试" {
		t.Fatalf("回滚 detail.hint=%q，期望透传内核 hint", rollbackDetail.Hint)
	}

	// 受控写：内核拒绝时必须报错且不带 applied 结果（绝不在 UI 上说"已加固"）。
	apply := h.call(t, "ssh-guard.apply-hardening", `{"disable_password_auth":true}`)
	applyErr := requireError(t, apply, pluginapi.E_INTERNAL, "内核受控文件通道调用失败：", pluginapi.E_UNAUTHORIZED)
	if strings.Contains(string(apply.Result), "applied") {
		t.Fatalf("受控写被拒却返回了 applied 结果：%s", apply.Result)
	}
	requireDetail(t, applyErr)

	// 桩确实被调用过两次，且带着 bearer 身份（通道契约未被绕过）。
	calls := stub.recorded()
	if len(calls) != 2 {
		t.Fatalf("内核桩收到 %d 次请求，期望 2 次", len(calls))
	}
	for _, call := range calls {
		if call.Path != "/api/v1/plugins/ssh-guard/root-action" {
			t.Fatalf("桩路径=%q，期望 /api/v1/plugins/ssh-guard/root-action", call.Path)
		}
		if call.Auth != "Bearer "+token {
			t.Fatalf("桩 Authorization=%q，期望 Bearer <token>", call.Auth)
		}
	}

	shutdown(t, h)
	if out := stderr.String(); strings.Contains(out, token) {
		t.Fatalf("stderr 泄露插件令牌：%s", out)
	}
}

// TestPermissionConfirmTokenNeverEchoed 断言一次性令牌不会被插件回显进错误文案/结果。
func TestPermissionConfirmTokenNeverEchoed(t *testing.T) {
	const token = "confirm-token-should-not-leak"
	stub := startKernelStub(t, func(kernelCall) (int, string) {
		body, _ := json.Marshal(map[string]string{
			"code":    pluginapi.E_INVALID,
			"message": "confirm 令牌已过期或已被核销",
			"hint":    "重新申请一次性令牌",
		})
		return 400, string(body)
	})
	h, _ := startPluginEnv(t, channelEnv(stub, "kore-token-x")...)

	resp := h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"`+token+`"}`)
	requireError(t, resp, pluginapi.E_INVALID, "内核通用账本回滚被拒绝：confirm 令牌已过期或已被核销")
	combined, err := json.Marshal(resp)
	if err != nil {
		t.Fatalf("序列化响应失败: %v", err)
	}
	if bytes.Contains(combined, []byte(token)) {
		t.Fatalf("响应回显了一次性令牌：%s", combined)
	}
	shutdown(t, h)
}
