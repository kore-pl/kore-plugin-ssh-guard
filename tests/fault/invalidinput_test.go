// 异常输入（invalid input / malformed / 非法参数）类故障注入：
// 参数形态错误、越界数值、注入式字符串、超长配置文本、未知方法——全部必须
// fail-closed 返回**具体协议错误码 + 可读文案**，既不得静默成功，也不得让插件进程崩掉。
//
// 断言口径：错误码精确相等 + 文案包含关键片段（人话，不是"应该不报错"式弱断言）。
package fault_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestInvalidParamsFailClosed 逐条注入畸形参数，断言错误码与可读文案。
func TestInvalidParamsFailClosed(t *testing.T) {
	h, _ := startPluginEnv(t)
	oversizedConfig, err := json.Marshal(map[string]string{"sshd_config": strings.Repeat("A", 64<<10+1)})
	if err != nil {
		t.Fatalf("构造超长配置失败: %v", err)
	}

	cases := []struct {
		name    string
		method  string
		params  string
		wantErr string
		wantMsg []string
	}{
		{"加固参数是数组而非对象", "ssh-guard.apply-hardening", `[1,2,3]`, pluginapi.E_INVALID, []string{"params 必须是 JSON 对象"}},
		{"端口越界 65536", "ssh-guard.apply-hardening", `{"port":65536}`, pluginapi.E_INVALID, []string{"port 必须在 1–65535 之间（0 表示不改端口）"}},
		{"认证次数越界 101", "ssh-guard.apply-hardening", `{"max_auth_tries":101}`, pluginapi.E_INVALID, []string{"max_auth_tries 必须在 1–100 之间（0 表示不改）"}},
		{"空加固建议被拒", "ssh-guard.apply-hardening", `{}`, pluginapi.E_INVALID, []string{"请至少指定一个加固项", "拒绝写入空建议"}},
		{"回滚参数是字符串", "ssh-guard.rollback-hardening", `"confirm=tok"`, pluginapi.E_INVALID, []string{"params 必须是 JSON 对象"}},
		{"白名单收网段", "ssh-guard.whitelist.add", `{"ip":"10.0.0.0/8"}`, pluginapi.E_INVALID, []string{"ip 不是合法 IP 地址", "白名单不接受网段"}},
		{"封禁参数注入分号", "ssh-guard.ban.add", `{"ip":"1.2.3.4; reboot"}`, pluginapi.E_INVALID, []string{"ip 不是合法 IP 地址"}},
		{"审计文本超 64 KiB", "ssh-guard.status", string(oversizedConfig), pluginapi.E_INVALID, []string{"sshd_config 超过 64 KiB 上限"}},
		{"日志路径非绝对", "ssh-guard.config.set", `{"log_path":"var/log/auth.log"}`, pluginapi.E_INVALID, []string{"log_path 必须是绝对路径"}},
		{"日志源非法值", "ssh-guard.config.set", `{"log_source":"syslog"}`, pluginapi.E_INVALID, []string{"log_source 只支持 auto/auth/journal"}},
		{"可疑阈值越界", "ssh-guard.config.set", `{"suspicious_threshold":10001}`, pluginapi.E_INVALID, []string{"suspicious_threshold 必须在 1..10000"}},
		{"原始行上限越界", "ssh-guard.config.set", `{"raw_tail_limit":501}`, pluginapi.E_INVALID, []string{"raw_tail_limit 必须在 0..500"}},
		{"封禁时长越界", "ssh-guard.config.set", `{"bantime_s":31536001}`, pluginapi.E_INVALID, []string{"bantime_s 必须在 0..31536000"}},
		{"封禁清单 limit 显式 0", "ssh-guard.ban.list", `{"limit":0}`, pluginapi.E_INVALID, []string{"limit 必须在 1..100"}},
		{"未知方法", "ssh-guard.definitely-unknown", `{}`, pluginapi.E_NOTFOUND, []string{"未知方法：ssh-guard.definitely-unknown"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := h.call(t, tc.method, tc.params)
			requireError(t, resp, tc.wantErr, tc.wantMsg...)
		})
	}

	// 关键断言：连续 15 条畸形输入之后插件仍存活且状态正常（没有 panic、没有半死）。
	ping := h.call(t, "kore.ping", "")
	result := requireOK(t, ping)
	var status struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(result, &status); err != nil {
		t.Fatalf("ping 结果解析失败: %v（原文 %s）", err, result)
	}
	if status.Status != "ready" {
		t.Fatalf("畸形输入后状态=%q，期望 ready", status.Status)
	}
	shutdown(t, h)
}
