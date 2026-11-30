// 边界用例：异常输入 / 非法输入 / 非法参数（invalid input / malformed / invalid-arg）。
//
// 协议边界要求"坏请求必须被拒且不拖垮会话"：每一条非法输入都要拿到具体错误码 +
// 可读中文文案，并且在被拒之后会话仍然健康（ping 仍 ready、shutdown 仍能优雅退出）。
// 这里不校验 linux 主机行为，只校验插件对边界的响应形状。
package boundary

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// statusResult 只取健康探测关心的字段。
type statusResult struct {
	Status string `json:"status"`
}

// TestBoundaryMalformedParamsFailClosed 逐条注入非法参数，断言错误码 + 文案 + 会话存活。
func TestBoundaryMalformedParamsFailClosed(t *testing.T) {
	h := startPlugin(t)

	cases := []struct {
		name     string
		method   string
		params   string
		code     string
		contains []string
	}{
		{"加固参数是数组（非法类型）", "ssh-guard.apply-hardening", `[]`, pluginapi.E_INVALID,
			[]string{"params 必须是 JSON 对象"}},
		{"回滚参数是字符串（非法类型）", "ssh-guard.rollback-hardening", `"x"`, pluginapi.E_INVALID,
			[]string{"params 必须是 JSON 对象"}},
		{"状态参数是字符串（非法类型）", "ssh-guard.status", `"not-an-object"`, pluginapi.E_INVALID,
			[]string{"params 必须是 JSON 对象"}},
		{"日志源非法值", "ssh-guard.config.set", `{"log_source":"syslog"}`, pluginapi.E_INVALID,
			[]string{"log_source 只支持 auto/auth/journal"}},
		{"原始行上限越界", "ssh-guard.config.set", `{"raw_tail_limit":501}`, pluginapi.E_INVALID,
			[]string{"raw_tail_limit 必须在 0..500"}},
		{"封禁清单 limit 显式 0", "ssh-guard.ban.list", `{"limit":0}`, pluginapi.E_INVALID,
			[]string{"limit 必须在 1..100"}},
		{"白名单收网段（非法参数）", "ssh-guard.whitelist.add", `{"ip":"10.0.0.0/8"}`, pluginapi.E_INVALID,
			[]string{"ip 不是合法 IP 地址", "白名单不接受网段"}},
		{"未知方法", "ssh-guard.no-such-method", `{}`, pluginapi.E_NOTFOUND,
			[]string{"未知方法："}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			requireError(t, h.call(t, tc.method, tc.params), tc.code, tc.contains...)
		})
	}

	// 一串非法输入之后，会话必须仍然健康：协议要求"拒绝 + 不崩"。
	var status statusResult
	if err := json.Unmarshal(requireOK(t, h.call(t, "kore.ping", "")), &status); err != nil {
		t.Fatalf("ping 结果解析失败: %v", err)
	}
	if status.Status != "ready" {
		t.Fatalf("非法输入之后 ping status=%q，期望 ready", status.Status)
	}
	if stderr := h.stderr.String(); strings.Contains(stderr, "panic") {
		t.Fatalf("非法输入触发了 panic：%s", stderr)
	}
	h.shutdown(t)
}
