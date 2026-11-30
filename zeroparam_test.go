package main

import (
	"encoding/json"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestConfigSetZeroParamWriteIsNotInvalid 是 G-33 判据 A1（写操作零参数不得返回
// E_INVALID）的 in-process 回归证明。
//
// 为什么选 ssh-guard.config.set：
//   - info.json 的 method_capabilities 把它声明为 system:admin 写方法
//     （banwrite_test.go 的 expectedMethodCapabilities 也锁为写），实现在 handleConfigSet：
//     校验后改写进程内 cfg.guard，再经 handleConfigGet 实时回读；
//   - configSetParams 的 4 个字段全是指针（可选），空对象 {} 是它契约上最诚实的最小入参：
//     「没有任何配置项要改」的幂等空补丁，不需要替用户猜任何目标。
//
// 为什么不拿 ban.add / ban.remove 做零参数断言：它们的 ip 是不可约的必填字段，
// {} 会（且应当）返回 E_INVALID「ip 不是合法 IP 地址」；ban.add 还额外需要一次性
// confirm 令牌。强行让它们零参数成功等于替用户猜一个封禁目标，属 UX 事故
// （与 terminal / logs / firewall 同类 A1 卡的裁决一致）。
//
// 全程 in-process + fake 级替身：直接调与 serve 同一入口的 dispatch()；
// cfg = testConfig() 是纯内存配置（不读环境变量、不读配置文件），再预置一组非缺省值。
// 不碰真实 sshd_config / auth.log / /etc、不调用提权通道、不联网、不需要 root（G-29）。
//
// 执行面命中证明：返回的配置逐字段等于预置的非缺省值——只有 handleConfigSet 真的跑到
// handleConfigGet 并读取了进程内 cfg，才可能带回这些值；若被参数校验挡回则会是 E_INVALID。
// Persisted=false 如实说明这是 lazy 生命周期的进程内生效、不落盘。
//
// A1 允许 success / E_NEED_ROOT / E_UNAVAILABLE / E_CONFIRM_REQUIRED；
// 本用例零参数写的真实契约是幂等成功，任何 E_INVALID 都是回归。
func TestConfigSetZeroParamWriteIsNotInvalid(t *testing.T) {
	// fake 级替身状态：仅存在于本测试进程的内存里；LogPath 是从不打开的合成路径。
	fakeGuard := guardConfig{
		LogPath:             "/fake/ssh-guard/zeroparam-auth.log",
		LogSource:           "journal",
		SuspiciousThreshold: 4242, // 非缺省值：证明回读的是本进程 cfg，而非静态默认值
		RawTailLimit:        77,
	}

	// 两种「零参数」形态都不传任何字段：空对象 {} 与完全缺省（nil raw params）。
	paramForms := []struct {
		name   string
		params json.RawMessage
	}{
		{"empty-object", json.RawMessage(`{}`)},
		{"absent-params", nil},
	}

	for _, method := range []string{"ssh-guard.config.set", "config.set"} {
		for _, form := range paramForms {
			t.Run(method+"/"+form.name, func(t *testing.T) {
				cfg := testConfig()
				cfg.guard = fakeGuard

				req := &pluginapi.Request{
					Type: pluginapi.TypeRequest, ID: "zp-config-set", ReqID: "zp-config-set",
					Method: method, Params: form.params,
				}
				resp, shutdown := dispatch(req, &cfg, testLogger())
				if shutdown {
					t.Fatal("零参数写操作不应触发 kore.shutdown")
				}
				if resp == nil {
					t.Fatal("dispatch 返回 nil 响应")
				}
				if resp.Error != nil {
					if resp.Error.Code == pluginapi.E_INVALID {
						t.Fatalf("零参数写返回 E_INVALID（违反 G-33 A1）: %s", resp.Error.Message)
					}
					switch resp.Error.Code {
					case pluginapi.E_NEED_ROOT, "E_UNAVAILABLE", "E_CONFIRM_REQUIRED":
						t.Logf("零参数写返回允许的环境性错误 code=%s message=%s", resp.Error.Code, resp.Error.Message)
						return
					default:
						t.Fatalf("零参数写返回不允许的错误: code=%s message=%s", resp.Error.Code, resp.Error.Message)
					}
				}

				var result configResult
				if err := json.Unmarshal(resp.Result, &result); err != nil {
					t.Fatalf("解析零参数写结果失败: %v (%s)", err, resp.Result)
				}
				// 执行面命中：逐字段等于预置的非缺省值（不是参数校验挡回后的假成功）。
				if result.LogPath != fakeGuard.LogPath || result.LogSource != fakeGuard.LogSource ||
					result.SuspiciousThreshold != fakeGuard.SuspiciousThreshold || result.RawTailLimit != fakeGuard.RawTailLimit {
					t.Fatalf("零参数写未走到 handleConfigSet→handleConfigGet 实时回读: result=%+v want=%+v", result, fakeGuard)
				}
				if result.Persisted {
					t.Fatalf("lazy 生命周期的配置写只进程内生效，不应报落盘: %+v", result)
				}
				if result.Note == "" {
					t.Fatalf("应如实说明进程内生效口径: %+v", result)
				}

				// 进程内 fake 状态未被空补丁改动：证明 {} 是幂等空补丁，没有偷偷写入别的值。
				if cfg.guard != fakeGuard {
					t.Fatalf("空补丁改了进程内配置: got=%+v want=%+v", cfg.guard, fakeGuard)
				}
			})
		}
	}
}
