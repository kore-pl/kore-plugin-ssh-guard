// 边界用例：并发（多实例并发 / 同会话并发请求的 req_id 配对）。
//
// 并发证据：t.Parallel 子测试各起独立插件进程；同会话用例用 go func + sync.WaitGroup
// 并发发请求，按 req_id 一一配对，验证进程内外都不出现串包或竞态（本文件在 -race 下必须干净）。
package boundary

import (
	"encoding/json"
	"fmt"
	"sync"
	"testing"
)

// TestBoundaryConcurrentInstances 8 个插件实例并行启动、探测、优雅退出，互不干扰。
func TestBoundaryConcurrentInstances(t *testing.T) {
	for i := 0; i < 8; i++ {
		i := i
		t.Run(fmt.Sprintf("instance-%02d", i), func(t *testing.T) {
			t.Parallel()
			h := startPlugin(t)
			var status statusResult
			if err := json.Unmarshal(requireOK(t, h.call(t, "kore.ping", "")), &status); err != nil {
				t.Fatalf("ping 结果解析失败: %v", err)
			}
			if status.Status != "ready" {
				t.Fatalf("ping status=%q，期望 ready", status.Status)
			}
			h.shutdown(t)
		})
	}
}

// TestBoundaryConcurrentCallsSameSession 同一会话上并发 8×12 次请求：
// 每次响应的 req_id 必须与自己的请求配对，且全部成功（服务循环串行、客户端配对严格）。
func TestBoundaryConcurrentCallsSameSession(t *testing.T) {
	h := startPlugin(t)

	const workers, perWorker = 8, 12
	var wg sync.WaitGroup
	errs := make(chan error, workers*perWorker)
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(worker int) {
			defer wg.Done()
			for n := 0; n < perWorker; n++ {
				resp := h.call(t, "ssh-guard.config.get", "")
				if resp == nil || resp.Error != nil {
					errs <- fmt.Errorf("worker %d 第 %d 次请求失败: %+v", worker, n, resp)
					return
				}
				var result struct {
					LogPath     string `json:"log_path"`
					LogSource   string `json:"log_source"`
					Threshold   int    `json:"suspicious_threshold"`
					RawTail     int    `json:"raw_tail_limit"`
					BantimeSecs int    `json:"bantime_s"`
				}
				if err := json.Unmarshal(resp.Result, &result); err != nil {
					errs <- fmt.Errorf("worker %d 结果解析失败: %w", worker, err)
					return
				}
				if result.LogSource == "" {
					errs <- fmt.Errorf("worker %d 结果缺少 log_source: %s", worker, resp.Result)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}

	h.shutdown(t)
}
