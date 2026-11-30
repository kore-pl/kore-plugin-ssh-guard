// 边界用例：资源耗尽（耗尽 / exhaust / ENOSPC / ulimit / cgroup / fd 上限）。
//
// 三条边界：① 超 MaxFrameSize 的帧头必须让插件 fail-closed 退出（不吞大帧继续跑）；
// ② 超 64 KiB 的参数必须被拒且会话存活（参数上限不是进程上限）；
// ③ 高频请求不得让文件描述符持续增长（G-03 fd ≤ 64 红线）。
package boundary

import (
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// TestBoundaryOversizedFrameKillsPlugin 帧长超过 MaxFrameSize：插件必须退出、连接断开。
func TestBoundaryOversizedFrameKillsPlugin(t *testing.T) {
	h := startPlugin(t)
	writeRawFrame(t, h.conn, pluginapi.MaxFrameSize+1)

	exited, err := waitExit(h.cmd, 5*time.Second)
	if !exited {
		t.Fatal("超限帧头之后插件未在 5s 内退出（可能吞掉了大帧继续跑）")
	}
	if err == nil || !isExitError(err) {
		t.Fatalf("超限帧应以非 0 码退出，实际 err=%v", err)
	}
	if _, readErr := h.conn.Read(make([]byte, 1)); readErr == nil {
		t.Fatal("插件退出后连接仍可读，期望连接已关闭")
	}
}

// TestBoundaryOversizedParamsRejected 超 64 KiB 的参数必须 E_INVALID，且会话仍存活。
func TestBoundaryOversizedParamsRejected(t *testing.T) {
	h := startPlugin(t)
	huge := strings.Repeat("#", 65<<10)
	resp := h.call(t, "ssh-guard.status", `{"sshd_config":"`+huge+`"}`)
	requireError(t, resp, pluginapi.E_INVALID, "sshd_config 超过 64 KiB 上限")

	var status statusResult
	if err := json.Unmarshal(requireOK(t, h.call(t, "kore.ping", "")), &status); err != nil {
		t.Fatalf("ping 结果解析失败: %v", err)
	}
	if status.Status != "ready" {
		t.Fatalf("超限参数之后 ping status=%q，期望 ready", status.Status)
	}
	h.shutdown(t)
}

// TestBoundaryFileDescriptorsBounded 200 次请求不得让文件描述符增长（允许 +2 抖动）。
//
// 诚实边界：本用例通过 /proc/<pid>/fd 计数，而子进程**继承了测试进程的全部非 CLOEXEC fd**
// （实测父进程 82 个 fd 会让插件启动即显示 78 个，其中大部分是宿主 Electron 的 app.asar /
// v8_context_snapshot.bin、pipe、eventpoll，不是插件自己开的）。因此这里断言的是
// "请求不产生新 fd"（增量 ≤ +2），绝对值只做记录；G-03 的 fd ≤ 64 红线应在干净 systemd
// 环境里量，不在继承了一堆 fd 的测试装置里判。
func TestBoundaryFileDescriptorsBounded(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("fd 计数依赖 /proc")
	}
	logPath := t.TempDir() + "/auth.log"
	fixture := "Nov 30 10:00:00 host sshd[1]: Failed password for root from 198.51.100.9 port 50000 ssh2\n"
	if err := os.WriteFile(logPath, []byte(fixture), 0o600); err != nil {
		t.Fatalf("写日志夹具失败: %v", err)
	}
	h := startPlugin(t,
		"KORE_SSHGUARD_LOG_SOURCE=auth",
		"KORE_SSHGUARD_LOG_PATH="+logPath,
	)
	pid := h.cmd.Process.Pid
	before := countFDs(t, pid)
	for i := 0; i < 200; i++ {
		requireOK(t, h.call(t, "ssh-guard.status", ""))
	}
	after := countFDs(t, pid)
	if after > before+2 {
		t.Fatalf("fd 随请求增长：%d → %d（期望 ≤ %d）", before, after, before+2)
	}
	t.Logf("fd 计数：启动 %d → 200 次请求后 %d（含继承 fd，仅增量有意义）", before, after)
	h.shutdown(t)
}

// countFDs 返回 /proc/<pid>/fd 下的条目数。
func countFDs(t *testing.T, pid int) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/" + itoa(pid) + "/fd")
	if err != nil {
		t.Fatalf("读取进程 fd 失败: %v", err)
	}
	return len(entries)
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
