//go:build linux

package fault_test

// 真实 cgroup v2 内存软限用例：资源红线是目标，不是斩杀线。
// 只施加 memory.high（节流 / 背压 / 回收），memory.max / memory.swap.max 显式钉在 max，
// 内核没有可执行的斩杀线，因此不会产生 OOM kill 与桌面「内存接近占满」通知。
//
// 不使用 systemd-run / systemd scope：cgroup 子树由测试在当前进程所属 cgroup 的可写
// 祖先上直接 mkdir 委派（公共基础设施见 cgroup_softlimit_test.go）；插件进程由 shell
// 启动器在 exec 前把自身 PID 写进子树，因此从第一条指令起就受软限约束。

import (
	"encoding/json"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

const (
	// cgroupHeadroom 是软限余量：只够插件完成一次轻量响应，不够同时持有
	// 7 MiB 请求载荷与解码后的 params 拷贝（约 14 MiB），因此必然触发高水位节流。
	cgroupHeadroom = 4 << 20
	// cgroupPayloadBytes 是注入请求的参数长度：低于协议单帧上限 8 MiB（MaxFrameSize），
	// 解码时载荷缓冲与 params 拷贝同时存活，足以越过软限。
	cgroupPayloadBytes = 7 << 20
	// cgroupEventTimeout 是等待内核高水位事件的预算。
	cgroupEventTimeout = 15 * time.Second
)

// cgroupLauncher 在 exec 插件前把启动器自己登记进委派子树：
//   - "$1" 是子树目录，"$2" 是插件可执行文件，"$3" 是软限余量（字节）；
//   - 先写 cgroup.procs 再 exec：PID 不变，插件从第一条指令起就在子树内；
//   - memory.high 仍是 max 时，按「当前用量 + 余量」写入软限；绝不写 memory.max。
const cgroupLauncher = `set -e
printf '%s' "$$" > "$1/cgroup.procs"
if [ "$(cat "$1/memory.high")" = "max" ]; then
  current=$(cat "$1/memory.current")
  printf '%s' "$((current + $3))" > "$1/memory.high"
fi
exec "$2"
`

// TestCgroupMemoryHighNotKilled 真实 cgroup v2 内存软限：只节流，不斩杀。
// 插件进程在 exec 前被登记进委派子树，memory.high = 当前用量 + 4 MiB；发送 7 MiB
// 载荷让内核进入高水位节流；断言：
//  1. memory.events.high ≥ 1（软限真的触发，内核在回收 / 节流）；
//  2. memory.events.oom = memory.events.oom_kill = 0（没有被动斩杀）；
//  3. 插件进程仍存活，解除软限后仍能服务（未损坏、未重启）。
//
// 全程不写小的 memory.max / memory.swap.max，因此不会产生内核 OOM kill 与桌面通知。
func TestCgroupMemoryHighNotKilled(t *testing.T) {
	cgroupDir := createFaultCgroup(t, "ssh-guard")
	sock := filepath.Join(t.TempDir(), "kore.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("监听 UDS 失败: %v", err)
	}
	defer func() { _ = listener.Close() }()

	cmd := exec.Command("sh", "-c", cgroupLauncher, "kore-cgroup-launcher",
		cgroupDir, buildPlugin(t), strconv.Itoa(cgroupHeadroom))
	cmd.Env = pluginEnv(
		"KORE_PLUGIN_SOCK="+sock,
		"KORE_PLUGIN_ID=ssh-guard",
		"KORE_LOG_LEVEL=error",
	)
	stderr := &lockedBuffer{}
	cmd.Stdout = io.Discard
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动软限插件失败: %v", err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
		}
		_, _ = cmd.Process.Wait()
	})
	// 启动器在 exec 前写 cgroup.procs；回读确认插件确实落在子树内。
	waitPidInCgroup(t, cgroupDir, cmd.Process.Pid)

	_ = listener.(*net.UnixListener).SetDeadline(time.Now().Add(10 * time.Second))
	conn, err := listener.Accept()
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("接受插件连接失败: %v（stderr=%q）", err, stderr.String())
	}
	t.Cleanup(func() { _ = conn.Close() })
	h := &pluginHarness{cmd: cmd, conn: conn}
	handshakeHello(t, h)

	// 软限前证明插件健康，排除“启动即失败”的假通过。
	requirePingReady(t, h, "软限前")

	high, _ := os.ReadFile(filepath.Join(cgroupDir, "memory.high"))
	t.Logf("真实 cgroup v2 软限已生效: %s memory.high=%s（启动器按当前用量 + %d 字节写入），memory.max=max",
		cgroupDir, strings.TrimSpace(string(high)), cgroupHeadroom)
	// 软限高于当前用量：轻量调用仍成功，排除“限制低于当前用量”的假失败。
	requirePingReady(t, h, "软限后轻量请求")

	pad := strings.Repeat("x", cgroupPayloadBytes)
	request := &pluginapi.Request{
		Type:   pluginapi.TypeRequest,
		ID:     "req-cg-high",
		ReqID:  "r-cg-high",
		Method: "ssh-guard.whitelist.add",
		Params: json.RawMessage(`{"ip":"203.0.113.9","note":"` + pad + `"}`),
	}
	_ = h.conn.SetWriteDeadline(time.Now().Add(15 * time.Second))
	writeErr := pluginapi.WriteJSON(h.conn, request)
	if writeErr != nil {
		t.Logf("写超软限请求时连接异常（可能处于背压中）: %v", writeErr)
	}

	events := waitCgroupHigh(t, cgroupDir, 1, cgroupEventTimeout)
	if events.OOM != 0 || events.OOMKill != 0 {
		t.Fatalf("软限期间出现 OOM 事件（违反资源红线）：oom=%d oom_kill=%d\n%s",
			events.OOM, events.OOMKill, events.raw)
	}
	requireProcessAlive(t, cmd.Process.Pid, stderr.String())

	// 解除软限：节流撤销后插件必须恢复应答，证明是“限流 / 背压”而非“被杀后重启”。
	relaxMemoryHighToMax(t, cgroupDir)
	if writeErr == nil {
		pingAfterBackpressure(t, h)
		shutdown(t, h)
	} else {
		// 写超限请求已破坏连接（半帧），协议层无法再配对；按进程存活 + 无 OOM 收尾。
		stopPluginGracefully(t, cmd)
	}

	final := readCgroupEvents(t, cgroupDir)
	if final.OOM != 0 || final.OOMKill != 0 {
		t.Fatalf("用例结束时 OOM 计数非零（违反资源红线）：oom=%d oom_kill=%d\n%s",
			final.OOM, final.OOMKill, final.raw)
	}
	t.Logf("软限事实：high=%d（节流次数）oom=%d oom_kill=%d；插件存活并可控退出",
		final.High, final.OOM, final.OOMKill)
}

// waitPidInCgroup 回读 cgroup.procs，确认启动器把自身（exec 后即插件）登记进了子树。
func waitPidInCgroup(t *testing.T, dir string, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, got := range cgroupPids(dir) {
			if got == pid {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("pid %d 未出现在 %s/cgroup.procs（启动器登记未生效）", pid, dir)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// requirePingReady 发一次 kore.ping，断言插件仍以 ready 状态应答。
func requirePingReady(t *testing.T, h *pluginHarness, stage string) {
	t.Helper()
	result := requireOK(t, h.call(t, "kore.ping", ""))
	var status struct {
		Status string `json:"status"`
	}
	if err := json.Unmarshal(result, &status); err != nil {
		t.Fatalf("%s kore.ping 结果解析失败: %v（原文 %s）", stage, err, result)
	}
	if status.Status != "ready" {
		t.Fatalf("%s 状态=%q，期望 ready", stage, status.Status)
	}
}

// pingAfterBackpressure 在软限解除后发一次轻量请求，跳过超软限请求可能遗留的响应帧，
// 直到拿到本次请求的配对响应；证明节流撤销后插件恢复服务，而不是被杀后重启。
func pingAfterBackpressure(t *testing.T, h *pluginHarness) {
	t.Helper()
	const reqID = "r-cg-recover"
	req := &pluginapi.Request{Type: pluginapi.TypeRequest, ID: "id-" + reqID, ReqID: reqID, Method: "kore.ping"}
	if err := pluginapi.WriteJSON(h.conn, req); err != nil {
		t.Fatalf("软限解除后写轻量请求失败: %v", err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		if time.Now().After(deadline) {
			t.Fatal("软限解除后 15s 内未收到轻量请求的应答（未恢复服务）")
		}
		_ = h.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		payload, err := pluginapi.ReadFrame(h.conn, pluginapi.MaxFrameSize)
		if err != nil {
			t.Fatalf("软限解除后读取应答失败: %v", err)
		}
		env, err := pluginapi.DecodeFrame(payload)
		if err != nil {
			t.Fatalf("软限解除后收到不可解码帧: %v", err)
		}
		resp, ok := env.(*pluginapi.Response)
		if !ok || resp.ReqID != reqID {
			continue
		}
		result := requireOK(t, resp)
		var status struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(result, &status); err != nil {
			t.Fatalf("恢复应答解析失败: %v（原文 %s）", err, result)
		}
		if status.Status != "ready" {
			t.Fatalf("恢复后状态=%q，期望 ready", status.Status)
		}
		return
	}
}
