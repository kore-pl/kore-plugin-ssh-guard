// cgroup 资源上限类故障注入：cgroup 限制触发时，插件必须"可读地失败"，不许静默。
//
// 两个子用例：
//   - real_pids_max：在支持 systemd 用户委托的宿主上，用 `systemd-run --user --scope
//     --property=TasksMax=1` 把真实插件进程放进 cgroup v2 的 pids 限制（pids.max=1）。
//     断言：进程非 0 退出，且 stderr 有可读的 runtime 原因（线程创建被 cgroup 拒绝）。
//   - synthetic_oom_kill：没有 cgroup 委托时也必须能验证"可观测、不静默"——在请求
//     在途时 SIGKILL 模拟 cgroup OOM kill，断言：没有任何成功响应、进程以信号退出，
//     与优雅退出（exit 0）可区分。**这是合成桩，不是真实 cgroup 限制。**
//
// 诚实边界（防止被当成"四类齐备"）：
//   - 只有 real_pids_max 是真实 cgroup 限制，且只压 pids 控制器，不覆盖 memory.max OOM；
//   - synthetic_oom_kill 只证明"失败可观测"，不证明真实 cgroup 行为；
//   - 两者都不构成本仓"故障四类齐备"或产品级升级的依据（task-98 / ssh-guard 判级审计）。
package fault_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// cgroupUnitSeq 让同一进程内的临时 scope 单元名唯一，避免重跑撞名。
var cgroupUnitSeq atomic.Int64

// cgroupScopeUnit 生成临时 scope 单元名（systemd 要求 .scope 后缀）。
func cgroupScopeUnit(prefix string) string {
	return fmt.Sprintf("sshg-cgroup-%s-%d-%d.scope", prefix, os.Getpid(), cgroupUnitSeq.Add(1))
}

// realCgroupReason 返回真实 cgroup 路径不可用的原因；空串表示可用。
func realCgroupReason() string {
	run, err := exec.LookPath("systemd-run")
	if err != nil {
		return "找不到 systemd-run"
	}
	trueBin, err := exec.LookPath("true")
	if err != nil {
		return "找不到 true 命令用于探测"
	}
	cmd := exec.Command(run, "--user", "--scope", "--quiet",
		"--unit="+cgroupScopeUnit("probe"), "--property=TasksMax=1", "--", trueBin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Sprintf("systemd 用户 scope 探测失败：%v（stderr=%s）", err, strings.TrimSpace(stderr.String()))
	}
	return ""
}

// hasReadableCgroupCause 判断 stderr 是否给出可读的资源上限原因。
func hasReadableCgroupCause(stderr string) bool {
	for _, marker := range []string{
		"failed to create new OS thread",
		"fatal error: newosproc",
		"cannot allocate memory",
		"out of memory",
	} {
		if strings.Contains(stderr, marker) {
			return true
		}
	}
	return false
}

// killSignal 返回进程被信号杀死时的信号；不是信号退出则返回 0。
func killSignal(err error) syscall.Signal {
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		return 0
	}
	status, ok := exitErr.Sys().(syscall.WaitStatus)
	if !ok || !status.Signaled() {
		return 0
	}
	return status.Signal()
}

// firstLine 取 stderr 首行，避免日志里塞整段栈。
func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// TestCgroupLimitFault cgroup 超限故障注入：真实 pids.max 限制 + 合成 OOM 桩。
func TestCgroupLimitFault(t *testing.T) {
	t.Run("real_pids_max", testCgroupRealPidsMax)
	t.Run("synthetic_oom_kill", testCgroupSyntheticOOMKill)
}

// testCgroupRealPidsMax 用 systemd 用户 scope 把插件放进真实 cgroup v2 的 pids 限制。
//
// 判定口径：限制生效时 Go runtime 建线程失败，必须在 stderr 给出可读原因并以非 0 码退出；
// exit 0 / 挂住 / 无输出都算"静默失败"，直接判失败。
func testCgroupRealPidsMax(t *testing.T) {
	if reason := realCgroupReason(); reason != "" {
		t.Skipf("真实 cgroup v2 限制不可用（%s）；本子用例不计入覆盖，合成桩见 synthetic_oom_kill", reason)
	}
	run, err := exec.LookPath("systemd-run")
	if err != nil {
		t.Fatalf("探测通过但找不到 systemd-run：%v", err)
	}

	sock := filepath.Join(t.TempDir(), "kore.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("监听 UDS 失败: %v", err)
	}
	defer func() { _ = listener.Close() }()

	cmd := exec.Command(run, "--user", "--scope", "--quiet",
		"--unit="+cgroupScopeUnit("real"),
		"--property=TasksMax=1",
		"--",
		buildPlugin(t),
	)
	cmd.Env = pluginEnv(
		"KORE_PLUGIN_SOCK="+sock,
		"KORE_PLUGIN_ID=ssh-guard",
		"KORE_LOG_LEVEL=error",
	)
	var stderr bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("在 cgroup 限制下启动插件失败: %v", err)
	}
	exited, waitErr := waitExit(cmd, 15*time.Second)
	if !exited {
		_ = cmd.Process.Kill()
		t.Fatal("cgroup pids.max=1 下插件 15s 内未退出（挂住 = 静默失败）")
	}
	out := stderr.String()
	if waitErr == nil {
		t.Fatalf("cgroup pids.max=1 下插件以 0 退出（静默成功），stderr=%q", out)
	}
	if !hasReadableCgroupCause(out) {
		t.Fatalf("cgroup pids.max=1 下插件非 0 退出但无可读原因（err=%v，stderr=%q）", waitErr, out)
	}
	t.Logf("real cgroup pids.max=1：非 0 退出 + 可读原因 · err=%v · stderr 首行=%q", waitErr, firstLine(out))
}

// testCgroupSyntheticOOMKill 在请求确实停在内核通道上时 SIGKILL，模拟 cgroup OOM kill。
//
// 判定口径：在途请求不得变成成功响应；进程必须以 SIGKILL 退出（不是 exit 0），
// 使监控侧能把这类故障与"优雅退出/业务失败"区分开。合成桩只证明可观测性。
func testCgroupSyntheticOOMKill(t *testing.T) {
	t.Log("合成桩：SIGKILL 模拟 cgroup OOM kill（非真实 cgroup 限制），只证明失败可观测、不静默")
	stub := startKernelStub(t, func(kernelCall) (int, string) {
		time.Sleep(3 * time.Second) // 让请求停在通道里，保证 kill 时确实在途
		return 200, `{}`
	})
	h, _ := startPluginEnv(t, channelEnv(stub, "tok-cgroup")...)

	const reqID = "r-cgroup-oom"
	req := &pluginapi.Request{
		Type:   pluginapi.TypeRequest,
		ID:     "id-" + reqID,
		ReqID:  reqID,
		Method: "ssh-guard.rollback-hardening",
		Params: json.RawMessage(`{"confirm":"tok"}`),
	}
	if err := pluginapi.WriteJSON(h.conn, req); err != nil {
		t.Fatalf("写回滚请求失败: %v", err)
	}
	// 等到内核桩真的收到调用，确保失败发生在"请求在途"而不是参数校验阶段。
	deadline := time.Now().Add(3 * time.Second)
	for len(stub.recorded()) == 0 && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	if len(stub.recorded()) == 0 {
		t.Fatal("请求未到达内核通道桩，无法构造在途故障态")
	}
	if err := h.cmd.Process.Signal(syscall.SIGKILL); err != nil {
		t.Fatalf("发送 SIGKILL 失败: %v", err)
	}

	exited, waitErr := waitExit(h.cmd, 3*time.Second)
	if !exited {
		t.Fatal("模拟 cgroup OOM kill 后插件未在 3s 内退出（挂住 = 静默失败）")
	}
	if sig := killSignal(waitErr); sig != syscall.SIGKILL {
		t.Fatalf("模拟 cgroup OOM kill 后退出信号=%v（err=%v），期望 SIGKILL", sig, waitErr)
	}

	// 在途请求不得变成"成功响应"，也不该有别的帧把失败伪装成正常返回。
	_ = h.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	payload, readErr := pluginapi.ReadFrame(h.conn, pluginapi.MaxFrameSize)
	if readErr != nil {
		t.Logf("synthetic oom kill：在途请求无响应帧（读取失败=%v）· 进程 SIGKILL 退出", readErr)
		return
	}
	env, decodeErr := pluginapi.DecodeFrame(payload)
	if decodeErr != nil {
		t.Fatalf("模拟 cgroup OOM kill 后仍收到不可解码帧：%v", decodeErr)
	}
	resp, ok := env.(*pluginapi.Response)
	if !ok {
		t.Fatalf("模拟 cgroup OOM kill 后收到非响应帧：%T", env)
	}
	if resp.Error == nil {
		t.Fatalf("模拟 cgroup OOM kill 后在途请求返回了成功响应：%s", resp.Result)
	}
	t.Fatalf("模拟 cgroup OOM kill 后仍收到错误响应帧（场景未命中在途态）：%s", resp.Error.Message)
}
