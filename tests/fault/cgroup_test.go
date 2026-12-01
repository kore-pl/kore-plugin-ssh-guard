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
//
// 真实注入面（KORE_REAL_FAULT=1 门控，task-170 / ADR-0072 §7.1 的 v1.1 路径）：
// real_memory_oom 用 systemd 用户 scope（MemoryMax=32M + MemorySwapMax=0 +
// OOMPolicy=continue）触发**真实内核 OOM killer SIGKILL**，作为合成 OOM 分支的真实
// 替代面；默认 skip 并打印原因，宿主能力不可用时同样如实 skip。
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
	"syscall"
	"testing"
	"time"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// cgroupScopeUnit 生成临时 scope 单元名（systemd 要求 .scope 后缀）。
// 命名统一走 newFaultScopeUnit：前缀可枚举、可清理，并自动登记 reset-failed 收尾。
func cgroupScopeUnit(t *testing.T, prefix string) string {
	t.Helper()
	unit := newFaultScopeUnit("cgroup-" + prefix)
	registerFaultScopeCleanup(t, unit)
	return faultScopeFullName(unit)
}

// realCgroupReason 返回真实 cgroup 路径不可用的原因；空串表示可用。
func realCgroupReason(t *testing.T) string {
	run, err := exec.LookPath("systemd-run")
	if err != nil {
		return "找不到 systemd-run"
	}
	trueBin, err := exec.LookPath("true")
	if err != nil {
		return "找不到 true 命令用于探测"
	}
	cmd := exec.Command(run, "--user", "--scope", "--quiet",
		"--unit="+cgroupScopeUnit(t, "probe"), "--property=TasksMax=1", "--", trueBin)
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

// TestCgroupLimitFault cgroup 超限故障注入：真实 pids.max 限制 + 真实 memory.max OOM（门控）+ 合成 OOM 桩。
func TestCgroupLimitFault(t *testing.T) {
	t.Run("real_pids_max", testCgroupRealPidsMax)
	t.Run("real_memory_oom", testCgroupRealMemoryOOM)
	t.Run("synthetic_oom_kill", testCgroupSyntheticOOMKill)
}

// testCgroupRealPidsMax 用 systemd 用户 scope 把插件放进真实 cgroup v2 的 pids 限制。
//
// 判定口径：限制生效时 Go runtime 建线程失败，必须在 stderr 给出可读原因并以非 0 码退出；
// exit 0 / 挂住 / 无输出都算"静默失败"，直接判失败。
func testCgroupRealPidsMax(t *testing.T) {
	if reason := realCgroupReason(t); reason != "" {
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
		"--unit="+cgroupScopeUnit(t, "real"),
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

// realOOMScopeReason 探测"用户 scope + MemoryMax/MemorySwapMax/OOMPolicy"是否可用；
// 空串表示可用。探测失败时打印原因原文，真实 OOM 子用例如实 skip。
func realOOMScopeReason(t *testing.T) string {
	run, err := exec.LookPath("systemd-run")
	if err != nil {
		return "找不到 systemd-run"
	}
	trueBin, err := exec.LookPath("true")
	if err != nil {
		return "找不到 true 命令用于探测"
	}
	cmd := exec.Command(run, "--user", "--scope", "--quiet",
		"--unit="+cgroupScopeUnit(t, "oomprobe"),
		"--property=MemoryMax=32M", "--property=MemorySwapMax=0", "--property=OOMPolicy=continue",
		"--", trueBin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Sprintf("systemd 用户 scope（MemoryMax/MemorySwapMax/OOMPolicy）探测失败：%v（stderr=%s）",
			err, strings.TrimSpace(stderr.String()))
	}
	return ""
}

// overrideEnv 先从 base 剔除 dropKeys 里的键（不设新值，用于剔除宿主残留），再追加
// kv 覆盖项：全程不依赖重复键的 libc 语义。
func overrideEnv(base []string, dropKeys []string, kv ...string) []string {
	out := make([]string, 0, len(base)+len(kv))
	for _, item := range base {
		dup := false
		for _, key := range dropKeys {
			if strings.HasPrefix(item, key+"=") {
				dup = true
				break
			}
		}
		for _, pair := range kv {
			if key, _, _ := strings.Cut(pair, "="); strings.HasPrefix(item, key+"=") {
				dup = true
				break
			}
		}
		if !dup {
			out = append(out, item)
		}
	}
	return append(out, kv...)
}

// testCgroupRealMemoryOOM 真实内核 memory.max OOM（合成 OOM 分支的真实替代面，门控）：
// systemd 用户 scope（MemoryMax=32M + MemorySwapMax=0 + OOMPolicy=continue）把真实插件
// 进程放进真实 cgroup v2 内存上限；GOGC=off 关闭收集器 + 6 MiB 白名单载荷持续分配，
// 迫使进程 RSS 越过内核 memory.max，由**内核 OOM killer** SIGKILL——测试全程不向进程
// 发送任何信号，SIGKILL 只可能来自内核 OOM。
//
// 判定：Signaled()==SIGKILL（非 exit 0、非其他信号）+ 用户 journal 的 kernel OOM
// killer 记录（journaling 可用时硬断言）+ kill 后在途请求无成功响应帧（与
// synthetic_oom_kill 同一可观测口径）。
func testCgroupRealMemoryOOM(t *testing.T) {
	if os.Getenv(realFaultGateEnv) != "1" {
		t.Skipf("KORE_REAL_FAULT≠1：真实 cgroup memory.max OOM 默认跳过（默认口径=合成可观测性，见 synthetic_oom_kill）；置 KORE_REAL_FAULT=1 后运行")
	}
	if reason := realOOMScopeReason(t); reason != "" {
		t.Skipf("真实 cgroup memory.max OOM 不可用（%s）；本子用例不计入覆盖", reason)
	}
	run, err := exec.LookPath("systemd-run")
	if err != nil {
		t.Fatalf("探测通过但找不到 systemd-run：%v", err)
	}
	bin := buildPlugin(t)

	// 短 socket 基目录：不拼测试名，隔离宿主 GOTMPDIR 长度（ADR-0072 §2.3 的 UDS 108B 防线）。
	sockDir, err := os.MkdirTemp("", "sshg-oom-")
	if err != nil {
		t.Fatalf("创建短路径 socket 目录失败: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	sock := filepath.Join(sockDir, "kore.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("监听 UDS 失败: %v", err)
	}
	defer func() { _ = listener.Close() }()

	unit := cgroupScopeUnit(t, "oom")
	journalSince := time.Now()
	cmd := exec.Command(run, "--user", "--scope", "--quiet", "--unit="+unit,
		"--property=MemoryMax=32M", "--property=MemorySwapMax=0", "--property=OOMPolicy=continue",
		"--", bin)
	// GOGC=off：收集器关闭使分配单调累积，迫使 RSS 越过真实 memory.max；
	// kill 语义仍完全由内核决定（测试零信号注入）。剔除宿主可能残留的 GOMEMLIMIT，
	// 防止软内存上限让收集器提前介入、掩盖真实内核 OOM。
	cmd.Env = overrideEnv(pluginEnv(
		"KORE_PLUGIN_SOCK="+sock,
		"KORE_PLUGIN_ID=ssh-guard",
		"KORE_LOG_LEVEL=error",
	), []string{"GOMEMLIMIT"}, "GOGC=off")
	var stderr bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("在 MemoryMax scope 中启动插件失败: %v", err)
	}
	_ = listener.(*net.UnixListener).SetDeadline(time.Now().Add(10 * time.Second))
	conn, err := listener.Accept()
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("接受插件连接失败: %v（stderr=%q）", err, stderr.String())
	}
	h := &pluginHarness{cmd: cmd, conn: conn}
	t.Cleanup(func() {
		_ = conn.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
		}
		_, _ = cmd.Process.Wait()
	})
	handshakeHello(t, h)

	// 分配驱动：每次请求携带 6 MiB note 载荷（≤ MaxFrameSize=8 MiB），
	// 插件侧帧读取 + 参数解析各复制一份 → 每调用 ≥12 MiB 分配量。
	const oomPayloadBytes = 6 << 20
	huge := strings.Repeat("A", oomPayloadBytes)
	for attempt := 1; attempt <= 10; attempt++ {
		params := fmt.Sprintf(`{"ip":"203.0.113.%d","note":"%s"}`, attempt, huge)
		req := &pluginapi.Request{
			Type:   pluginapi.TypeRequest,
			ID:     "id-oom-" + fmt.Sprint(attempt),
			ReqID:  "r-oom-" + fmt.Sprint(attempt),
			Method: "ssh-guard.whitelist.add",
			Params: json.RawMessage(params),
		}
		if werr := pluginapi.WriteJSON(h.conn, req); werr != nil {
			t.Logf("第 %d 次分配驱动时进程已死（写失败=%v）", attempt, werr)
			break
		}
		_ = h.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		payload, rerr := pluginapi.ReadFrame(h.conn, pluginapi.MaxFrameSize)
		if rerr != nil {
			t.Logf("第 %d 次分配驱动时进程已死（读失败=%v）", attempt, rerr)
			break
		}
		env, derr := pluginapi.DecodeFrame(payload)
		if derr != nil {
			t.Fatalf("分配驱动阶段收到不可解码帧: %v", derr)
		}
		if resp, ok := env.(*pluginapi.Response); ok && resp.Error != nil {
			// 存活期间的失败响应合法（如重复 IP），不构成失败；继续驱动分配。
			t.Logf("第 %d 次请求返回存活期错误响应（%s），继续驱动", attempt, resp.Error.Code)
		}
	}

	// 终态：非 0/信号退出 + SIGKILL。挂住 = 静默失败，直接判失败。
	exited, waitErr := waitExit(h.cmd, 15*time.Second)
	if !exited {
		_ = h.cmd.Process.Kill()
		t.Fatalf("MemoryMax=32M + GOGC=off 持续分配下，插件未被内核 OOM 杀死（挂住=静默失败），stderr=%q", stderr.String())
	}
	if sig := killSignal(waitErr); sig != syscall.SIGKILL {
		t.Fatalf("真实 cgroup MemoryMax OOM 后退出信号=%v（err=%v），期望内核 OOM killer 的 SIGKILL", sig, waitErr)
	}
	t.Logf("真实 memory.max OOM：内核 OOM killer SIGKILL 命中 · err=%v · stderr 首行=%q",
		waitErr, firstLine(stderr.String()))

	// kill 后在途请求不得有成功响应帧（与 synthetic_oom_kill 同一口径的可观测性断言）。
	_ = h.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	payload, rerr := pluginapi.ReadFrame(h.conn, pluginapi.MaxFrameSize)
	if rerr != nil {
		t.Logf("真实 oom kill：在途请求无响应帧（读取失败=%v）· 进程 SIGKILL 退出", rerr)
	} else {
		env, derr := pluginapi.DecodeFrame(payload)
		if derr != nil {
			t.Fatalf("内核 OOM kill 后收到不可解码帧：%v", derr)
		}
		resp, ok := env.(*pluginapi.Response)
		if !ok {
			t.Fatalf("内核 OOM kill 后收到非响应帧：%T", env)
		}
		if resp.Error == nil {
			t.Fatalf("内核 OOM kill 后在途请求返回了成功响应：%s", resp.Result)
		}
		t.Fatalf("内核 OOM kill 后仍收到错误响应帧（场景未命中在途态）：%s", resp.Error.Message)
	}

	// 内核侧后验证据：用户管理器 journal 记录 kernel OOM killer 命中该单元。
	oomJournalEvidence(t, unit, journalSince)
}

// oomJournalEvidence 读取该 scope 单元的用户 journal，核对 systemd 用户管理器的内核
// OOM 记录（"The kernel OOM killer killed some processes in this unit."）。
// journaling 完全不可用时不判失败（SIGKILL + 全程零信号注入仍是判据）；有单元记录
// 但缺 OOM 行视为证据链断裂，判失败——防止把其他来源的 SIGKILL 误记成内核 OOM。
func oomJournalEvidence(t *testing.T, unit string, since time.Time) {
	t.Helper()
	var text string
	for try := 0; try < 3; try++ {
		out, err := exec.Command("journalctl", "--user", "-u", unit,
			"--since", since.Local().Format("2006-01-02 15:04:05"), "--no-pager").CombinedOutput()
		text = string(out)
		if err == nil && strings.Contains(text, "Started") {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !strings.Contains(text, "Started") {
		t.Logf("单元在用户 journal 无记录（journaling 未启用/未持久化）：SIGKILL+零信号注入为判据")
		return
	}
	if !strings.Contains(text, "kernel OOM killer") {
		t.Fatalf("用户 journal 有单元记录但缺 kernel OOM killer 行，SIGKILL 来源存疑：\n%s", tailLines(text, 20))
	}
	t.Logf("内核侧证据：用户 journal 记录 kernel OOM killer 命中该单元 %s", unit)
}
