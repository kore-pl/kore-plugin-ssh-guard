// 资源耗尽（耗尽 / exhaust / ENOSPC / 磁盘满 / disk full）类故障注入：
// 宿主磁盘写不动时，插件必须 fail-closed——受控写报错、账本回滚报错、
// 白名单落盘失败如实降级（本次运行内生效 + 原因），任何一个环节都不许伪造成功。
//
// 注入点在**内核 root-action 通道边界**：用 UDS HTTP 桩回 507 + E_UPSTREAM（ENOSPC），
// 或回 200 + outcome=failed，真机语义与内核返回一致的错误形状。
//
// 真实注入面（KORE_REAL_FAULT=1 门控，task-170 / ADR-0072 §7.1 的 v1.1 路径）：
// TestDiskFullRealTmpfsENOSPC 在非特权 user+mount 命名空间里把 tmpfs 挂到**插件自有
// 写路径**（生产即 supervisor 注入的 KORE_PLUGIN_DATA = KORE_STATE_DIR/plugin-data/<id>，
// 不碰 /etc/ssh），填满至内核真 ENOSPC，断言 fail-closed + 落盘无半写；默认 skip 并
// 打印原因，宿主能力不可用时同样如实 skip。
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

// realFaultGateEnv 是四类真实故障注入的总开关（task-170 / ADR-0072 §7.1 的 v1.1 路径）：
// 未设为 1 时真实用例默认跳过（skip 原因原文打印），设为 1 后真实注入实跑。
const realFaultGateEnv = "KORE_REAL_FAULT"

// realFaultInnerDiskEnv 是磁盘真实注入的内层标记：外层用例在非特权 user+mount 命名
// 空间里自重执行本测试二进制后置位，内层才真正挂载 tmpfs 实跑（防止递归自重执行）。
const realFaultInnerDiskEnv = "KORE_REAL_FAULT_INNER_DISK"

// enospcBody 是内核在磁盘写不动时的典型错误体（code + message + hint）。
const enospcBody = `{"code":"E_UPSTREAM","message":"受控写失败：No space left on device","hint":"释放磁盘空间后重试"}`

// TestDiskFullControlledWriteFailure 受控写遇到 ENOSPC：E_INTERNAL + 明确报错，绝不 applied=true。
func TestDiskFullControlledWriteFailure(t *testing.T) {
	stub := startKernelStub(t, func(kernelCall) (int, string) { return 507, enospcBody })
	h, _ := startPluginEnv(t, channelEnv(stub, "tok-disk")...)

	resp := h.call(t, "ssh-guard.apply-hardening", `{"disable_password_auth":true,"port":2222}`)
	err := requireError(t, resp, pluginapi.E_INTERNAL,
		"内核受控文件通道调用失败：",
		pluginapi.E_UPSTREAM+": 受控写失败：No space left on device")
	if strings.Contains(string(resp.Result), "applied") {
		t.Fatalf("磁盘满却返回了 applied 结果：%s", resp.Result)
	}
	requireDetail(t, err)

	// 通道请求必须仍然按契约发出：单层文件名 + 与 suggest 同源的正文。
	calls := stub.recorded()
	if len(calls) != 1 {
		t.Fatalf("内核桩收到 %d 次请求，期望 1 次", len(calls))
	}
	if got, _ := calls[0].Body["action_id"].(string); got != "sshd-dropin-write" {
		t.Fatalf("action_id=%q，期望 sshd-dropin-write", got)
	}
	args, _ := calls[0].Body["args"].([]any)
	if len(args) != 1 || args[0] != "kore-ssh-guard-hardening.conf" {
		t.Fatalf("args=%v，期望 [kore-ssh-guard-hardening.conf]", calls[0].Body["args"])
	}
	content, _ := calls[0].Body["content"].(string)
	if !strings.Contains(content, "PasswordAuthentication no") || !strings.Contains(content, "Port 2222") {
		t.Fatalf("受控写正文缺少加固片段：%q", content)
	}
	shutdown(t, h)
}

// TestDiskFullLedgerChannelFailure 账本回滚通道报 ENOSPC：错误码与内核 hint 原样透传。
func TestDiskFullLedgerChannelFailure(t *testing.T) {
	stub := startKernelStub(t, func(kernelCall) (int, string) { return 507, enospcBody })
	h, _ := startPluginEnv(t, channelEnv(stub, "tok-disk")...)

	resp := h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"tok"}`)
	err := requireError(t, resp, pluginapi.E_UPSTREAM, "内核通用账本回滚被拒绝：")
	if detail := requireDetail(t, err); detail.Hint != "释放磁盘空间后重试" {
		t.Fatalf("detail.hint=%q，期望透传内核 hint", detail.Hint)
	}
	if detail := requireDetail(t, err); detail.RootAction != "ledger-rollback-execute" {
		t.Fatalf("detail.root_action=%q，期望 ledger-rollback-execute", detail.RootAction)
	}
	shutdown(t, h)
}

// TestDiskFullLedgerOutcomeFailed 内核账本回滚判定 failed（磁盘满导致撤销未执行）：
// 必须 E_UPSTREAM + 内核 summary，且**不返回** rolled_back=true。
func TestDiskFullLedgerOutcomeFailed(t *testing.T) {
	stub := startKernelStub(t, func(kernelCall) (int, string) {
		return 200, `{"executed":false,"ledger":{"found":true,"entry_count":1,"summary":"磁盘空间不足，回滚未执行","outcome":"failed","hint":"释放磁盘空间后重试"}}`
	})
	h, _ := startPluginEnv(t, channelEnv(stub, "tok-disk")...)

	resp := h.call(t, "ssh-guard.rollback-hardening", `{"confirm":"tok"}`)
	err := requireError(t, resp, pluginapi.E_UPSTREAM,
		"内核账本回滚未成功（outcome=failed）：磁盘空间不足，回滚未执行")
	if detail := requireDetail(t, err); detail.Hint != "释放磁盘空间后重试" {
		t.Fatalf("detail.hint=%q，期望透传内核 hint", detail.Hint)
	}
	if strings.Contains(string(resp.Result), "rolled_back") {
		t.Fatalf("回滚失败却返回了 rolled_back 结果：%s", resp.Result)
	}
	shutdown(t, h)
}

// TestDiskFullWhitelistPersistDegraded 白名单落盘通道不可写（磁盘满 / 只读盘的等价故障）：
// 内存里照样生效，但结果必须带 note 说明"仅在本次运行内生效 + 原因"，不假装已持久化。
func TestDiskFullWhitelistPersistDegraded(t *testing.T) {
	dataDir := t.TempDir()
	if err := os.Chmod(dataDir, 0o500); err != nil {
		t.Fatalf("压制数据目录写权限失败: %v", err)
	}
	t.Cleanup(func() { _ = os.Chmod(dataDir, 0o700) })

	logPath := filepath.Join(t.TempDir(), "auth.log")
	fixture := "Nov 30 10:00:00 host sshd[1]: Failed password for root from 198.51.100.9 port 50000 ssh2\n"
	if err := os.WriteFile(logPath, []byte(fixture), 0o600); err != nil {
		t.Fatalf("写日志夹具失败: %v", err)
	}

	h, _ := startPluginEnv(t,
		"KORE_PLUGIN_DATA="+dataDir,
		"KORE_SSHGUARD_LOG_SOURCE=auth",
		"KORE_SSHGUARD_LOG_PATH="+logPath,
	)

	var added struct {
		IP        string `json:"ip"`
		Added     bool   `json:"added"`
		Note      string `json:"note"`
		Whitelist struct {
			Count     int  `json:"count"`
			Persisted bool `json:"persisted"`
		} `json:"whitelist"`
	}
	if err := json.Unmarshal(requireOK(t, h.call(t, "ssh-guard.whitelist.add", `{"ip":"203.0.113.9","note":"磁盘故障注入"}`)), &added); err != nil {
		t.Fatalf("白名单加入结果解析失败: %v", err)
	}
	if !added.Added {
		t.Fatalf("白名单未加入：%+v", added)
	}
	if added.IP != "203.0.113.9" {
		t.Fatalf("白名单 IP=%q，期望归一化后的 203.0.113.9", added.IP)
	}
	for _, want := range []string{"保存到磁盘失败", "本次运行内生效", "插件重启后会丢失", "请检查插件数据目录权限"} {
		if !strings.Contains(added.Note, want) {
			t.Fatalf("降级 note=%q，期望包含 %q", added.Note, want)
		}
	}
	if added.Whitelist.Count != 1 {
		t.Fatalf("白名单条数=%d，期望 1（内存已生效）", added.Whitelist.Count)
	}
	// 落盘失败不得被谎报成"已持久化"：目录不可写时磁盘上不应出现白名单文件。
	if _, err := os.Stat(filepath.Join(dataDir, "whitelist.json")); err == nil {
		t.Fatal("数据目录不可写却写成了 whitelist.json")
	}

	var removed struct {
		Removed bool `json:"removed"`
	}
	if err := json.Unmarshal(requireOK(t, h.call(t, "ssh-guard.whitelist.remove", `{"ip":"203.0.113.9"}`)), &removed); err != nil {
		t.Fatalf("白名单移除结果解析失败: %v", err)
	}
	if !removed.Removed {
		t.Fatalf("白名单移除失败：%+v", removed)
	}
	shutdown(t, h)
}

// realDiskFacilityReason 探测非特权 user+mount 命名空间能否挂载 tmpfs；空串表示可用。
// 真实 ENOSPC 注入需要一块可挂载、可填满、随进程消亡的文件系统——非特权命名空间是
// 无 root 前提下的唯一通道；探测失败时打印原因原文，用例如实 skip。
func realDiskFacilityReason() string {
	unshareBin, err := exec.LookPath("unshare")
	if err != nil {
		return "找不到 unshare"
	}
	if _, err := exec.LookPath("mount"); err != nil {
		return "找不到 mount"
	}
	if _, err := exec.LookPath("umount"); err != nil {
		return "找不到 umount"
	}
	dir, err := os.MkdirTemp("", "sshg-probe-")
	if err != nil {
		return "创建探测目录失败：" + err.Error()
	}
	defer func() { _ = os.RemoveAll(dir) }()
	cmd := exec.Command(unshareBin, "--user", "--map-root-user", "--mount",
		"mount", "-t", "tmpfs", "-o", "size=64k", "tmpfs", dir)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return fmt.Sprintf("unshare user+mount ns 挂 tmpfs 探测失败：%v（stderr=%s）",
			err, strings.TrimSpace(stderr.String()))
	}
	return ""
}

// TestDiskFullRealTmpfsENOSPC 真实 ENOSPC 注入（KORE_REAL_FAULT=1 门控）：
// 在非特权 user+mount 命名空间里把 64K tmpfs 挂到**插件自有写路径**（生产即 supervisor
// 注入的 KORE_PLUGIN_DATA = KORE_STATE_DIR/plugin-data/<id>，全程不碰 /etc/ssh），
// 填满至内核真 ENOSPC，断言三件事：①白名单受控写 fail-closed，错误文案带真实 errno
// 字面值 "no space left on device"（syscall.ENOSPC 的 errno 原文，内核真返回非桩）；②落盘无半写——耗尽的文件系统上不得出现
// whitelist.json 或任何 .whitelist-*.tmp 残留；③磁盘满不崩插件，协议层优雅退出。
//
// 真实挂载点只在内层命名空间可见，故用同一测试二进制在内层自重执行实跑
// （realFaultInnerDiskEnv 标记内层，防止递归）。
func TestDiskFullRealTmpfsENOSPC(t *testing.T) {
	if os.Getenv(realFaultInnerDiskEnv) == "1" {
		runDiskFullRealInner(t)
		return
	}
	if os.Getenv(realFaultGateEnv) != "1" {
		t.Skipf("KORE_REAL_FAULT≠1：真实磁盘 ENOSPC 注入默认跳过；通道语义注入（UDS 507 桩）见本文件 TestDiskFull* 各用例")
	}
	if reason := realDiskFacilityReason(); reason != "" {
		t.Skipf("真实 tmpfs ENOSPC 命名空间不可用（%s）；本用例不计入覆盖", reason)
	}

	// 自重执行：内层拿到独占的命名空间，真实挂载 / 填满 / 断言都在内层完成。
	inner := exec.Command("unshare", "--user", "--map-root-user", "--mount",
		os.Args[0], "-test.run=^TestDiskFullRealTmpfsENOSPC$", "-test.count=1",
		"-test.timeout=180s", "-test.v")
	inner.Env = append(os.Environ(), realFaultInnerDiskEnv+"=1")
	var out bytes.Buffer
	inner.Stdout = &out
	inner.Stderr = &out
	if err := inner.Run(); err != nil {
		t.Fatalf("内层命名空间真实 ENOSPC 用例失败（err=%v）：\n%s", err, tailLines(out.String(), 60))
	}
	if !strings.Contains(out.String(), "--- PASS: TestDiskFullRealTmpfsENOSPC") {
		t.Fatalf("内层用例未实际通过（可能被静默跳过，视为未覆盖）：\n%s", tailLines(out.String(), 60))
	}
	t.Log("内层 user+mount 命名空间真实 ENOSPC 用例通过：tmpfs 64K 完全填满 + fail-closed + 落盘无半写")
}

// runDiskFullRealInner 是真实 ENOSPC 用例的内层实跑体：它运行在 user+mount 命名空间
// 里，真正挂载 tmpfs、填满、驱动真实插件进程并断言（外层只做门控与探测）。
func runDiskFullRealInner(t *testing.T) {
	mountBin, err := exec.LookPath("mount")
	if err != nil {
		t.Fatalf("内层找不到 mount（外层探测已通过，不应发生）：%v", err)
	}

	// 短 socket 基目录：不拼测试名，隔离宿主 GOTMPDIR 长度（ADR-0072 §2.3 的 UDS 108B 防线）。
	base, err := os.MkdirTemp("", "sshg-disk-")
	if err != nil {
		t.Fatalf("创建内层基目录失败: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(base) })

	// ① 插件自有写路径上挂 64K tmpfs：真实内核文件系统边界，非桩、非权限压制。
	dataDir := filepath.Join(base, "plugin-data")
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		t.Fatalf("创建数据目录失败: %v", err)
	}
	if out, err := exec.Command(mountBin, "-t", "tmpfs", "-o", "size=64k", "tmpfs", dataDir).CombinedOutput(); err != nil {
		t.Fatalf("挂载 tmpfs 失败（应不可能：外层已探测）：%v\n%s", err, out)
	}
	t.Cleanup(func() { _ = exec.Command("umount", dataDir).Run() })

	// ② 填满至真 ENOSPC 并自证耗尽：任何新文件创建都必须得到 ENOSPC。
	fillUntilENOSPC(t, dataDir)
	assertDirExhausted(t, dataDir)

	// ③ 真实二进制 + UDS 握手：KORE_PLUGIN_DATA 指向已耗尽的 tmpfs。
	sock := filepath.Join(base, "kore.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("监听 UDS 失败: %v", err)
	}
	defer func() { _ = listener.Close() }()
	cmd := exec.Command(buildPlugin(t))
	cmd.Env = pluginEnv(
		"KORE_PLUGIN_SOCK="+sock,
		"KORE_PLUGIN_ID=ssh-guard",
		"KORE_LOG_LEVEL=error",
		"KORE_PLUGIN_DATA="+dataDir,
	)
	var stderr bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("启动插件失败: %v", err)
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

	// ④ 受控写遇真 ENOSPC：内存生效 + fail-closed，note 必须带真实 errno 字面值。
	var added struct {
		IP        string `json:"ip"`
		Added     bool   `json:"added"`
		Note      string `json:"note"`
		Whitelist struct {
			Count     int    `json:"count"`
			Persisted bool   `json:"persisted"`
			Note      string `json:"note"`
		} `json:"whitelist"`
	}
	if err := json.Unmarshal(requireOK(t, h.call(t, "ssh-guard.whitelist.add", `{"ip":"203.0.113.9","note":"真实 ENOSPC 注入"}`)), &added); err != nil {
		t.Fatalf("白名单加入结果解析失败: %v", err)
	}
	if !added.Added {
		t.Fatalf("真 ENOSPC 下白名单未在内存生效：%+v", added)
	}
	for _, want := range []string{"保存到磁盘失败", "no space left on device", "本次运行内生效", "插件重启后会丢失"} {
		if !strings.Contains(added.Note, want) {
			t.Fatalf("降级 note=%q，期望包含真实 ENOSPC 证据 %q", added.Note, want)
		}
	}
	if added.Whitelist.Count != 1 {
		t.Fatalf("白名单条数=%d，期望 1（内存已生效）", added.Whitelist.Count)
	}

	// ⑤ 无半写：耗尽的 tmpfs 上不得出现 whitelist.json 或任何写盘残留——
	//    插件原子写盘 CreateTemp 失败即清理，半截文件没有存在空间。
	entries, err := os.ReadDir(dataDir)
	if err != nil {
		t.Fatalf("读数据目录失败: %v", err)
	}
	fillerCount := 0
	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), ".fill-") {
			t.Fatalf("真 ENOSPC 下出现非填充文件 %q（半写残留）：%+v", entry.Name(), entries)
		}
		fillerCount++
	}
	if fillerCount == 0 {
		t.Fatal("填充文件缺失：tmpfs 未被真实填满")
	}

	// ⑥ 移除路径同一口径：内存已移除 + 写盘失败如实说明（带真实 errno）。
	var removed struct {
		Removed   bool `json:"removed"`
		Whitelist struct {
			Count int    `json:"count"`
			Note  string `json:"note"`
		} `json:"whitelist"`
	}
	if err := json.Unmarshal(requireOK(t, h.call(t, "ssh-guard.whitelist.remove", `{"ip":"203.0.113.9"}`)), &removed); err != nil {
		t.Fatalf("白名单移除结果解析失败: %v", err)
	}
	if !removed.Removed {
		t.Fatalf("真 ENOSPC 下白名单未在内存移除：%+v", removed)
	}
	if removed.Whitelist.Count != 0 {
		t.Fatalf("移除后白名单条数=%d，期望 0", removed.Whitelist.Count)
	}
	for _, want := range []string{"写盘失败", "no space left on device"} {
		if !strings.Contains(removed.Whitelist.Note, want) {
			t.Fatalf("移除后 note=%q，期望包含 %q", removed.Whitelist.Note, want)
		}
	}

	// ⑦ 磁盘满不崩插件：协议层优雅退出（exit 0），故障边界收在写盘失败上。
	shutdown(t, h)
	t.Logf("真实 tmpfs ENOSPC：fail-closed + 无半写（filler=%d）+ f_bfree=%d + 优雅退出",
		fillerCount, statfsFreeBlocks(dataDir))
}

// fillUntilENOSPC 把 tmpfs 的**数据页**耗尽：连续写 4 KiB 块直到写不动为止。
// tmpfs 的 size 上限只管数据页（空文件/目录创建不占页），所以真耗尽判据是
// "首次写入即 ENOSPC"，由 assertDirExhausted 自证。
func fillUntilENOSPC(t *testing.T, dir string) {
	t.Helper()
	chunk := make([]byte, 4096)
	for round := 0; round < 4; round++ {
		f, err := os.CreateTemp(dir, ".fill-")
		if err != nil {
			if isENOSPC(err) {
				return // 连文件都建不出来：同样算真耗尽
			}
			t.Fatalf("填充 tmpfs 时出现非 ENOSPC 错误: %v", err)
		}
		for {
			if _, werr := f.Write(chunk); werr != nil {
				_ = f.Close()
				if !isENOSPC(werr) {
					t.Fatalf("填充 tmpfs 时出现非 ENOSPC 错误: %v", werr)
				}
				return // 写不动 = 数据页耗尽
			}
		}
	}
	t.Fatal("4 轮填充仍未耗尽 64K tmpfs（不应发生）")
}

// assertDirExhausted 自证数据页耗尽：新文件的首次写入必须得到 ENOSPC
// （tmpfs 的 size 上限管数据页——判据是写而不是建，内核真实 errno 非权限/其他）。
func assertDirExhausted(t *testing.T, dir string) {
	t.Helper()
	f, err := os.CreateTemp(dir, ".probe-")
	if err != nil {
		if isENOSPC(err) {
			return // 连建都建不出：同样算真耗尽
		}
		t.Fatalf("探测时出现非 ENOSPC 错误: %v", err)
	}
	_, werr := f.Write([]byte{0x41})
	_ = f.Close()
	_ = os.Remove(f.Name())
	if werr == nil {
		t.Fatal("填充后新文件仍可写入：tmpfs 未真实耗尽")
	}
	if !isENOSPC(werr) {
		t.Fatalf("填充后写入得到非 ENOSPC 错误（%v）：注入态不真实", werr)
	}
}

// statfsFreeBlocks 返回目录所在文件系统的空闲块数（日志佐证用，不做硬判据）。
func statfsFreeBlocks(dir string) int64 {
	var st syscall.Statfs_t
	if err := syscall.Statfs(dir, &st); err != nil {
		return -1
	}
	return int64(st.Bfree)
}

// isENOSPC 判断错误链里是否为 ENOSPC（No space left on device）。
func isENOSPC(err error) bool {
	return errors.Is(err, syscall.ENOSPC)
}

// tailLines 取文本末尾 n 行（失败时展示内层测试输出，不整屏刷）。
func tailLines(s string, n int) string {
	s = strings.TrimRight(s, "\n")
	lines := strings.Split(s, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}
