// Package boundary 是 ssh-guard 的边界用例（黑盒：真二进制 + UDS 协议）。
//
// 共享装置：
//   - buildPlugin / startPlugin：构建并拉起插件进程，按插件自己的随机请求 id 回 ok=true 完成握手；
//   - call / shutdown：请求-响应按 req_id 配对，优雅退出断言 {"ok":true} 且退出码 0；
//   - requireOK / requireError / requireDetail：结果、错误码、错误文案与 detail 断言。
//
// 不联网、不碰真实 /etc、不要求 root：所有用例只使用临时目录与进程环境。
package boundary

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

var (
	buildOnce sync.Once
	binPath   string
	buildErr  error
)

// buildPlugin 把插件构建到临时目录，供全部边界用例共用（GOWORK=off：不借用仓外 go.work）。
func buildPlugin(t *testing.T) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "ssh-guard-boundary-")
		if err != nil {
			buildErr = err
			return
		}
		binPath = filepath.Join(dir, "ssh-guard")
		cmd := exec.Command("go", "build", "-o", binPath, ".")
		cmd.Dir = filepath.Join("..", "..")
		cmd.Env = append(os.Environ(), "GOWORK=off", "CGO_ENABLED=0")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		if err := cmd.Run(); err != nil {
			buildErr = fmt.Errorf("%w（stderr: %s）", err, stderr.String())
		}
	})
	if buildErr != nil {
		t.Fatalf("构建插件失败: %v", buildErr)
	}
	return binPath
}

// lockedBuffer 是并发安全的 stderr 捕获（-race 下可在进程运行中读取）。
type lockedBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *lockedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

// pluginEnv 剔除父进程残留的 KORE_*，再由用例显式注入需要的变量。
func pluginEnv(extra ...string) []string {
	env := make([]string, 0, len(os.Environ())+len(extra))
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "KORE_") {
			continue
		}
		env = append(env, kv)
	}
	return append(env, extra...)
}

// harness 是一个已握手的插件会话。
type harness struct {
	cmd    *exec.Cmd
	conn   net.Conn
	stderr *lockedBuffer
	mu     sync.Mutex // 同一会话的请求-响应必须成对，串行化写入
}

// startPlugin 启动插件并完成握手；extraEnv 追加进进程环境。
func startPlugin(t *testing.T, extraEnv ...string) *harness {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "kore.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("监听 UDS 失败: %v", err)
	}
	cmd := exec.Command(buildPlugin(t))
	cmd.Env = pluginEnv(append([]string{
		"KORE_PLUGIN_SOCK=" + sock,
		"KORE_PLUGIN_ID=ssh-guard",
		"KORE_LOG_LEVEL=error",
	}, extraEnv...)...)
	stderr := &lockedBuffer{}
	cmd.Stdout = io.Discard
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		_ = listener.Close()
		t.Fatalf("启动插件失败: %v", err)
	}
	_ = listener.(*net.UnixListener).SetDeadline(time.Now().Add(5 * time.Second))
	conn, err := listener.Accept()
	_ = listener.Close()
	if err != nil {
		_ = cmd.Process.Kill()
		t.Fatalf("接受插件连接失败: %v", err)
	}
	h := &harness{cmd: cmd, conn: conn, stderr: stderr}
	t.Cleanup(func() {
		_ = conn.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
		}
		_, _ = cmd.Process.Wait()
	})
	handshake(t, h)
	return h
}

// helloResult 与插件侧握手响应结构一致。
type helloResult struct {
	OK       bool   `json:"ok"`
	Protocol string `json:"protocol"`
}

// handshake 读 kore.hello 并按插件自己的 ID/ReqID 回 ok=true（回显不一致会被插件拒绝）。
func handshake(t *testing.T, h *harness) {
	t.Helper()
	env := readEnvelope(t, h.conn)
	request, ok := env.(*pluginapi.Request)
	if !ok {
		t.Fatalf("握手首帧类型是 %T，不是 request", env)
	}
	if request.Method != "kore.hello" {
		t.Fatalf("握手首帧=%q，期望 kore.hello", request.Method)
	}
	result, err := json.Marshal(helloResult{OK: true, Protocol: pluginapi.Protocol})
	if err != nil {
		t.Fatalf("序列化握手结果失败: %v", err)
	}
	response := &pluginapi.Response{Type: pluginapi.TypeResponse, ID: request.ID, ReqID: request.ReqID, Result: result}
	if err := pluginapi.WriteJSON(h.conn, response); err != nil {
		t.Fatalf("回握手响应失败: %v", err)
	}
}

// readEnvelope 读一帧并解码成 request / response。
func readEnvelope(t *testing.T, conn net.Conn) any {
	t.Helper()
	if err := conn.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("设置读超时失败: %v", err)
	}
	payload, err := pluginapi.ReadFrame(conn, pluginapi.MaxFrameSize)
	if err != nil {
		t.Fatalf("读取帧失败: %v", err)
	}
	env, err := pluginapi.DecodeFrame(payload)
	if err != nil {
		t.Fatalf("解码帧失败: %v", err)
	}
	return env
}

var reqSeq atomic.Int64

// call 发一个请求并读回响应；rawParams 原样作为 params 发送（空串表示不带 params）。
func (h *harness) call(t *testing.T, method, rawParams string) *pluginapi.Response {
	t.Helper()
	h.mu.Lock()
	defer h.mu.Unlock()
	reqID := fmt.Sprintf("boundary-%d", reqSeq.Add(1))
	request := &pluginapi.Request{
		Type:   pluginapi.TypeRequest,
		ID:     "id-" + reqID,
		ReqID:  reqID,
		Method: method,
	}
	if rawParams != "" {
		request.Params = json.RawMessage(rawParams)
	}
	if err := pluginapi.WriteJSON(h.conn, request); err != nil {
		t.Fatalf("写请求 %s 失败: %v", method, err)
	}
	env := readEnvelope(t, h.conn)
	response, ok := env.(*pluginapi.Response)
	if !ok {
		t.Fatalf("帧类型是 %T，不是 response", env)
	}
	if response.ReqID != reqID {
		t.Fatalf("响应 req_id=%q 与请求 %q 不配对", response.ReqID, reqID)
	}
	return response
}

// shutdown 断言 kore.shutdown 回 {"ok":true} 且进程以 0 退出。
func (h *harness) shutdown(t *testing.T) {
	t.Helper()
	var result struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(requireOK(t, h.call(t, "kore.shutdown", "")), &result); err != nil {
		t.Fatalf("shutdown 结果解析失败: %v", err)
	}
	if !result.OK {
		t.Fatalf("shutdown 结果 ok=false")
	}
	done := make(chan error, 1)
	go func() { done <- h.cmd.Wait() }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("优雅退出后进程仍报错: %v（stderr: %s）", err, h.stderr.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown 后进程未在 5s 内退出")
	}
}

// requireOK 断言响应成功并返回 result。
func requireOK(t *testing.T, resp *pluginapi.Response) json.RawMessage {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("期望成功，实际错误 %s: %s", resp.Error.Code, resp.Error.Message)
	}
	return resp.Result
}

// errorDetail 是本插件错误 detail 的稳定字段。
type errorDetail struct {
	Hint       string `json:"hint"`
	RootAction string `json:"root_action"`
}

// requireError 断言错误码与文案片段，并返回解析后的 detail。
func requireError(t *testing.T, resp *pluginapi.Response, code string, contains ...string) errorDetail {
	t.Helper()
	if resp.Error == nil {
		t.Fatalf("期望错误 %s，实际成功: %s", code, resp.Result)
	}
	if resp.Error.Code != code {
		t.Fatalf("错误码=%q，期望 %q（message: %s）", resp.Error.Code, code, resp.Error.Message)
	}
	for _, want := range contains {
		if !strings.Contains(resp.Error.Message, want) {
			t.Fatalf("错误文案=%q，期望包含 %q", resp.Error.Message, want)
		}
	}
	var detail errorDetail
	if len(resp.Error.Detail) > 0 {
		if err := json.Unmarshal(resp.Error.Detail, &detail); err != nil {
			t.Fatalf("detail 解析失败: %v（原文 %s）", err, resp.Error.Detail)
		}
	}
	return detail
}

// writeRawFrame 只写 4 字节长度前缀，用于注入超限帧头（不实际发送帧体）。
func writeRawFrame(t *testing.T, conn net.Conn, size uint32) {
	t.Helper()
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], size)
	if _, err := conn.Write(hdr[:]); err != nil {
		t.Fatalf("写帧头失败: %v", err)
	}
}

// waitExit 在给定时限内等待进程退出，返回 (是否按时退出, Wait 错误)。
func waitExit(cmd *exec.Cmd, timeout time.Duration) (bool, error) {
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return true, err
	case <-time.After(timeout):
		return false, nil
	}
}

// isExitError 断言进程异常退出（被信号杀死或以非 0 码退出）。
func isExitError(err error) bool {
	var exitErr *exec.ExitError
	return errors.As(err, &exitErr)
}
