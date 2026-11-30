// 本文件是故障注入用例的共享装置（与 fault_test.go 同包，全部黑盒）：
//   - startPluginEnv：真二进制 + UDS 握手，可追加进程环境变量（注入 root-action 通道三要素）；
//   - call / shutdown：按 req_id 配对的请求与优雅退出断言；
//   - kernelStub：模拟内核 UDS 上的 root-action HTTP 端点，按脚本回状态码与响应体，
//     用于注入磁盘满（ENOSPC）、权限拒绝（E_UNAUTHORIZED）等通道侧故障。
//
// 不联网、不碰真实 /etc、不要求 root：所有宿主能力都停在内核通道边界上。
package fault_test

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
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

// callSeq 生成进程内唯一的 req_id，保证"响应与请求一一对应"能被断言。
var callSeq atomic.Int64

// pluginEnv 继承当前环境，但剔除所有 KORE_* 变量：用例要自己决定注入哪些，
// 避免父进程残留的 KORE_KERNEL_SOCK / KORE_PLUGIN_TOKEN 把通道意外打开。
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

// lockedBuffer 是并发安全的 stderr 捕获（插件进程在跑的时候读它不会触发 -race）。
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

// startPluginEnv 启动插件进程并读到 kore.hello 首帧；extraEnv 追加进进程环境。
func startPluginEnv(t *testing.T, extraEnv ...string) (*pluginHarness, *lockedBuffer) {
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
	h := &pluginHarness{cmd: cmd, conn: conn}
	t.Cleanup(func() {
		_ = conn.Close()
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
		}
		_, _ = cmd.Process.Wait()
	})
	handshakeHello(t, h)
	return h, stderr
}

// handshakeHello 读插件发出的 kore.hello，并按**它自己的**请求 id / req_id 回 ok=true。
//
// 注意：同包既有的 replyHello 把响应 id 固定成 "id-r1"，而插件每次随机生成请求 id，
// 握手会被握手侧的 ID 回显校验拒绝（插件随即退出）——既有 fault 用例靠"预期退出/被杀"
// 掩盖了这一点。本装置必须回显真实 id，才能拿到一个活着的会话。
func handshakeHello(t *testing.T, h *pluginHarness) {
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
	response := &pluginapi.Response{
		Type:   pluginapi.TypeResponse,
		ID:     request.ID,
		ReqID:  request.ReqID,
		Result: result,
	}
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

// call 发一条业务请求并读回配对的响应；params 为空串表示不带 params。
func (h *pluginHarness) call(t *testing.T, method, params string) *pluginapi.Response {
	t.Helper()
	reqID := fmt.Sprintf("r-%s-%d", strings.NewReplacer(".", "-", "_", "-").Replace(method), callSeq.Add(1))
	req := &pluginapi.Request{Type: pluginapi.TypeRequest, ID: "id-" + reqID, ReqID: reqID, Method: method}
	if params != "" {
		req.Params = json.RawMessage(params)
	}
	if err := pluginapi.WriteJSON(h.conn, req); err != nil {
		t.Fatalf("写请求 %s 失败: %v", method, err)
	}
	env := readEnvelope(t, h.conn)
	resp, ok := env.(*pluginapi.Response)
	if !ok {
		t.Fatalf("期望 response，实得 %T", env)
	}
	if resp.ReqID != reqID {
		t.Fatalf("响应 req_id=%q 与请求 %q 不匹配（帧串包）", resp.ReqID, reqID)
	}
	return resp
}

// shutdown 发 kore.shutdown 并断言进程以 0 码退出（协议层优雅退出）。
func shutdown(t *testing.T, h *pluginHarness) {
	t.Helper()
	resp := h.call(t, "kore.shutdown", "")
	if resp.Error != nil {
		t.Fatalf("kore.shutdown 返回错误: %+v", resp.Error)
	}
	if string(resp.Result) != `{"ok":true}` {
		t.Fatalf("kore.shutdown 结果=%s，期望 {\"ok\":true}", resp.Result)
	}
	if err := h.cmd.Wait(); err != nil {
		t.Fatalf("shutdown 后退出码非 0: %v", err)
	}
}

// requireError 断言响应带指定错误码，且可读文案包含全部片段。
func requireError(t *testing.T, resp *pluginapi.Response, wantCode string, wantTexts ...string) *pluginapi.Error {
	t.Helper()
	if resp.Error == nil {
		t.Fatalf("期望错误 %s，实得成功 result=%s", wantCode, resp.Result)
	}
	if resp.Error.Code != wantCode {
		t.Fatalf("错误码=%q，期望 %q（message=%q）", resp.Error.Code, wantCode, resp.Error.Message)
	}
	for _, want := range wantTexts {
		if !strings.Contains(resp.Error.Message, want) {
			t.Fatalf("错误文案=%q，期望包含 %q", resp.Error.Message, want)
		}
	}
	if len(resp.Result) != 0 {
		t.Fatalf("错误响应不应带 result：%s", resp.Result)
	}
	return resp.Error
}

// requireOK 断言响应成功（无错误且 result 非空）。
func requireOK(t *testing.T, resp *pluginapi.Response) json.RawMessage {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("期望成功，实得错误 %s: %s", resp.Error.Code, resp.Error.Message)
	}
	if len(resp.Result) == 0 {
		t.Fatal("成功响应缺少 result")
	}
	return resp.Result
}

// errorDetail 是插件错误 Detail 的机器可读形状（hint + root_action）。
type errorDetail struct {
	Hint       string `json:"hint"`
	RootAction string `json:"root_action"`
}

// requireDetail 断言错误 Detail 带可操作 hint（用户按提示能自救），返回解析后的结构。
func requireDetail(t *testing.T, e *pluginapi.Error) errorDetail {
	t.Helper()
	if len(e.Detail) == 0 {
		t.Fatalf("错误 %s 缺少 detail（必须带可操作 hint）", e.Code)
	}
	detail := errorDetail{}
	if err := json.Unmarshal(e.Detail, &detail); err != nil {
		t.Fatalf("错误 detail 解析失败: %v（原文 %s）", err, e.Detail)
	}
	if strings.TrimSpace(detail.Hint) == "" {
		t.Fatalf("错误 detail.hint 为空：%s", e.Detail)
	}
	return detail
}

// kernelCall 是内核 root-action 桩收到的一次请求（路径 / 身份 / 请求体）。
type kernelCall struct {
	Path string
	Auth string
	Body map[string]any
}

// kernelStub 是内核 UDS 上的 root-action HTTP 端点替身：记录请求 + 按脚本回响应。
// 只服务故障注入，不模拟内核的真实鉴权与账本逻辑。
type kernelStub struct {
	socket  string
	mu      sync.Mutex
	calls   []kernelCall
	respond func(kernelCall) (int, string)
}

// startKernelStub 启动内核桩；respond 返回 HTTP 状态码与响应体。
func startKernelStub(t *testing.T, respond func(kernelCall) (int, string)) *kernelStub {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "kernel.sock")
	listener, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatalf("监听内核桩 UDS 失败: %v", err)
	}
	stub := &kernelStub{socket: sock, respond: respond}
	server := &http.Server{Handler: http.HandlerFunc(stub.handle), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = server.Serve(listener) }()
	t.Cleanup(func() { _ = server.Close() })
	return stub
}

func (k *kernelStub) handle(w http.ResponseWriter, r *http.Request) {
	body := map[string]any{}
	_ = json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body)
	call := kernelCall{Path: r.URL.Path, Auth: r.Header.Get("Authorization"), Body: body}
	k.mu.Lock()
	k.calls = append(k.calls, call)
	k.mu.Unlock()
	status, text := k.respond(call)
	if text == "" {
		text = "{}"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, text)
}

// recorded 返回桩收到的全部请求快照。
func (k *kernelStub) recorded() []kernelCall {
	k.mu.Lock()
	defer k.mu.Unlock()
	return append([]kernelCall(nil), k.calls...)
}

// channelEnv 返回把 root-action 通道指向内核桩所需的三要素环境变量。
func channelEnv(stub *kernelStub, token string) []string {
	return []string{
		"KORE_KERNEL_SOCK=" + stub.socket,
		"KORE_PLUGIN_TOKEN=" + token,
	}
}
