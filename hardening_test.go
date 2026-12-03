package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// hardeningChan 是 apply/rollback 单测用的内存替身（不碰真实 UDS / root 通道）。
type hardeningChan struct {
	writeCalls  []fileWriteCall
	deleteCalls []fileDeleteCall
	writeErr    error
	deleteErr   error
	exitCode    int
}

type fileWriteCall struct {
	action, name, content string
}

type fileDeleteCall struct {
	action, name string
}

func (c *hardeningChan) write(action, name, content string) (rootActionOutput, error) {
	c.writeCalls = append(c.writeCalls, fileWriteCall{action, name, content})
	return rootActionOutput{ExitCode: c.exitCode}, c.writeErr
}

func (c *hardeningChan) del(action, name string) (rootActionOutput, error) {
	c.deleteCalls = append(c.deleteCalls, fileDeleteCall{action, name})
	return rootActionOutput{ExitCode: c.exitCode}, c.deleteErr
}

func parseHardeningResult(t *testing.T, resp *pluginapi.Response, target any) {
	t.Helper()
	if resp.Error != nil {
		t.Fatalf("调用失败: %+v", resp.Error)
	}
	if err := json.Unmarshal(resp.Result, target); err != nil {
		t.Fatalf("解析结果失败: %v, raw=%s", err, string(resp.Result))
	}
}

// stubSSHDChecks 替换 sshd 探针与删除通道，让单测脱离真实 /etc/ssh 与宿主 sshd。
func stubSSHDChecks(t *testing.T, validate, effective sshdCheckResult, del fileDeleteFunc) {
	t.Helper()
	oldValidate, oldEffective, oldDelete := sshdValidateDrop, sshdEffectiveDump, guardFileDelete
	sshdValidateDrop = func(string) sshdCheckResult { return validate }
	sshdEffectiveDump = func() sshdCheckResult { return effective }
	if del != nil {
		guardFileDelete = del
	}
	t.Cleanup(func() {
		sshdValidateDrop, sshdEffectiveDump, guardFileDelete = oldValidate, oldEffective, oldDelete
	})
}

// stubDropInSnapshot 替换写入前快照，避免读到宿主真实 drop-in。
func stubDropInSnapshot(t *testing.T, content []byte, existed, readable bool) {
	t.Helper()
	old := snapshotDropInFile
	snapshotDropInFile = func() ([]byte, bool, bool) { return content, existed, readable }
	t.Cleanup(func() { snapshotDropInFile = old })
}

// TestApplyReusesSuggestRenderAndWritesDropIn 证明 apply 只经 file_write 通道写、文本与 suggest 同源。
func TestApplyReusesSuggestRenderAndWritesDropIn(t *testing.T) {
	stubCurrentConfig(t, "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication yes\n", nil)
	stubSSHDChecks(t,
		sshdCheckResult{Supported: true, ExitCode: 0},
		sshdCheckResult{Supported: true, ExitCode: 0,
			Output: "passwordauthentication no\nmaxauthtries 3\npermitrootlogin prohibit-password\n"},
		nil)
	stubDropInSnapshot(t, nil, false, true)
	ch := &hardeningChan{}
	oldWrite := guardFileWrite
	guardFileWrite = ch.write
	t.Cleanup(func() { guardFileWrite = oldWrite })
	params := json.RawMessage(`{"disable_password_auth":true,"max_auth_tries":3}`)
	resp := invoke(t, "ssh-guard.apply-hardening", "r-apply", params)
	var got hardeningApplyResult
	parseHardeningResult(t, resp, &got)
	if !got.Applied || got.File != dropInDir()+dropInFileName || got.Action != rootActionSSHDWrite {
		t.Fatalf("结果形状不符: %+v", got)
	}
	if len(ch.writeCalls) != 1 {
		t.Fatalf("dispatch 受控写调用次数=%d，期望 1", len(ch.writeCalls))
	}
	call := ch.writeCalls[0]
	if call.action != rootActionSSHDWrite || call.name != dropInFileName {
		t.Fatalf("写请求形状=%+v", call)
	}
	sug := invokeSuggest(t, `{"disable_password_auth":true,"max_auth_tries":3}`)
	if call.content != sug.ConfigText {
		t.Fatalf("apply 正文与 suggest.config_text 不同源：\napply=%q\nsuggest=%q", call.content, sug.ConfigText)
	}
	if !strings.Contains(call.content, "PasswordAuthentication no") || !strings.Contains(call.content, "MaxAuthTries 3") {
		t.Fatalf("渲染内容缺关键指令：%q", call.content)
	}
	if !strings.Contains(got.ReloadHint, "不重载") || !strings.Contains(got.SessionHint, "密钥") {
		t.Fatalf("结果缺不重载/密钥会话提示：%+v", got)
	}
	if !got.Verified || !strings.Contains(got.VerifyNote, "sshd -T") || !strings.Contains(got.Precheck, "sshd -t") {
		t.Fatalf("结果缺真实 sshd 校验证据：%+v", got)
	}
	if pluginapi.DefaultFileWriteOptions().SSHD.MaxDirectives <= 0 {
		t.Fatal("pluginapi v0.4.0 应导出 SSHD 策略")
	}
}

// TestApplyFailClosed 空建议 / 越界参数 / 通道不可用 / 非零退出码都必须拒绝且不写。
func TestApplyFailClosed(t *testing.T) {
	stubCurrentConfig(t, "", os.ErrNotExist)
	stubSSHDChecks(t,
		sshdCheckResult{Supported: true, ExitCode: 0},
		sshdCheckResult{Supported: true, ExitCode: 0, Output: "passwordauthentication no\n"},
		nil)
	cases := []struct {
		name   string
		params string
		call   fileWriteFunc
	}{
		{"空建议", `{}`, func(string, string, string) (rootActionOutput, error) {
			t.Fatal("不应调用通道")
			return rootActionOutput{}, nil
		}},
		{"端口越界", `{"port":70000}`, func(string, string, string) (rootActionOutput, error) {
			t.Fatal("不应调用通道")
			return rootActionOutput{}, nil
		}},
		{"通道未注入", `{"disable_password_auth":true}`, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp := &pluginapi.Response{Type: pluginapi.TypeResponse}
			perr := handleApplyHardening(json.RawMessage(c.params), c.call, resp)
			if perr == nil {
				t.Fatal("期望拒绝，实际成功")
			}
			if resp.Result != nil {
				t.Fatal("拒绝时不应有结果体")
			}
		})
	}
	ch := &hardeningChan{exitCode: 3}
	resp := &pluginapi.Response{Type: pluginapi.TypeResponse}
	if perr := handleApplyHardening(json.RawMessage(`{"disable_password_auth":true}`), ch.write, resp); perr == nil || perr.Code != pluginapi.E_UPSTREAM {
		t.Fatalf("非零退出码应 E_UPSTREAM，得到 %+v", perr)
	}
}

// TestApplyPrecheckFailureDoesNotWrite 写前 sshd -t 非零必须零写入、零回滚。
func TestApplyPrecheckFailureDoesNotWrite(t *testing.T) {
	stubCurrentConfig(t, "", os.ErrNotExist)
	stubSSHDChecks(t,
		sshdCheckResult{Supported: true, ExitCode: 255, Output: `unsupported option "maybe"`},
		sshdCheckResult{Supported: true, ExitCode: 0}, nil)
	ch := &hardeningChan{}
	resp := &pluginapi.Response{Type: pluginapi.TypeResponse}
	perr := handleApplyHardening(json.RawMessage(`{"disable_password_auth":true}`), ch.write, resp)
	if perr == nil || perr.Code != pluginapi.E_UPSTREAM {
		t.Fatalf("写前校验失败应 E_UPSTREAM，得到 %+v", perr)
	}
	if len(ch.writeCalls) != 0 || resp.Result != nil {
		t.Fatalf("写前校验失败不得写入或产生结果体：calls=%d result=%s", len(ch.writeCalls), string(resp.Result))
	}
	if !strings.Contains(string(perr.Detail), "unsupported option") {
		t.Fatalf("detail 应带 sshd 原始输出：%s", string(perr.Detail))
	}
}

// TestApplyVerifyMismatchRollsBackByDelete 写后生效值不符 → 原本不存在则受控删除并报错。
func TestApplyVerifyMismatchRollsBackByDelete(t *testing.T) {
	stubCurrentConfig(t, "", os.ErrNotExist)
	ch := &hardeningChan{}
	stubSSHDChecks(t,
		sshdCheckResult{Supported: true, ExitCode: 0},
		sshdCheckResult{Supported: true, ExitCode: 0, Output: "maxauthtries 6\n"},
		ch.del)
	stubDropInSnapshot(t, nil, false, true)
	oldWrite := guardFileWrite
	guardFileWrite = ch.write
	t.Cleanup(func() { guardFileWrite = oldWrite })
	resp := &pluginapi.Response{Type: pluginapi.TypeResponse}
	perr := handleApplyHardening(json.RawMessage(`{"max_auth_tries":3}`), ch.write, resp)
	if perr == nil || perr.Code != pluginapi.E_UPSTREAM {
		t.Fatalf("复核不一致应 E_UPSTREAM，得到 %+v", perr)
	}
	if !strings.Contains(perr.Message, "已自动回滚") || !strings.Contains(perr.Message, "maxauthtries") {
		t.Fatalf("错误体应说明已回滚与差异：%+v", perr)
	}
	if len(ch.deleteCalls) != 1 || ch.deleteCalls[0].name != dropInFileName || ch.deleteCalls[0].action != rootActionSSHDDelete {
		t.Fatalf("应调用一次受控删除：%+v", ch.deleteCalls)
	}
	if !strings.Contains(string(perr.Detail), `"rolled_back":true`) {
		t.Fatalf("detail 应标记 rolled_back=true：%s", string(perr.Detail))
	}
}

// TestApplyVerifyMismatchRestoresOriginal 写前已有可读 drop-in → 复核失败必须写回原字节而非删除。
func TestApplyVerifyMismatchRestoresOriginal(t *testing.T) {
	stubCurrentConfig(t, "", os.ErrNotExist)
	original := []byte("# 原配置\nMaxAuthTries 9\n")
	ch := &hardeningChan{}
	stubSSHDChecks(t,
		sshdCheckResult{Supported: true, ExitCode: 0},
		sshdCheckResult{Supported: true, ExitCode: 0, Output: "maxauthtries 6\n"},
		ch.del)
	stubDropInSnapshot(t, original, true, true)
	oldWrite := guardFileWrite
	guardFileWrite = ch.write
	t.Cleanup(func() { guardFileWrite = oldWrite })
	resp := &pluginapi.Response{Type: pluginapi.TypeResponse}
	perr := handleApplyHardening(json.RawMessage(`{"max_auth_tries":3}`), ch.write, resp)
	if perr == nil || perr.Code != pluginapi.E_UPSTREAM {
		t.Fatalf("复核不一致应 E_UPSTREAM，得到 %+v", perr)
	}
	if len(ch.deleteCalls) != 0 {
		t.Fatalf("已有原文件时不得删除：%+v", ch.deleteCalls)
	}
	if len(ch.writeCalls) != 2 {
		t.Fatalf("应写入新片段再写回原字节，实际 %d 次：%+v", len(ch.writeCalls), ch.writeCalls)
	}
	if ch.writeCalls[1].content != string(original) {
		t.Fatalf("恢复内容不是原字节：%q", ch.writeCalls[1].content)
	}
}

// TestApplyVerifyUnreadableOriginalDoesNotDelete 原 drop-in 不可读时不得自动删除（防破坏原配置）。
func TestApplyVerifyUnreadableOriginalDoesNotDelete(t *testing.T) {
	stubCurrentConfig(t, "", os.ErrNotExist)
	ch := &hardeningChan{}
	stubSSHDChecks(t,
		sshdCheckResult{Supported: true, ExitCode: 0},
		sshdCheckResult{Supported: true, ExitCode: 0, Output: "maxauthtries 6\n"},
		ch.del)
	stubDropInSnapshot(t, nil, true, false)
	resp := &pluginapi.Response{Type: pluginapi.TypeResponse}
	perr := handleApplyHardening(json.RawMessage(`{"max_auth_tries":3}`), ch.write, resp)
	if perr == nil || perr.Code != pluginapi.E_UPSTREAM {
		t.Fatalf("回滚失败应 E_UPSTREAM，得到 %+v", perr)
	}
	if len(ch.deleteCalls) != 0 {
		t.Fatalf("不可读原文件不得删除：%+v", ch.deleteCalls)
	}
	if !strings.Contains(perr.Message, "回滚未完成") {
		t.Fatalf("错误体应明示回滚未完成：%+v", perr)
	}
}

// TestApplyVerifySkippedWhenSSHDMissing sshd 缺失时如实标注跳过，不伪造 verified。
func TestApplyVerifySkippedWhenSSHDMissing(t *testing.T) {
	stubCurrentConfig(t, "", os.ErrNotExist)
	stubSSHDChecks(t,
		sshdCheckResult{Reason: "未找到 /usr/sbin/sshd，无法执行 sshd -t"},
		sshdCheckResult{Reason: "未找到 /usr/sbin/sshd，无法执行 sshd -T"},
		nil)
	stubDropInSnapshot(t, nil, false, true)
	ch := &hardeningChan{}
	resp := &pluginapi.Response{Type: pluginapi.TypeResponse}
	if perr := handleApplyHardening(json.RawMessage(`{"max_auth_tries":3}`), ch.write, resp); perr != nil {
		t.Fatalf("sshd 缺失不应阻断写入：%+v", perr)
	}
	var got hardeningApplyResult
	parseHardeningResult(t, resp, &got)
	if got.Verified || !strings.Contains(got.Precheck, "跳过") || !strings.Contains(got.VerifyNote, "跳过") {
		t.Fatalf("sshd 缺失应如实标注跳过：%+v", got)
	}
}

// ledgerChan 是通用账本回滚调用面的内存替身（不碰真实 UDS / root 通道）。
type ledgerChan struct {
	req  ledgerRequest
	res  ledgerResponse
	err  error
	call int
}

func (c *ledgerChan) ledger(req ledgerRequest) (ledgerResponse, error) {
	c.call++
	c.req = req
	return c.res, c.err
}

func rollbackParams(confirm string) json.RawMessage {
	b, _ := json.Marshal(rollbackHardeningParams{Confirm: confirm})
	return b
}

// TestRollbackUsesLedgerRootAction 回滚必须经通用 ledger-rollback-execute 通道：
// action_id / op / confirm / target_prefix 四项显式断言；不再读 KORE_STATE_DIR/changes.jsonl。
func TestRollbackUsesLedgerRootAction(t *testing.T) {
	// 故意把 KORE_STATE_DIR 指向毒路径：新链路不得再依赖它（D2 坏链路已断）。
	t.Setenv("KORE_STATE_DIR", "/nonexistent-should-never-be-read")
	ch := &ledgerChan{res: ledgerResponse{
		Executed: true,
		Ledger: &ledgerResult{
			Found: true, Outcome: ledgerOutcomeApplied, PurgeKind: "file.restore",
			Hint: "回滚已完成。", Summary: "sshd-dropin-write",
		},
	}}
	resp := &pluginapi.Response{Type: pluginapi.TypeResponse}
	if perr := handleRollbackHardening(rollbackParams("admin-one-time-token"), ch.ledger, resp); perr != nil {
		t.Fatalf("回滚失败: %+v", perr)
	}
	if ch.call != 1 {
		t.Fatalf("ledger 调用次数=%d，期望 1", ch.call)
	}
	if ch.req.ActionID != ledgerActionExecute || ch.req.Op != ledgerOpExecute {
		t.Fatalf("ledger 请求动作形状=%+v", ch.req)
	}
	if ch.req.Confirm != "admin-one-time-token" {
		t.Fatalf("confirm 未转发：%+v", ch.req)
	}
	// D4：target_prefix 必须是无尾斜杠的规范绝对路径（内核 validatePurgePath 要求
	// filepath.Clean(path)==path）。dropInDir() 本身仍带尾斜杠供文件拼接用，
	// 但发给内核的收口范围必须规范化，否则 400 E_INVALID。
	wantPrefix := filepath.Clean(dropInDir())
	if strings.HasSuffix(ch.req.TargetPrefix, "/") {
		t.Fatalf("target_prefix 带尾斜杠会被内核拒绝：%q", ch.req.TargetPrefix)
	}
	if ch.req.TargetPrefix != wantPrefix || filepath.Clean(ch.req.TargetPrefix) != ch.req.TargetPrefix {
		t.Fatalf("target_prefix=%q，期望规范值 %q", ch.req.TargetPrefix, wantPrefix)
	}
	// HasPrefix 收口范围不变：规范化前缀仍命中 apply 账本里的真实 drop-in 路径。
	if !strings.HasPrefix(dropInDir()+dropInFileName, ch.req.TargetPrefix) {
		t.Fatalf("规范化 target_prefix 不再覆盖 drop-in 文件：prefix=%q file=%q",
			ch.req.TargetPrefix, dropInDir()+dropInFileName)
	}
	var got hardeningRollbackResult
	parseHardeningResult(t, resp, &got)
	if !got.RolledBack || got.LedgerPurgeOp != "file.restore" || !strings.Contains(got.Hint, "重载") {
		t.Fatalf("回滚结果不符: %+v", got)
	}
	if got.File != dropInDir()+dropInFileName || !strings.Contains(got.Operation, ledgerActionExecute) {
		t.Fatalf("回滚结果路径/动作不符: %+v", got)
	}
}

// TestRollbackConfirmRequired 缺 confirm / 空白 confirm 都显式拒绝且不打内核。
func TestRollbackConfirmRequired(t *testing.T) {
	params := []json.RawMessage{
		nil,
		json.RawMessage(`{}`),
		json.RawMessage(`{"confirm":"   "}`),
	}
	for _, raw := range params {
		ch := &ledgerChan{}
		resp := &pluginapi.Response{Type: pluginapi.TypeResponse}
		perr := handleRollbackHardening(raw, ch.ledger, resp)
		if perr == nil || perr.Code != pluginapi.E_UNAUTHORIZED {
			t.Fatalf("params=%s 期望 E_UNAUTHORIZED，得到 %+v", string(raw), perr)
		}
		if ch.call != 0 {
			t.Fatalf("缺令牌不得调用内核账本通道：%s", string(raw))
		}
		if resp.Result != nil {
			t.Fatalf("拒绝时不应有结果体：%s", string(raw))
		}
	}
}

// TestRollbackInvalidParams 非对象 params 显式 E_INVALID，同样不打内核、不伪造成功。
func TestRollbackInvalidParams(t *testing.T) {
	for _, raw := range []json.RawMessage{json.RawMessage(`"not-object"`), json.RawMessage(`[1,2]`)} {
		ch := &ledgerChan{}
		resp := &pluginapi.Response{Type: pluginapi.TypeResponse}
		perr := handleRollbackHardening(raw, ch.ledger, resp)
		if perr == nil || perr.Code != pluginapi.E_INVALID {
			t.Fatalf("params=%s 期望 E_INVALID，得到 %+v", string(raw), perr)
		}
		if ch.call != 0 || resp.Result != nil {
			t.Fatalf("非法 params 不得调用内核或产生结果体：%s", string(raw))
		}
	}
}

// TestRollbackKernelFailuresNotFaked 内核 not_found / rejected_unsafe / failed /
// 协议错误(code+hint) 均显式报错，绝不伪造 rolled_back=true。
func TestRollbackKernelFailuresNotFaked(t *testing.T) {
	cases := []struct {
		name     string
		res      ledgerResponse
		err      error
		wantCode string
		wantHint string
	}{
		{"not_found", ledgerResponse{Executed: false, Ledger: &ledgerResult{
			Outcome: ledgerOutcomeNotFound, Hint: "没有找到可回滚的变更，未做任何改动。"}},
			nil, pluginapi.E_NOTFOUND, "没有找到可回滚的变更"},
		{"rejected_unsafe", ledgerResponse{Executed: false, Ledger: &ledgerResult{
			Outcome: ledgerOutcomeRejectedUnsafe, Hint: "回滚信息不安全，未做任何改动。"}},
			nil, pluginapi.E_INVALID, "回滚信息不安全"},
		{"failed", ledgerResponse{Executed: false, Ledger: &ledgerResult{
			Outcome: ledgerOutcomeFailed, Hint: "回滚失败，目标可能仍保持原样。"}},
			nil, pluginapi.E_UPSTREAM, "回滚失败"},
		{"executed_mismatch", ledgerResponse{Executed: false, Ledger: &ledgerResult{
			Outcome: ledgerOutcomeApplied}}, nil, pluginapi.E_UPSTREAM, ""},
		{"nil_ledger", ledgerResponse{Executed: true}, nil, pluginapi.E_INTERNAL, ""},
		{"protocol_error", ledgerResponse{}, &rootActionProtocolError{
			Code: pluginapi.E_UPSTREAM, Message: "回滚执行失败", Hint: "请检查目标文件与备份"},
			pluginapi.E_UPSTREAM, "请检查目标文件与备份"},
		{"transport_error", ledgerResponse{}, errors.New("UDS dial failed"),
			pluginapi.E_INTERNAL, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ch := &ledgerChan{res: c.res, err: c.err}
			resp := &pluginapi.Response{Type: pluginapi.TypeResponse}
			perr := handleRollbackHardening(rollbackParams("token"), ch.ledger, resp)
			if perr == nil || perr.Code != c.wantCode {
				t.Fatalf("期望 %s，得到 %+v", c.wantCode, perr)
			}
			if resp.Result != nil {
				t.Fatalf("内核失败时不得伪造结果体：%s", string(resp.Result))
			}
			if c.wantHint != "" && !strings.Contains(string(perr.Detail), c.wantHint) {
				t.Fatalf("内核 hint 未透传：detail=%s，want=%q", string(perr.Detail), c.wantHint)
			}
		})
	}
}

// TestRollbackLedgerClientWiring 通过 UDS 假内核验证 ledgerFunc 真实请求体与
// 内核 code+hint 的透传（端到端覆盖 rootaction_client.go 的 ledger 调用面）。
func TestRollbackLedgerClientWiring(t *testing.T) {
	var got ledgerRequest
	socket := startKernelSocket(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/plugins/ssh-guard/root-action" || r.Method != http.MethodPost {
			t.Errorf("路径/方法不符：%s %s", r.Method, r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer test-token" {
			t.Errorf("bearer 缺失：%q", r.Header.Get("Authorization"))
		}
		var body ledgerRequest
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("解析请求失败：%v", err)
		}
		got = body
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"executed":true,"ledger":{"found":true,"entry_count":1,"outcome":"applied","purge_kind":"file.restore","hint":"回滚已完成。"}}`))
	}))
	setKernelEnv(t, socket)
	call := ledgerFuncFromEnv()
	if call == nil {
		t.Fatal("ledgerFuncFromEnv 在无通道时不应为 nil（测试已注入 UDS 环境）")
	}
	resp := &pluginapi.Response{Type: pluginapi.TypeResponse}
	if perr := handleRollbackHardening(rollbackParams("e2e-token"), call, resp); perr != nil {
		t.Fatalf("回滚失败: %+v", perr)
	}
	if got.ActionID != ledgerActionExecute || got.Op != ledgerOpExecute || got.Confirm != "e2e-token" {
		t.Fatalf("内核实收请求不符：%+v", got)
	}
	// D4：UDS 假内核同样断言收到规范化 target_prefix（无尾斜杠、Clean 自等），
	// 与 fake ledgerFunc 断言口径一致，覆盖 rootaction_client.go 的真实请求体。
	if strings.HasSuffix(got.TargetPrefix, "/") || filepath.Clean(got.TargetPrefix) != got.TargetPrefix {
		t.Fatalf("内核实收 target_prefix 非规范值：%q", got.TargetPrefix)
	}
	if got.TargetPrefix != filepath.Clean(dropInDir()) {
		t.Fatalf("内核实收 target_prefix=%q，期望 %q", got.TargetPrefix, filepath.Clean(dropInDir()))
	}
	var result hardeningRollbackResult
	parseHardeningResult(t, resp, &result)
	if !result.RolledBack || result.LedgerPurgeOp != "file.restore" {
		t.Fatalf("端到端结果不符：%+v", result)
	}
}
