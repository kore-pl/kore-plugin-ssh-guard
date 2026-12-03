package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// ssh-guard 一键加固：apply 经内核受控写把 suggest 渲染的片段写进 sshd_config.d；
// rollback 经内核 v0.1.12 通用账本回滚 root-action（ledger-rollback-execute）撤销本次
// 写入——账本读取、purge_op 校验、执行与记账全在内核 root 侧完成，插件不再读
// <state>/changes.jsonl（该文件 0600 root，低权插件不可读，D2 坏链路）。
//
// 安全边界（ADR-0060 / ADR-0061 / DESIGN-LEDGER-ROLLBACK）：
//   - 插件进程永不直接写 /etc/ssh；写经 root-action 受控写，回滚经通用账本 root-action；
//   - 应用只写 drop-in，**不 reload / restart sshd**——下次 sshd 重载/重启才生效；
//   - 回滚须由管理员会话签发一次性 confirm 令牌并经 params.confirm 转发；插件不自行签发；
//   - 内核返回 not_found / rejected_unsafe / failed 一律显式报错，不伪造回滚成功。
const (
	rootActionSSHDWrite  = "sshd-dropin-write"
	rootActionSSHDDelete = "sshd-dropin-delete"
	// dropInFileName 是唯一的 drop-in 文件名（类别层强制 kore-ssh-guard- 前缀 + .conf 后缀）。
	dropInFileName = "kore-ssh-guard-hardening.conf"
	// maxDropInContentBytes 与 info.json 的 file_write.max_bytes 一致（插件侧自收紧，
	// 内核侧还会按协议类别与声明独立复核）。
	maxDropInContentBytes = 64 << 10

	// sshd 校验入口与探测超时。sshd 不在内核 RootCommandPolicies 里，
	// 因此校验必须在插件进程内以非 root 只读方式执行（不新增提权形状）。
	defaultSSHDInput   = "/usr/sbin/sshd"
	defaultKeygenInput = "/usr/bin/ssh-keygen"
	sshdCheckKeyName   = ".kore-sshd-check-key"
	sshdProbeTimeout   = 8 * time.Second
)

// guardFileWrite 是内核受控写调用面；guardFileDelete 是受控删除调用面（自动回滚用）；
// guardLedger 是内核通用账本回滚调用面。nil = 通道未注入，便于单测替身。
var (
	guardFileWrite  fileWriteFunc  = fileWriteFuncFromEnv()
	guardFileDelete fileDeleteFunc = fileDeleteFuncFromEnv()
	guardLedger     ledgerFunc     = ledgerFuncFromEnv()

	// sshd 校验三件套，单测可整体替换（不碰真实 sshd / 宿主配置）。
	sshdBinary        = defaultSSHDInput
	sshKeygen         = defaultKeygenInput
	sshdValidateDrop  = validateFragmentWithSSHD
	sshdEffectiveDump = effectiveSSHDConfig
	// snapshotDropInFile 记录写入前 drop-in 状态，单测可替换以脱离真实 /etc/ssh。
	snapshotDropInFile = snapshotDropIn
)

// hardeningHintDetail 是错误 detail 的机器可读形状（显式定形，G-24）。
type hardeningHintDetail struct {
	Hint       string `json:"hint"`
	RootAction string `json:"root_action,omitempty"`
	RolledBack bool   `json:"rolled_back,omitempty"`
}

// hardeningApplyParams 与 suggestParams 同字段：只复用 suggest 的渲染路径。
type hardeningApplyParams = suggestParams

// hardeningApplyResult 是 apply-hardening 的结构化结果（不回显全文，只回路径/哈希/大小）。
type hardeningApplyResult struct {
	Applied     bool       `json:"applied"`
	File        string     `json:"file"`
	Action      string     `json:"action"`
	SHA256      string     `json:"sha256,omitempty"`
	Size        int        `json:"size,omitempty"`
	Diff        []diffItem `json:"diff_from_current,omitempty"`
	Risk        []riskItem `json:"risk"`
	ReloadHint  string     `json:"reload_hint"`
	SessionHint string     `json:"session_hint"`
	Rollback    string     `json:"rollback"`
	// 真实 sshd 校验证据：precheck=写前 sshd -t 结论，verify_note=写后 sshd -T 结论。
	Verified   bool   `json:"verified"`
	VerifyNote string `json:"verify_note,omitempty"`
	Precheck   string `json:"precheck,omitempty"`
	RolledBack bool   `json:"rolled_back"`
}

// hardeningRollbackResult 是 rollback-hardening 的结构化结果。
type hardeningRollbackResult struct {
	RolledBack    bool   `json:"rolled_back"`
	File          string `json:"file"`
	Operation     string `json:"operation"`
	LedgerPurgeOp string `json:"ledger_purge_op"`
	Hint          string `json:"hint"`
}

// handleApplyHardening 把 suggest 渲染的 config_text 经受控写写进 drop-in。
// 写后不 reload：返回的 reload_hint / session_hint 必须在 UI 原文展示。
func handleApplyHardening(raw json.RawMessage, call fileWriteFunc, response *pluginapi.Response) *pluginapi.Error {
	var p hardeningApplyParams
	if len(raw) != 0 && string(raw) != "null" {
		if raw[0] != '{' {
			return invalidParam("params 必须是 JSON 对象")
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return invalidParam("params 解析失败: " + err.Error())
		}
	}
	if p.Port < 0 || p.Port > 65535 {
		return invalidParam("port 必须在 1–65535 之间（0 表示不改端口）")
	}
	if p.MaxAuthTries < 0 || p.MaxAuthTries > 100 {
		return invalidParam("max_auth_tries 必须在 1–100 之间（0 表示不改）")
	}
	if !hasSuggestChange(p) {
		return invalidParam("请至少指定一个加固项（disable_password_auth / disable_root_login / port / max_auth_tries），拒绝写入空建议")
	}
	// 只走 suggest 的渲染函数：apply/suggest 的 config_text 必须逐字节同源。
	content := renderSuggestConfig(p)
	if len(content) > maxDropInContentBytes {
		return invalidParam(fmt.Sprintf("加固片段 %d 字节超过 %d 字节上限", len(content), maxDropInContentBytes))
	}
	// 写前真实语法门：sshd -t 失败则零写入。sshd 不可用时如实标注「跳过」，
	// 不把「工具缺失」伪装成「校验通过」。
	pre := sshdValidateDrop(content)
	precheck := "sshd -t 通过"
	if !pre.Supported {
		precheck = "跳过写前校验：" + pre.Reason
	} else if pre.ExitCode != 0 {
		return &pluginapi.Error{Code: pluginapi.E_UPSTREAM,
			Message: fmt.Sprintf("写前 sshd -t 校验失败（exit_code=%d），未写入任何文件", pre.ExitCode),
			Detail:  hardeningDetail(rootActionSSHDWrite, "sshd 拒绝该片段："+truncateText(pre.Output, 800)+"；请修正加固项后重试。")}
	}
	if call == nil {
		return hardeningRootUnavailable(rootActionSSHDWrite)
	}
	// 记录写入前状态，供写后复核失败时精确回滚（恢复原字节或删除新文件）。
	before, existed, readable := snapshotDropInFile()
	out, err := call(rootActionSSHDWrite, dropInFileName, content)
	if err != nil {
		return hardeningChannelError(rootActionSSHDWrite, err)
	}
	if out.ExitCode != 0 {
		return &pluginapi.Error{Code: pluginapi.E_UPSTREAM,
			Message: fmt.Sprintf("受控写 %s 失败（exit_code=%d）：%s", rootActionSSHDWrite, out.ExitCode, strings.TrimSpace(out.Stderr)),
			Detail:  hardeningDetail(rootActionSSHDWrite, "查看内核审计与变更账本确认是否落盘；失败不要盲目重试覆盖。")}
	}
	verified, verifyNote, rbErr := verifyAndRollback(p, before, existed, readable)
	if rbErr != nil {
		return &pluginapi.Error{Code: pluginapi.E_UPSTREAM,
			Message: "写入后 sshd 生效值复核失败，且自动回滚未完成：" + rbErr.Error(),
			Detail:  hardeningDetail(rootActionSSHDWrite, "请立即调用 rollback-hardening（需管理员一次性令牌）按账本回滚，并保留当前 SSH 会话；不要关闭终端。")}
	}
	if !verified && strings.HasPrefix(verifyNote, "写后") {
		// 复核失败但已成功回滚：不返回 applied=true，避免 UI 误报「加固成功」。
		detail, _ := json.Marshal(hardeningHintDetail{
			Hint:       "drop-in 已恢复写入前状态；请检查主配置 Include 位置或调整加固项后重试。",
			RootAction: rootActionSSHDWrite,
			RolledBack: true,
		})
		return &pluginapi.Error{Code: pluginapi.E_UPSTREAM,
			Message: "写入后复核未通过，已自动回滚：" + verifyNote,
			Detail:  detail}
	}
	_, currentText, readErr := inspectCurrentConfig()
	var diff []diffItem
	if readErr == nil {
		diff = diffFromCurrent(p, currentText)
	}
	response.Result = encode(hardeningApplyResult{
		Applied:     true,
		File:        dropInDir() + dropInFileName,
		Action:      rootActionSSHDWrite,
		Size:        len(content),
		Diff:        diff,
		Risk:        suggestRisks(p),
		ReloadHint:  "应用只写入配置片段，不重载 sshd：新设置下次 sshd 重载/重启后才生效。",
		SessionHint: "请保留当前密钥登录会话、不要关闭终端；另开一个会话验证密钥可登录后再自行 reload。",
		Rollback:    "可在加固面板点「回滚」，由内核按账本记录的结构化回滚动作撤销本次写入（需管理员会话签发的一次性令牌）。",
		Verified:    verified,
		VerifyNote:  verifyNote,
		Precheck:    precheck,
		RolledBack:  false,
	})
	return nil
}

// sshdCheckResult 是一次 sshd 探测的结构化结论；Supported=false 表示工具缺失或无法准备，
// 此时 Reason 必须写明原因，调用方不得把它当作「校验通过」。
type sshdCheckResult struct {
	Supported bool
	ExitCode  int
	Output    string
	Reason    string
}

// runSSHDProbe 以超时方式运行 sshd/ssh-keygen，返回退出码与合并输出。
func runSSHDProbe(bin string, args ...string) (int, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), sshdProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	var buf bytes.Buffer
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	err := cmd.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return -1, buf.String(), fmt.Errorf("执行超时（%s）", sshdProbeTimeout)
	}
	if err == nil {
		return 0, buf.String(), nil
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		return exitErr.ExitCode(), buf.String(), nil
	}
	return -1, buf.String(), err
}

// checkHostKey 生成/复用一个仅供 sshd -t/-T 校验用的临时主机密钥。
// 非 root 执行 sshd 时必须带 -h，否则会因 no hostkeys available 失败。
func checkHostKey() (string, error) {
	dir := strings.TrimSpace(os.Getenv("KORE_PLUGIN_DATA"))
	if dir == "" {
		dir = os.TempDir()
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	key := filepath.Join(dir, sshdCheckKeyName)
	if st, err := os.Stat(key); err == nil && !st.IsDir() {
		return key, nil
	}
	code, out, err := runSSHDProbe(sshKeygen, "-q", "-t", "ed25519", "-N", "", "-f", key)
	if err != nil {
		return "", err
	}
	if code != 0 {
		return "", fmt.Errorf("ssh-keygen exit_code=%d：%s", code, strings.TrimSpace(out))
	}
	return key, nil
}

// validateFragmentWithSSHD 把片段落到插件数据目录的临时文件，跑真实 sshd -t。
func validateFragmentWithSSHD(content string) sshdCheckResult {
	if _, err := os.Stat(sshdBinary); err != nil {
		return sshdCheckResult{Reason: "未找到 " + sshdBinary + "，无法执行 sshd -t"}
	}
	key, err := checkHostKey()
	if err != nil {
		return sshdCheckResult{Reason: "无法准备校验用主机密钥：" + err.Error()}
	}
	f, err := os.CreateTemp(filepath.Dir(key), ".kore-sshd-fragment-*.conf")
	if err != nil {
		return sshdCheckResult{Reason: "无法创建 staging 片段：" + err.Error()}
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err := f.WriteString(content); err != nil {
		f.Close()
		return sshdCheckResult{Reason: "写入 staging 片段失败：" + err.Error()}
	}
	if err := f.Close(); err != nil {
		return sshdCheckResult{Reason: "关闭 staging 片段失败：" + err.Error()}
	}
	code, out, err := runSSHDProbe(sshdBinary, "-t", "-h", key, "-f", name)
	if err != nil {
		return sshdCheckResult{Reason: "sshd -t 无法执行：" + err.Error()}
	}
	return sshdCheckResult{Supported: true, ExitCode: code, Output: out}
}

// effectiveSSHDConfig 对真实 /etc/ssh/sshd_config 跑 sshd -T，读取生效值。
func effectiveSSHDConfig() sshdCheckResult {
	if _, err := os.Stat(sshdBinary); err != nil {
		return sshdCheckResult{Reason: "未找到 " + sshdBinary + "，无法执行 sshd -T"}
	}
	key, err := checkHostKey()
	if err != nil {
		return sshdCheckResult{Reason: "无法准备校验用主机密钥：" + err.Error()}
	}
	code, out, err := runSSHDProbe(sshdBinary, "-T", "-h", key, "-f", "/etc/ssh/sshd_config")
	if err != nil {
		return sshdCheckResult{Reason: "sshd -T 无法执行：" + err.Error()}
	}
	return sshdCheckResult{Supported: true, ExitCode: code, Output: out}
}

// parseEffectiveSSHD 把 sshd -T 的 "key value" 行解析为小写键表（同键取首个）。
func parseEffectiveSSHD(out string) map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, _ := strings.Cut(line, " ")
		key := strings.ToLower(strings.TrimSpace(k))
		if key == "" {
			continue
		}
		if _, exists := m[key]; !exists {
			m[key] = strings.TrimSpace(v)
		}
	}
	return m
}

// expectedEffective 把加固请求翻译成期望的 sshd -T 生效键值。
func expectedEffective(p hardeningApplyParams) map[string]string {
	want := make(map[string]string)
	if p.DisablePasswordAuth {
		want["passwordauthentication"] = "no"
	}
	if p.DisableRootLogin {
		want["permitrootlogin"] = "no"
	}
	if p.Port > 0 {
		want["port"] = strconv.Itoa(p.Port)
	}
	if p.MaxAuthTries > 0 {
		want["maxauthtries"] = strconv.Itoa(p.MaxAuthTries)
	}
	return want
}

// effectiveMismatches 返回「期望 vs 实际」不一致的可读清单（键排序保证稳定）。
func effectiveMismatches(got, want map[string]string) []string {
	keys := make([]string, 0, len(want))
	for k := range want {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out []string
	for _, k := range keys {
		actual, ok := got[k]
		if !ok {
			actual = "(未输出)"
		}
		if actual != want[k] {
			out = append(out, fmt.Sprintf("%s 期望 %s，实际 %s", k, want[k], actual))
		}
	}
	return out
}

// snapshotDropIn 记录写入前的 drop-in 状态：内容、是否存在、是否可读。
// 不可读但存在时禁止自动删除，避免破坏管理员原配置。
func snapshotDropIn() (content []byte, existed, readable bool) {
	path := dropInDir() + dropInFileName
	if _, err := os.Stat(path); err != nil {
		if os.IsNotExist(err) {
			return nil, false, true
		}
		return nil, true, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, true, false
	}
	return b, true, true
}

// rollbackWrittenDropIn 把 drop-in 恢复写入前状态：原本不存在 → 删除；原本存在且可读 → 写回原字节。
func rollbackWrittenDropIn(before []byte, existed, readable bool) error {
	switch {
	case !existed:
		if guardFileDelete == nil {
			return errors.New("受控删除通道未注入")
		}
		out, err := guardFileDelete(rootActionSSHDDelete, dropInFileName)
		if err != nil {
			return err
		}
		if out.ExitCode != 0 {
			return fmt.Errorf("受控删除 exit_code=%d：%s", out.ExitCode, strings.TrimSpace(out.Stderr))
		}
		return nil
	case readable:
		if guardFileWrite == nil {
			return errors.New("受控写通道未注入，无法恢复原 drop-in")
		}
		out, err := guardFileWrite(rootActionSSHDWrite, dropInFileName, string(before))
		if err != nil {
			return err
		}
		if out.ExitCode != 0 {
			return fmt.Errorf("恢复原 drop-in exit_code=%d：%s", out.ExitCode, strings.TrimSpace(out.Stderr))
		}
		return nil
	default:
		return errors.New("原 drop-in 已存在但不可读，未自动删除以免破坏原配置；请经 rollback-hardening 按账本回滚")
	}
}

// verifyAndRollback 写后跑 sshd -T 复核；失败或不一致时自动回滚并返回原因。
// 返回 verified=false 且 note 以「写后」开头表示复核失败（回滚成功时 rbErr=nil）。
func verifyAndRollback(p hardeningApplyParams, before []byte, existed, readable bool) (verified bool, note string, rbErr error) {
	eff := sshdEffectiveDump()
	if !eff.Supported {
		return false, "跳过写后复核：" + eff.Reason, nil
	}
	if eff.ExitCode != 0 {
		rbErr = rollbackWrittenDropIn(before, existed, readable)
		return false, "写后 sshd -T 校验失败：" + truncateText(eff.Output, 500), rbErr
	}
	got := parseEffectiveSSHD(eff.Output)
	want := expectedEffective(p)
	if mism := effectiveMismatches(got, want); len(mism) > 0 {
		rbErr = rollbackWrittenDropIn(before, existed, readable)
		return false, "写后生效值不符：" + strings.Join(mism, "；"), rbErr
	}
	notes := make([]string, 0, len(want))
	for _, k := range sortedKeys(want) {
		notes = append(notes, k+"="+want[k])
	}
	return true, "sshd -T 复核生效：" + strings.Join(notes, "，"), nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// truncateText 截断过长的命令输出，避免错误体过大。
func truncateText(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

// rollbackHardeningParams 只接收管理员会话签发的一次性 confirm 令牌；插件不签发、
// 不读账本、不解释 purge_op——账本读取/校验/执行全在内核 root 侧（D2 链路改造）。
type rollbackHardeningParams struct {
	Confirm string `json:"confirm,omitempty"`
}

// handleRollbackHardening 经内核 v0.1.12 通用 ledger-rollback-execute root-action 回滚。
//
// 请求显式定形（G-24）：action_id=ledger-rollback-execute / op=execute /
// confirm=管理员签发的令牌 / target_prefix=sshd drop-in 目录（内核据此收口范围）。
// 内核失败（not_found / rejected_unsafe / failed，或 HTTP 非 200 带 code+hint）一律
// 显式报错，绝不伪造 rolled_back=true。
func handleRollbackHardening(raw json.RawMessage, call ledgerFunc, response *pluginapi.Response) *pluginapi.Error {
	var p rollbackHardeningParams
	if len(raw) != 0 && string(raw) != "null" {
		if raw[0] != '{' {
			return invalidParam("params 必须是 JSON 对象")
		}
		if err := json.Unmarshal(raw, &p); err != nil {
			return invalidParam("params 解析失败: " + err.Error())
		}
	}
	confirm := strings.TrimSpace(p.Confirm)
	if confirm == "" {
		return ledgerConfirmRequiredError()
	}
	if call == nil {
		return hardeningRootUnavailable(ledgerActionExecute)
	}
	res, err := call(ledgerRequest{
		ActionID: ledgerActionExecute,
		Op:       ledgerOpExecute,
		Confirm:  confirm,
		// D4：内核 validatePurgePath 要求 filepath.Clean(path)==path（防 `..` 绕过），
		// dropInDir() 带尾斜杠会被 Clean 去掉 → 400 E_INVALID。此处规范化后再传；
		// 只收口 target_prefix，不改 dropInDir()（它仍用于拼实际文件写入路径）。
		TargetPrefix: filepath.Clean(dropInDir()),
	})
	if err != nil {
		return ledgerChannelError(err)
	}
	if res.Ledger == nil {
		return &pluginapi.Error{Code: pluginapi.E_INTERNAL,
			Message: "内核通用账本回滚未返回具名账本结果，未执行回滚",
			Detail:  hardeningDetail(ledgerActionExecute, "请确认 kored 版本 >=0.1.12；内核审计可查本次 root-action 的实际状态。")}
	}
	ledger := res.Ledger
	switch ledger.Outcome {
	case ledgerOutcomeApplied, ledgerOutcomeAlreadyAbsent:
		// 仅这两种 outcome 视为成功（再由 executed 复核一次，双门）。
		if !res.Executed {
			return ledgerOutcomeError(*ledger)
		}
	case ledgerOutcomeNotFound, ledgerOutcomeRejectedUnsafe, ledgerOutcomeFailed:
		return ledgerOutcomeError(*ledger)
	default:
		return &pluginapi.Error{Code: pluginapi.E_INTERNAL,
			Message: "内核通用账本回滚返回未知 outcome=" + ledger.Outcome + "，不伪造回滚成功",
			Detail:  hardeningDetail(ledgerActionExecute, "请升级 kored 到 0.1.12 或更高版本后重试。")}
	}
	hint := ledger.Hint
	if hint == "" {
		hint = "回滚已完成。"
	}
	hint += " 回滚只撤销文件内容，不逆转 sshd 进程状态：下次 sshd 重载/重启才读回旧配置。请保留密钥会话，自行确认是否 reload。"
	response.Result = encode(hardeningRollbackResult{
		RolledBack:    true,
		File:          dropInDir() + dropInFileName,
		Operation:     ledgerActionExecute + "/" + ledger.PurgeKind,
		LedgerPurgeOp: ledger.PurgeKind,
		Hint:          hint,
	})
	return nil
}

// ledgerConfirmRequiredError 是「回滚（不可逆动作）缺一次性令牌」的显式拒绝。
func ledgerConfirmRequiredError() *pluginapi.Error {
	detail, _ := json.Marshal(hardeningHintDetail{
		Hint: "先在管理员会话调用 GET /api/v1/plugins/ssh-guard/root-action/" + ledgerActionExecute +
			"/confirm-token 取一次性令牌（5 分钟有效、一次即废），再把它放进本方法的 params.confirm；" +
			"插件只转发、不自行签发。",
		RootAction: ledgerActionExecute,
	})
	return &pluginapi.Error{
		Code:    pluginapi.E_UNAUTHORIZED,
		Message: "回滚是不可逆动作（" + ledgerActionExecute + "），缺少 confirm 一次性令牌，未执行",
		Detail:  detail,
	}
}

// ledgerChannelError 把内核 root-action 错误映射为协议错误：结构化协议错误原样
// 保留内核 code+hint；传输/解码错误保留错误原文归 E_INTERNAL（不吞错、不伪造成功）。
func ledgerChannelError(err error) *pluginapi.Error {
	var protoErr *rootActionProtocolError
	if errors.As(err, &protoErr) {
		code := protoErr.Code
		switch code {
		case pluginapi.E_NOTFOUND, pluginapi.E_INVALID, pluginapi.E_UPSTREAM, pluginapi.E_UNAUTHORIZED,
			pluginapi.E_NEED_ROOT, pluginapi.E_NO_SYSTEMD, pluginapi.E_INTERNAL, pluginapi.E_UNSUPPORTED:
			// 内核协议码原样透传（不吞错）。
		default:
			code = pluginapi.E_INTERNAL
		}
		detail, _ := json.Marshal(hardeningHintDetail{Hint: protoErr.Hint, RootAction: ledgerActionExecute})
		return &pluginapi.Error{
			Code:    code,
			Message: "内核通用账本回滚被拒绝：" + protoErr.Message,
			Detail:  detail,
		}
	}
	return &pluginapi.Error{
		Code:    pluginapi.E_INTERNAL,
		Message: "内核通用账本回滚调用失败：" + err.Error(),
		Detail:  hardeningDetail(ledgerActionExecute, "请查看内核审计确认状态；失败不要盲目重试。"),
	}
}

// ledgerOutcomeError 是内核返回 not_found / rejected_unsafe / failed 时的显式失败，
// 把内核 hint 原样带进 Detail，不伪造回滚成功。
func ledgerOutcomeError(ledger ledgerResult) *pluginapi.Error {
	code := pluginapi.E_UPSTREAM
	switch ledger.Outcome {
	case ledgerOutcomeNotFound:
		code = pluginapi.E_NOTFOUND
	case ledgerOutcomeRejectedUnsafe:
		code = pluginapi.E_INVALID
	case ledgerOutcomeFailed:
		code = pluginapi.E_UPSTREAM
	}
	message := "内核账本回滚未成功（outcome=" + ledger.Outcome + "）"
	if ledger.Summary != "" {
		message += "：" + ledger.Summary
	}
	detail, _ := json.Marshal(hardeningHintDetail{Hint: ledger.Hint, RootAction: ledgerActionExecute})
	return &pluginapi.Error{Code: code, Message: message, Detail: detail}
}

// dropInDir 是协议类别目录的唯一口径（与 info.json root_actions[].target 一致）。
func dropInDir() string { return "/etc/ssh/sshd_config.d/" }

func hardeningDetail(action, hint string) json.RawMessage {
	b, _ := json.Marshal(hardeningHintDetail{Hint: hint, RootAction: action})
	return b
}

func hardeningRootUnavailable(action string) *pluginapi.Error {
	return &pluginapi.Error{Code: needRootCode,
		Message: "此操作需要内核受控文件通道，当前未注入，未改动任何文件",
		Detail:  hardeningDetail(action, "请用 root 启动 kored 并安装启用本插件；插件进程自身永不提权、不直接读写 /etc/ssh。")}
}

func hardeningChannelError(action string, err error) *pluginapi.Error {
	return &pluginapi.Error{Code: pluginapi.E_INTERNAL,
		Message: "内核受控文件通道调用失败：" + err.Error(),
		Detail:  hardeningDetail(action, "请查看内核审计与变更账本确认是否落盘；失败不要盲目重试。")}
}
