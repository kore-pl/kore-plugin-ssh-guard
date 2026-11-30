package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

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
)

// guardFileWrite 是内核受控写调用面；guardLedger 是内核通用账本回滚调用面。
// nil = 通道未注入。与 guardRootAction 同口径的注入点，便于单测替身（不碰真实 root 通道）。
var (
	guardFileWrite fileWriteFunc = fileWriteFuncFromEnv()
	guardLedger    ledgerFunc    = ledgerFuncFromEnv()
)

// hardeningHintDetail 是错误 detail 的机器可读形状（显式定形，G-24）。
type hardeningHintDetail struct {
	Hint       string `json:"hint"`
	RootAction string `json:"root_action,omitempty"`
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
	if call == nil {
		return hardeningRootUnavailable(rootActionSSHDWrite)
	}
	out, err := call(rootActionSSHDWrite, dropInFileName, content)
	if err != nil {
		return hardeningChannelError(rootActionSSHDWrite, err)
	}
	if out.ExitCode != 0 {
		return &pluginapi.Error{Code: pluginapi.E_UPSTREAM,
			Message: fmt.Sprintf("受控写 %s 失败（exit_code=%d）：%s", rootActionSSHDWrite, out.ExitCode, strings.TrimSpace(out.Stderr)),
			Detail:  hardeningDetail(rootActionSSHDWrite, "查看内核审计与变更账本确认是否落盘；失败不要盲目重试覆盖。")}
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
	})
	return nil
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
