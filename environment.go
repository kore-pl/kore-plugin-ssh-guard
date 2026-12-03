package main

import (
	"os"
	"os/exec"
	"strconv"
	"strings"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// environment 是 ssh-guard 的只读环境盘点（D1 发现版本 / D3 配置 / D5 启停 / D10 升级）。
//
// 定位（宝塔/1Panel 运维面）：先让管理员看清「装的什么版本、服务在不在跑、当前生效值、
// 主配置是否 Include drop-in、升级走什么路径」，再决定是否加固。
// 本方法**不写任何文件、不启停服务**：sshd 是受保护 unit（ADR-0073），start/stop/restart
// 不在本插件范围；control_supported 恒 false 并给出原因，绝不伪造「可控」。
const mainSSHDConfigPath = "/etc/ssh/sshd_config"

// environment 探针注入点：单测可整体替换，不依赖宿主 sshd/systemctl。
var (
	probeSSHDBinary    = probeSSHDExecutable
	probeSSHDUnit      = probeSSHDService
	readMainSSHDConfig = probeMainSSHDConfig
)

// sshdEnvInfo 是 sshd 可执行文件与能力探测结果。
type sshdEnvInfo struct {
	Found         bool   `json:"found"`
	Path          string `json:"path,omitempty"`
	Version       string `json:"version,omitempty"`
	TestSupported bool   `json:"test_supported"`
	DumpSupported bool   `json:"dump_supported"`
}

// serviceEnvInfo 是 sshd 服务状态（只读探测，不控制）。
type serviceEnvInfo struct {
	Unit   string `json:"unit,omitempty"`
	Active bool   `json:"active"`
	State  string `json:"state"`
	Note   string `json:"note,omitempty"`
}

// mainConfigEnv 是主配置可读性与 Include 检测结果。
type mainConfigEnv struct {
	Path           string `json:"path"`
	Readable       bool   `json:"readable"`
	IncludePresent *bool  `json:"include_present,omitempty"`
	Note           string `json:"note,omitempty"`
}

// controlEnv 显式声明启停/重载是否受支持。
type controlEnv struct {
	Supported bool   `json:"supported"`
	Reason    string `json:"reason,omitempty"`
}

// environmentResult 是 ssh-guard.environment 的结构化结果。
type environmentResult struct {
	SSHD          sshdEnvInfo       `json:"sshd"`
	Service       serviceEnvInfo    `json:"service"`
	Effective     map[string]string `json:"effective,omitempty"`
	MainConfig    mainConfigEnv     `json:"main_config"`
	ListeningPort string            `json:"listening_port,omitempty"`
	Control       controlEnv        `json:"control"`
	UpgradeHint   string            `json:"upgrade_hint,omitempty"`
	Note          string            `json:"note,omitempty"`
}

// effectiveKeys 是 environment 回显的生效配置子集（只读、与加固项对齐）。
var effectiveKeys = []string{
	"port", "passwordauthentication", "permitrootlogin",
	"pubkeyauthentication", "maxauthtries", "kbdinteractiveauthentication",
}

// handleEnvironment 汇总 sshd 版本、服务状态、生效配置、主配置 Include 与升级提示。
func handleEnvironment(response *pluginapi.Response) *pluginapi.Error {
	res := environmentResult{
		MainConfig: mainConfigEnv{Path: mainSSHDConfigPath},
		Control: controlEnv{
			Supported: false,
			Reason: "sshd 是受保护服务（ADR-0073）：本插件只读盘点与写 drop-in，不执行 start/stop/restart/reload；" +
				"需要生效请由运维在确认密钥会话可用后自行 reload。",
		},
	}
	res.SSHD = probeSSHDBinary()
	res.Service = probeSSHDUnit()
	res.MainConfig = readMainSSHDConfig()

	dump := sshdEffectiveDump()
	if !dump.Supported {
		res.Note = joinNote(res.Note, "未取得生效配置："+dump.Reason)
	} else if dump.ExitCode != 0 {
		res.Note = joinNote(res.Note, "sshd -T 失败（exit_code="+strconv.Itoa(dump.ExitCode)+"）："+truncateText(dump.Output, 300))
	} else {
		all := parseEffectiveSSHD(dump.Output)
		res.Effective = pickEffective(all)
		res.ListeningPort = all["port"]
	}
	if !res.SSHD.Found {
		res.Note = joinNote(res.Note, "未找到 sshd 可执行文件：无法确认版本与生效配置，可能不是 OpenSSH 服务器。")
	}
	if res.MainConfig.Readable && res.MainConfig.IncludePresent != nil && !*res.MainConfig.IncludePresent {
		res.Note = joinNote(res.Note, "主配置未见 Include /etc/ssh/sshd_config.d/*.conf：drop-in 不会生效，请先补齐 Include。")
	}
	res.UpgradeHint = "升级 sshd 请走发行版包管理器（Debian/Ubuntu: apt install --only-upgrade openssh-server；" +
		"RHEL 系: dnf update openssh-server），升级后先 sshd -t 再 reload；本插件不自动升级、不重启 sshd。"
	response.Result = encode(res)
	return nil
}

// pickEffective 按固定键序回显生效子集，避免 sshd -T 输出顺序影响可读性。
func pickEffective(all map[string]string) map[string]string {
	out := make(map[string]string, len(effectiveKeys))
	for _, k := range effectiveKeys {
		if v, ok := all[k]; ok {
			out[k] = v
		}
	}
	return out
}

// probeSSHDExecutable 探测 sshd 路径与版本（D1）。
func probeSSHDExecutable() sshdEnvInfo {
	info := sshdEnvInfo{Path: sshdBinary}
	if _, err := os.Stat(sshdBinary); err != nil {
		path, lookErr := exec.LookPath("sshd")
		if lookErr != nil {
			return info
		}
		info.Path = path
	}
	info.Found = true
	info.TestSupported = true
	info.DumpSupported = true
	if code, out, err := runSSHDProbe(sshdBinary, "-V"); err == nil && code == 0 {
		info.Version = firstOutputLine(out)
	}
	return info
}

// probeSSHDService 只读探测 sshd 服务状态：依次尝试 ssh / sshd 两个 unit 名。
func probeSSHDService() serviceEnvInfo {
	info := serviceEnvInfo{State: "unknown"}
	systemctl, err := exec.LookPath("systemctl")
	if err != nil {
		info.Unit = "ssh|sshd"
		info.Note = "未找到 systemctl：无法确认服务状态（容器/非 systemd 环境）"
		return info
	}
	for _, unit := range []string{"ssh", "sshd"} {
		code, out, err := runSSHDProbe(systemctl, "is-active", unit)
		if err != nil {
			info.Note = "systemctl is-active 执行失败：" + err.Error()
			return info
		}
		state := strings.TrimSpace(out)
		if code == 0 && state == "active" {
			info.Unit = unit
			info.Active = true
			info.State = "active"
			return info
		}
		if info.Unit == "" && state != "" && state != "inactive" && state != "unknown" {
			info.Unit = unit
			info.State = state
		}
	}
	if info.Unit == "" {
		info.Unit = "ssh|sshd"
		info.State = "inactive"
	}
	return info
}

// probeMainSSHDConfig 检测主配置可读性与 sshd_config.d Include 是否出现。
func probeMainSSHDConfig() mainConfigEnv {
	res := mainConfigEnv{Path: mainSSHDConfigPath}
	text, err := os.ReadFile(mainSSHDConfigPath)
	if err != nil {
		res.Note = "主配置不可读（" + err.Error() + "）：插件以非 root 运行，通常只能读 0644 的 sshd_config"
		return res
	}
	res.Readable = true
	present := strings.Contains(strings.ToLower(string(text)), "include ") &&
		strings.Contains(strings.ToLower(string(text)), "sshd_config.d")
	res.IncludePresent = &present
	return res
}

func firstOutputLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return strings.TrimSpace(s[:i])
	}
	return strings.TrimSpace(s)
}
