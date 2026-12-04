package boundary

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// TestEnvironmentRealHostProcess 真机跑插件进程本身（非单测替身）验证 environment：
// 真实 sshd 版本、真实 systemctl 状态、真实 sshd -T 生效配置与主配置 Include 检测。
// 无 sshd 的 CI 环境跳过，不伪造「已验证」。
func TestEnvironmentRealHostProcess(t *testing.T) {
	if _, err := os.Stat("/usr/sbin/sshd"); err != nil {
		t.Skip("宿主无 /usr/sbin/sshd，跳过真机 environment 验证")
	}
	h := startPlugin(t, "KORE_PLUGIN_DATA="+t.TempDir())
	defer h.shutdown(t)

	raw := requireOK(t, h.call(t, "ssh-guard.environment", ""))
	var got struct {
		SSHD struct {
			Found   bool   `json:"found"`
			Path    string `json:"path"`
			Version string `json:"version"`
		} `json:"sshd"`
		Service struct {
			Unit   string `json:"unit"`
			Active bool   `json:"active"`
			State  string `json:"state"`
		} `json:"service"`
		Effective  map[string]string `json:"effective"`
		MainConfig struct {
			Readable       bool  `json:"readable"`
			IncludePresent *bool `json:"include_present"`
		} `json:"main_config"`
		ListeningPort string `json:"listening_port"`
		Control       struct {
			Supported bool   `json:"supported"`
			Reason    string `json:"reason"`
		} `json:"control"`
		UpgradeHint string `json:"upgrade_hint"`
		Note        string `json:"note"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("解析 environment 结果失败：%v raw=%s", err, string(raw))
	}
	if !got.SSHD.Found || !strings.Contains(got.SSHD.Version, "OpenSSH") {
		t.Fatalf("真机 sshd 版本探测失败：%+v note=%q", got.SSHD, got.Note)
	}
	if got.Control.Supported || !strings.Contains(got.Control.Reason, "ADR-0073") {
		t.Fatalf("启停能力必须显式不支持并给原因：%+v", got.Control)
	}
	if got.UpgradeHint == "" {
		t.Fatal("升级提示为空（D10）")
	}
	if got.MainConfig.Readable && len(got.Effective) == 0 {
		t.Fatalf("主配置可读但未取到 sshd -T 生效配置：note=%q", got.Note)
	}
	if got.MainConfig.Readable && got.ListeningPort == "" {
		t.Fatalf("主配置可读但未取到监听端口：note=%q", got.Note)
	}
	include := "unknown"
	if got.MainConfig.IncludePresent != nil {
		include = "false"
		if *got.MainConfig.IncludePresent {
			include = "true"
		}
	}
	t.Logf("sshd=%s unit=%s state=%s port=%s effective=%v include=%s note=%q",
		got.SSHD.Version, got.Service.Unit, got.Service.State, got.ListeningPort, got.Effective,
		include, got.Note)
}
