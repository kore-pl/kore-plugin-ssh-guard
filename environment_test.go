package main

import (
	"encoding/json"
	"strings"
	"testing"
)

// stubEnvironmentProbes 替换 environment 的全部探针，避免触碰宿主 sshd/systemctl/配置。
func stubEnvironmentProbes(t *testing.T, sshd sshdEnvInfo, svc serviceEnvInfo, main mainConfigEnv, dump sshdCheckResult) {
	t.Helper()
	oldSSHD, oldUnit, oldMain, oldDump := probeSSHDBinary, probeSSHDUnit, readMainSSHDConfig, sshdEffectiveDump
	probeSSHDBinary = func() sshdEnvInfo { return sshd }
	probeSSHDUnit = func() serviceEnvInfo { return svc }
	readMainSSHDConfig = func() mainConfigEnv { return main }
	sshdEffectiveDump = func() sshdCheckResult { return dump }
	t.Cleanup(func() {
		probeSSHDBinary, probeSSHDUnit = oldSSHD, oldUnit
		readMainSSHDConfig, sshdEffectiveDump = oldMain, oldDump
	})
}

// TestEnvironmentAggregatesReadOnlyFacts 证明 environment 汇总 D1/D3/D5/D10 且只读。
func TestEnvironmentAggregatesReadOnlyFacts(t *testing.T) {
	include := true
	stubEnvironmentProbes(t,
		sshdEnvInfo{Found: true, Path: "/usr/sbin/sshd", Version: "OpenSSH_10.2p1 Ubuntu", TestSupported: true, DumpSupported: true},
		serviceEnvInfo{Unit: "ssh", Active: true, State: "active"},
		mainConfigEnv{Path: mainSSHDConfigPath, Readable: true, IncludePresent: &include},
		sshdCheckResult{Supported: true, ExitCode: 0, Output: "port 22\npasswordauthentication no\nmaxauthtries 3\n" +
			"permitrootlogin no\npubkeyauthentication yes\nkbdinteractiveauthentication yes\n"},
	)
	resp := invoke(t, "ssh-guard.environment", "r-env", nil)
	var got environmentResult
	if err := json.Unmarshal(resp.Result, &got); err != nil {
		t.Fatalf("解析结果失败：%v raw=%s", err, string(resp.Result))
	}
	if !got.SSHD.Found || !strings.Contains(got.SSHD.Version, "OpenSSH_10.2") || !got.SSHD.TestSupported {
		t.Fatalf("D1 版本探测不符：%+v", got.SSHD)
	}
	if !got.Service.Active || got.Service.Unit != "ssh" || got.Service.State != "active" {
		t.Fatalf("D5 服务状态不符：%+v", got.Service)
	}
	if !got.MainConfig.Readable || got.MainConfig.IncludePresent == nil || !*got.MainConfig.IncludePresent {
		t.Fatalf("D3 主配置/Include 不符：%+v", got.MainConfig)
	}
	if got.ListeningPort != "22" || got.Effective["passwordauthentication"] != "no" || got.Effective["maxauthtries"] != "3" {
		t.Fatalf("D3 生效配置不符：port=%q eff=%+v", got.ListeningPort, got.Effective)
	}
	if got.Control.Supported || !strings.Contains(got.Control.Reason, "ADR-0073") {
		t.Fatalf("D5 必须显式声明不支持启停并给原因：%+v", got.Control)
	}
	if !strings.Contains(got.UpgradeHint, "apt") && !strings.Contains(got.UpgradeHint, "dnf") {
		t.Fatalf("D10 升级提示缺失：%q", got.UpgradeHint)
	}
	if _, leaked := got.Effective["usepam"]; leaked {
		t.Fatalf("生效配置只应回显固定子集，实际包含 usepam：%+v", got.Effective)
	}
}

// TestEnvironmentDegradesWithoutSSHD sshd 缺失 / sshd -T 不可用 / 主配置不可读时如实降级。
func TestEnvironmentDegradesWithoutSSHD(t *testing.T) {
	stubEnvironmentProbes(t,
		sshdEnvInfo{Found: false},
		serviceEnvInfo{Unit: "ssh|sshd", State: "unknown", Note: "未找到 systemctl"},
		mainConfigEnv{Path: mainSSHDConfigPath, Readable: false, Note: "权限不足"},
		sshdCheckResult{Reason: "未找到 /usr/sbin/sshd，无法执行 sshd -T"},
	)
	resp := invoke(t, "ssh-guard.environment", "r-env-missing", nil)
	var got environmentResult
	if err := json.Unmarshal(resp.Result, &got); err != nil {
		t.Fatalf("解析结果失败：%v", err)
	}
	if got.SSHD.Found || got.Effective != nil {
		t.Fatalf("sshd 缺失时不得伪造版本/生效配置：%+v", got)
	}
	if !strings.Contains(got.Note, "未找到 sshd") || !strings.Contains(got.Note, "sshd -T") {
		t.Fatalf("降级说明缺失：%q", got.Note)
	}
	if got.MainConfig.Readable || got.Service.Active {
		t.Fatalf("不可读/未知状态不得伪造：%+v / %+v", got.MainConfig, got.Service)
	}
}

// TestParseEffectiveSSHD 同键取首值、大小写归一、空行忽略。
func TestParseEffectiveSSHD(t *testing.T) {
	out := "Port 22\n\nMaxAuthTries 6\nport 2222\nPasswordAuthentication yes\n"
	got := parseEffectiveSSHD(out)
	if got["port"] != "22" || got["maxauthtries"] != "6" || got["passwordauthentication"] != "yes" {
		t.Fatalf("解析结果不符：%+v", got)
	}
	if _, ok := got["maxauthtries "]; ok {
		t.Fatalf("键未规范化：%+v", got)
	}
}
