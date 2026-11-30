// 边界用例：加固落盘协议层的边界值（异常输入 / 非法输入；资源耗尽上限）。
//
// ssh-guard 的 apply-hardening 把片段经内核受控写落到 /etc/ssh/sshd_config.d/，实际
// 落盘前要过两道协议校验（都在 kore/pkg/pluginapi，插件只依赖这两个入口，不 import internal）：
//  1. 文件写层：单层文件名长度上限 128 字符；正文上限取「动作 max_bytes 与协议硬顶
//     256 KiB 的较小值」——插件声明的 max_bytes=65536 就是它自己的上限；
//  2. sshd 片段层：指令数上限 128 条、单条参数上限 4 项、单 token 上限 1024 字符。
//
// 这些边界一旦被越过 1 个字节/1 个字符就必须**拒绝**，且错误文案能定位到具体边界；
// 恰好等于上限时必须**接受**（否则正常加固会被误拒）。本文件只做纯内存校验，
// 不触碰 /etc/ssh、不跑 sshd -t、不需要 root 或网络。
package boundary

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/pengtang1024/kore/pkg/pluginapi"
)

// sshdDropInDecl 返回与 info.json 一致的 sshd drop-in 声明（max_bytes=65536，类别硬顶 256 KiB）。
func sshdDropInDecl() *pluginapi.FileWrite {
	return &pluginapi.FileWrite{
		PrefixClass:   "sshd.config.d",
		Mode:          "0644",
		ContentPolicy: "sshd.dropin.v1",
		MaxBytes:      64 << 10,
	}
}

// paddedFragment 生成恰好 size 字节的合法 sshd 片段：固定三条 allowlist 指令 + 整行注释填充。
// 注释行只用来凑长度（校验器会跳过整行 # 注释），保证「边界靠长度触发、不靠语法触发」。
func paddedFragment(t *testing.T, size int) []byte {
	t.Helper()
	base := "# kore-ssh-guard 边界夹具\nPasswordAuthentication no\nPermitRootLogin no\nMaxAuthTries 3\n"
	if size <= len(base) {
		t.Fatalf("目标长度 %d 小于夹具基线 %d 字节", size, len(base))
	}
	var b strings.Builder
	b.WriteString(base)
	remain := size - len(base)
	for remain > 0 {
		if remain == 1 {
			b.WriteString("\n") // 单独一个换行：空行在校验器里被跳过。
			remain = 0
			continue
		}
		lineLen := remain
		if lineLen > 128 {
			lineLen = 128
		}
		b.WriteString("#")
		b.WriteString(strings.Repeat("k", lineLen-2))
		b.WriteString("\n")
		remain -= lineLen
	}
	if got := b.Len(); got != size {
		t.Fatalf("夹具长度=%d 字节，期望 %d", got, size)
	}
	return []byte(b.String())
}

// TestBoundaryDropInNameLength 文件名长度上限：128 字符接受、129 字符拒绝。
func TestBoundaryDropInNameLength(t *testing.T) {
	decl := sshdDropInDecl()
	prefix, suffix := "kore-ssh-guard-", ".conf"

	// 恰好 128 字符：必须接受（正常名字留足余量，但边界本身不能误拒）。
	name128 := prefix + strings.Repeat("a", 128-len(prefix)-len(suffix)) + suffix
	if len(name128) != 128 {
		t.Fatalf("夹具文件名长度=%d，期望 128", len(name128))
	}
	if err := pluginapi.ValidateFileWriteName("ssh-guard", decl, name128); err != nil {
		t.Fatalf("128 字符文件名被拒（边界应接受）：%v", err)
	}

	// 129 字符：超 1 个字符必须拒绝，且文案点明 128 上限。
	name129 := prefix + strings.Repeat("a", 129-len(prefix)-len(suffix)) + suffix
	err := pluginapi.ValidateFileWriteName("ssh-guard", decl, name129)
	if err == nil {
		t.Fatalf("129 字符文件名未被拒绝：%q", name129)
	}
	if !strings.Contains(err.Error(), "文件名超过 128 个字符") {
		t.Fatalf("129 字符文件名的错误文案=%q，期望包含 128 上限", err.Error())
	}

	// 插件实际使用的 drop-in 名必须仍然合法（防止边界收紧误伤真实写入名）。
	if err := pluginapi.ValidateFileWriteName("ssh-guard", decl, "kore-ssh-guard-hardening.conf"); err != nil {
		t.Fatalf("真实 drop-in 文件名被拒：%v", err)
	}
}

// TestBoundaryFileWriteContentLimits 正文上限：动作上限 64 KiB 与协议硬顶 256 KiB 的
// 「恰好 / 超 1 字节」两侧都要成立。
func TestBoundaryFileWriteContentLimits(t *testing.T) {
	decl := sshdDropInDecl()

	// 动作自收紧上限 64 KiB：恰好通过。
	if err := pluginapi.ValidateFileWriteContent(decl, paddedFragment(t, 64<<10), pluginapi.DefaultFileWriteOptions()); err != nil {
		t.Fatalf("恰好 65536 字节被拒（边界应接受）：%v", err)
	}
	// 超 1 字节：拒绝并点明本动作上限。
	err := pluginapi.ValidateFileWriteContent(decl, paddedFragment(t, 64<<10+1), pluginapi.DefaultFileWriteOptions())
	if err == nil {
		t.Fatal("65537 字节未被拒绝")
	}
	if !strings.Contains(err.Error(), "正文 65537 字节超过本动作上限 65536") {
		t.Fatalf("超限文案=%q，期望点明 65537/65536", err.Error())
	}

	// 协议硬顶 256 KiB：声明 MaxBytes=0 时取类别默认上限，恰好 262144 字节通过。
	class := pluginapi.FileWritePrefixClasses["sshd.config.d"]
	if class.MaxBytes != 256<<10 {
		t.Fatalf("sshd.config.d 类别上限=%d，期望协议硬顶 262144", class.MaxBytes)
	}
	hardCap := sshdDropInDecl()
	hardCap.MaxBytes = 0
	if err := pluginapi.ValidateFileWriteContent(hardCap, paddedFragment(t, 256<<10), pluginapi.DefaultFileWriteOptions()); err != nil {
		t.Fatalf("恰好 262144 字节被拒（协议硬顶应接受）：%v", err)
	}
	// 超 1 字节：拒绝并点明 262144。
	err = pluginapi.ValidateFileWriteContent(hardCap, paddedFragment(t, 256<<10+1), pluginapi.DefaultFileWriteOptions())
	if err == nil {
		t.Fatal("262145 字节未被拒绝")
	}
	if !strings.Contains(err.Error(), "正文 262145 字节超过本动作上限 262144") {
		t.Fatalf("协议硬顶超限文案=%q，期望点明 262145/262144", err.Error())
	}

	// 空正文必须拒绝（不能拿"空片段"当成功写入）。
	if err := pluginapi.ValidateFileWriteContent(decl, nil, pluginapi.DefaultFileWriteOptions()); err == nil ||
		!strings.Contains(err.Error(), "正文不能为空") {
		t.Fatalf("空正文校验结果=%v，期望「正文不能为空」", err)
	}
}

// TestBoundarySSHDValidatorLimits sshd 片段校验器的三个结构上限：指令数 128、
// 参数个数 4、单 token 1024 字符。
func TestBoundarySSHDValidatorLimits(t *testing.T) {
	policy := pluginapi.DefaultSSHDPolicy()
	validate := func(content string) error {
		return pluginapi.ValidateSSHDropinFragment([]byte(content), policy)
	}

	// 指令数：128 条接受、129 条拒绝。
	if err := validate(strings.Repeat("PasswordAuthentication no\n", 128)); err != nil {
		t.Fatalf("128 条指令被拒（边界应接受）：%v", err)
	}
	err := validate(strings.Repeat("PasswordAuthentication no\n", 129))
	if err == nil {
		t.Fatal("129 条指令未被拒绝")
	}
	if !strings.Contains(err.Error(), "sshd 片段指令数超过 128 条") {
		t.Fatalf("指令数超限文案=%q，期望点明 128", err.Error())
	}

	// 参数个数：4 项以内进入 allowlist 精确个数校验，5 项由 maxSSHDArgs 直接拒绝。
	err = validate("PasswordAuthentication no yes no no\n")
	if err == nil || !strings.Contains(err.Error(), "必须恰好 1 个参数（当前 4）") {
		t.Fatalf("4 参数校验结果=%v，期望「必须恰好 1 个参数（当前 4）」", err)
	}
	err = validate("PasswordAuthentication no yes no no no\n")
	if err == nil || !strings.Contains(err.Error(), "的参数过多（最多 4 项）") {
		t.Fatalf("5 参数校验结果=%v，期望「参数过多（最多 4 项）」", err)
	}

	// token 长度：1024 字符不触发 token 上限，1025 字符必须被 token 上限拒绝。
	longOK := "PasswordAuthentication " + strings.Repeat("9", 1024) + "\n"
	if err := validate(longOK); err == nil || strings.Contains(err.Error(), "token 超过") {
		t.Fatalf("1024 字符 token 被 token 上限拒绝：%v", err)
	}
	longBad := "PasswordAuthentication " + strings.Repeat("9", 1025) + "\n"
	err = validate(longBad)
	if err == nil || !strings.Contains(err.Error(), "token 超过 1024 个字符") {
		t.Fatalf("1025 字符 token 校验结果=%v，期望 token 上限拒绝", err)
	}
}

// TestBoundarySSHDEmptyAndLineEndings 空文件 / 纯注释 / CRLF / 裸 CR / 非 UTF-8 的边界。
func TestBoundarySSHDEmptyAndLineEndings(t *testing.T) {
	policy := pluginapi.DefaultSSHDPolicy()
	validate := func(content []byte) error {
		return pluginapi.ValidateSSHDropinFragment(content, policy)
	}

	// 空文件与纯注释文件都没有可生效指令：必须拒绝（否则等于写入一个"看起来成功"的空片段）。
	for _, tc := range []struct {
		name    string
		content []byte
	}{
		{"空文件", nil},
		{"只有换行", []byte("\n\n")},
		{"纯注释", []byte("# 只有注释\n# 没有指令\n")},
	} {
		err := validate(tc.content)
		if err == nil || !strings.Contains(err.Error(), "sshd 片段至少需要一个 allowlist 指令") {
			t.Fatalf("%s 校验结果=%v，期望「至少需要一个 allowlist 指令」", tc.name, err)
		}
	}

	// CRLF 换行必须接受（Windows 编辑器保存的片段不算非法输入）。
	if err := validate([]byte("PasswordAuthentication no\r\nPermitRootLogin no\r\n")); err != nil {
		t.Fatalf("CRLF 片段被拒：%v", err)
	}

	// 行内裸 CR 属于控制字符：拒绝，避免校验器与 sshd 对行边界理解不一致。
	err := validate([]byte("PasswordAuthentication no\rPermitRootLogin no\n"))
	if err == nil || !strings.Contains(err.Error(), "非法控制字符") {
		t.Fatalf("裸 CR 校验结果=%v，期望「非法控制字符」", err)
	}

	// 非 UTF-8 字节：拒绝（先 UTF-8 再语法，避免按字节解析出歧义文本）。
	err = validate([]byte{0xff, '\n'})
	if err == nil || !strings.Contains(err.Error(), "必须是合法 UTF-8") {
		t.Fatalf("非 UTF-8 片段校验结果=%v，期望「必须是合法 UTF-8」", err)
	}
}

// TestBoundaryTargetPrefixClean 目标目录的尾斜杠口径：声明 target 必须逐字等于类别目录
// （带尾斜杠），而发往内核的 target_prefix 必须是无尾斜杠的 filepath.Clean 规范值，
// 且 Clean 幂等、前缀仍能覆盖实际 drop-in 文件路径。
func TestBoundaryTargetPrefixClean(t *testing.T) {
	class, ok := pluginapi.FileWritePrefixClasses["sshd.config.d"]
	if !ok {
		t.Fatal("sshd.config.d 类别不存在")
	}
	decl := sshdDropInDecl()

	// 声明层：target 必须逐字等于类别目录（带尾斜杠）。
	if err := pluginapi.ValidateFileWriteTarget(decl, class.Dir); err != nil {
		t.Fatalf("类别目录 %q 作为 target 被拒：%v", class.Dir, err)
	}
	cleaned := filepath.Clean(class.Dir)
	if err := pluginapi.ValidateFileWriteTarget(decl, cleaned); err == nil {
		t.Fatalf("规范化后的 %q 被当成合法声明 target：声明必须逐字使用类别目录", cleaned)
	}

	// 请求层：Clean 去掉尾斜杠，且幂等（D4：内核 validatePurgePath 要求 Clean(path)==path）。
	if strings.HasSuffix(cleaned, "/") {
		t.Fatalf("filepath.Clean(%q)=%q 仍带尾斜杠", class.Dir, cleaned)
	}
	if filepath.Clean(cleaned) != cleaned {
		t.Fatalf("filepath.Clean 不幂等：%q → %q", cleaned, filepath.Clean(cleaned))
	}
	dropInFile := class.Dir + "kore-ssh-guard-hardening.conf"
	if cleaned+"/" != class.Dir {
		t.Fatalf("Clean 后前缀 %q 与类别目录 %q 不再等价", cleaned+"/", class.Dir)
	}
	if !strings.HasPrefix(dropInFile, cleaned+"/") {
		t.Fatalf("target_prefix=%q 不覆盖实际写入路径 %q", cleaned, dropInFile)
	}
}
