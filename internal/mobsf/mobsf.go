// Package mobsf parses MobSF static analysis JSON reports and refuses
// FairPlay-encrypted iOS archives before and after scanning (ADR 0033,
// ADR 0116). Reports are untrusted input (threat model T7): size is capped,
// strings are stripped of control characters, and raw secret strings from
// MobSF's secrets bucket are never echoed into reports.
package mobsf

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

// MaxSize is the largest MobSF JSON report accepted, in bytes (50 MiB, ADR 0116).
const MaxSize = 50 << 20

// SkipClassPrefixes lists the exact 26 class path prefixes that MobSF v4.7.1
// skips during decompiled Android code analysis (mobsf/MobSF/settings.py).
var SkipClassPrefixes = []string{
	"android/arch",
	"android/content/",
	"android/support/",
	"androidx",
	"com/amazon/identity/",
	"com/android/",
	"com/crashlytics/android",
	"com/facebook",
	"com/google/",
	"com/instabug",
	"com/squareup",
	"com/twitter/",
	"io/fabric/sdk",
	"io/flutter/",
	"kotlin/",
	"kotlinx/",
	"oauth/signpost",
	"okhttp/",
	"okhttp2/",
	"okhttp3/",
	"org/apache/",
	"org/bouncycastle",
	"org/chromium/",
	"org/jetbrains/",
	"org/spongycastle",
	"twitter4j/",
}

// SkippedPackagePrefix reports the MobSF SKIP_CLASS_PATH entry matching
// packageName, or "" if the app's own classes are not under a skipped prefix.
func SkippedPackagePrefix(packageName string) string {
	slash := strings.Trim(strings.ReplaceAll(strings.TrimSpace(packageName), ".", "/"), "/")
	if slash == "" {
		return ""
	}
	withSlash := slash + "/"
	for _, p := range SkipClassPrefixes {
		if strings.HasSuffix(p, "/") {
			if strings.HasPrefix(withSlash, p) {
				return p
			}
			continue
		}
		if strings.HasPrefix(slash, p) {
			return p
		}
	}
	return ""
}

// Options control conversion from MobSF JSON into SiegeKit findings.
type Options struct {
	Plugin     string // plugin ID recorded as the source
	Family     string // test family
	TargetFile string // base filename of the scanned archive
}

// Result holds normalized findings and metadata extracted from a MobSF report.
type Result struct {
	Findings      []findings.Finding
	PackageName   string
	BundleID      string
	SkippedPrefix string
}

type rawReport struct {
	FileName    string `json:"file_name"`
	AppType     string `json:"app_type"`
	MD5         string `json:"md5"`
	Hash        string `json:"hash"`
	PackageName string `json:"package_name"`
	BundleID    string `json:"bundle_id"`

	ManifestAnalysis struct {
		ManifestFindings []manifestFinding `json:"manifest_findings"`
	} `json:"manifest_analysis"`

	CodeAnalysis struct {
		Findings map[string]codeFinding `json:"findings"`
	} `json:"code_analysis"`

	BinaryAnalysis      json.RawMessage `json:"binary_analysis"`
	MachoAnalysis       *machoChecks    `json:"macho_analysis"`
	DylibAnalysis       json.RawMessage `json:"dylib_analysis"`
	FrameworkAnalysis   json.RawMessage `json:"framework_analysis"`
	CertificateAnalysis struct {
		Findings [][]string `json:"certificate_findings"`
	} `json:"certificate_analysis"`
	NetworkSecurity struct {
		Findings []networkFinding `json:"network_findings"`
	} `json:"network_security"`
	ATSAnalysis struct {
		Findings []atsFinding `json:"ats_findings"`
	} `json:"ats_analysis"`
	Secrets []string `json:"secrets"`
}

type manifestFinding struct {
	Rule        string `json:"rule"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

type codeFinding struct {
	Files    map[string]string `json:"files"`
	Metadata struct {
		Description string `json:"description"`
		Severity    string `json:"severity"`
		CWE         string `json:"cwe"`
		MASVS       string `json:"masvs"`
		Ref         string `json:"ref"`
	} `json:"metadata"`
}

type iosBinaryWrapper struct {
	Findings map[string]iosBinaryFinding `json:"findings"`
}

type iosBinaryFinding struct {
	DetailedDesc string `json:"detailed_desc"`
	Severity     string `json:"severity"`
	CWE          string `json:"cwe"`
}

type machoChecks struct {
	Name          string      `json:"name"`
	NX            *machoCheck `json:"nx"`
	PIE           *machoCheck `json:"pie"`
	StackCanary   *machoCheck `json:"stack_canary"`
	ARC           *machoCheck `json:"arc"`
	RPath         *machoCheck `json:"rpath"`
	CodeSignature *machoCheck `json:"code_signature"`
	Encrypted     *machoCheck `json:"encrypted"`
	Symbol        *machoCheck `json:"symbol"`
}

type androidELF struct {
	Name               string      `json:"name"`
	NX                 *machoCheck `json:"nx"`
	StackCanary        *machoCheck `json:"stack_canary"`
	RelocationReadonly *machoCheck `json:"relocation_readonly"`
	RPath              *machoCheck `json:"rpath"`
	RunPath            *machoCheck `json:"runpath"`
	Fortify            *machoCheck `json:"fortify"`
	Symbol             *machoCheck `json:"symbol"`
}

type machoCheck struct {
	IsEncrypted bool   `json:"is_encrypted"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

type networkFinding struct {
	Scope       []string `json:"scope"`
	Severity    string   `json:"severity"`
	Description string   `json:"description"`
}

type atsFinding struct {
	Issue       string `json:"issue"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

var reCWE = regexp.MustCompile(`CWE-[1-9][0-9]{0,4}`)

// Parse decodes a MobSF static analysis report from r and normalizes all findings.
func Parse(r io.Reader, opt Options) (Result, error) {
	if opt.Plugin == "" || opt.Family == "" {
		return Result{}, errors.New("plugin and family are required")
	}
	data, err := io.ReadAll(io.LimitReader(r, MaxSize+1))
	if err != nil {
		return Result{}, err
	}
	if len(data) > MaxSize {
		return Result{}, fmt.Errorf("MobSF report larger than %d bytes", MaxSize)
	}
	var rep rawReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return Result{}, fmt.Errorf("decode MobSF report: %w", err)
	}
	if rep.FileName == "" && rep.AppType == "" && rep.MD5 == "" && rep.Hash == "" && rep.PackageName == "" && rep.BundleID == "" {
		return Result{}, errors.New("decode MobSF report: missing identifying metadata fields")
	}
	if err := checkEncryptedIPAReport(&rep); err != nil {
		return Result{}, err
	}

	target := cleanArchiveBase(stripInternalPaths(&rep, opt.TargetFile))
	if target == "" {
		target = cleanArchiveBase(stripInternalPaths(&rep, rep.FileName))
	}
	if target == "" {
		target = "app"
	}

	out := Result{
		PackageName:   cleanSingleLine(stripInternalPaths(&rep, rep.PackageName)),
		BundleID:      cleanSingleLine(stripInternalPaths(&rep, rep.BundleID)),
		SkippedPrefix: SkippedPackagePrefix(rep.PackageName),
	}

	addFinding := func(ruleID, title, msg string, sev findings.Severity, cweRaw, helpURI, uri, variant string, startLine int) {
		cleanTitle := cleanSingleLine(stripInternalPaths(&rep, title))
		cleanMsg := cleanMultiLine(stripInternalPaths(&rep, msg))
		cleanURI := cleanMultiURI(stripInternalPaths(&rep, uri))
		f := findings.Finding{
			RuleID:   ruleID,
			Title:    cleanTitle,
			Message:  cleanMsg,
			Severity: sev,
			CWEs:     extractCWEs(cweRaw),
			Location: findings.Location{URI: cleanURI, StartLine: startLine},
			Family:   opt.Family,
			Sources:  []findings.Source{{Plugin: opt.Plugin, RuleID: ruleID}},
			HelpURI:  findings.SafeHelpURI(cleanSingleLine(helpURI)),
			Variant:  variant,
			Verdict:  findings.Tool,
		}
		if f.Title == "" {
			f.Title = ruleID
		}
		if f.Message == "" {
			f.Message = f.Title
		}
		f.RedactCredentials()
		if len(f.CWEs) > 0 || f.Family == "secrets" {
			tmp := findings.Finding{Message: f.Title, CWEs: f.CWEs, Family: f.Family, Verdict: findings.Tool}
			tmp.RedactCredentials()
			f.Title = tmp.Message
		}
		f.ComputeFingerprint()
		out.Findings = append(out.Findings, f)
	}

	// 1. Android manifest findings
	for _, mf := range rep.ManifestAnalysis.ManifestFindings {
		sev, ok := mapSeverity(mf.Severity)
		if !ok {
			continue
		}
		ruleKey := slugOrUnknown(mf.Rule, mf.Title)
		addFinding("mobsf-manifest-"+ruleKey, mf.Title, mf.Description, sev, "", "", target+"!/AndroidManifest.xml", cleanSingleLine(stripInternalPaths(&rep, mf.Title)), 0)
	}

	// 2. Static code analysis findings (sorted deterministically by rule key and path)
	codeKeys := make([]string, 0, len(rep.CodeAnalysis.Findings))
	for k := range rep.CodeAnalysis.Findings {
		codeKeys = append(codeKeys, k)
	}
	sort.Strings(codeKeys)
	for _, rk := range codeKeys {
		cf := rep.CodeAnalysis.Findings[rk]
		sev, ok := mapSeverity(cf.Metadata.Severity)
		if !ok {
			continue
		}
		ruleID := "mobsf-code-" + slugOrUnknown(rk)
		if len(cf.Files) == 0 {
			addFinding(ruleID, cf.Metadata.Description, cf.Metadata.Description, sev, cf.Metadata.CWE, cf.Metadata.Ref, target, "", 0)
			continue
		}
		paths := make([]string, 0, len(cf.Files))
		for p := range cf.Files {
			paths = append(paths, p)
		}
		sort.Strings(paths)
		for _, fp := range paths {
			locURI := joinArchiveURI(target, stripInternalPaths(&rep, fp))
			line := firstLineNumber(cf.Files[fp])
			addFinding(ruleID, cf.Metadata.Description, cf.Metadata.Description, sev, cf.Metadata.CWE, cf.Metadata.Ref, locURI, "", line)
		}
	}

	// 3. Binary analysis: iOS object map OR Android ELF array
	parseBinaryAnalysis(&rep, target, addFinding)

	// 4. Mach-O hardening checks (skipping encrypted notice, since cryptid!=0 is refused and 0 is dev default)
	if m := rep.MachoAnalysis; m != nil {
		binURI := target
		if bin := cleanArchivePath(stripInternalPaths(&rep, m.Name)); bin != "" {
			binURI = target + "!/" + bin
		}
		for _, item := range []struct {
			key   string
			title string
			chk   *machoCheck
		}{
			{"nx", "Binary lacks non-executable stack/heap flag (NX)", m.NX},
			{"pie", "Binary compiled without Position Independent Executable (PIE)", m.PIE},
			{"stack_canary", "Binary missing stack canary check", m.StackCanary},
			{"arc", "Binary not compiled with Automatic Reference Counting (ARC)", m.ARC},
			{"rpath", "Binary defines writable or risky rpath", m.RPath},
			{"code_signature", "Binary lacks code signature", m.CodeSignature},
		} {
			if item.chk == nil {
				continue
			}
			sev, ok := mapSeverity(item.chk.Severity)
			if !ok || sev < findings.Medium {
				continue
			}
			addFinding("mobsf-macho-"+item.key, item.title, item.chk.Description, sev, "", "", binURI, "", 0)
		}
	}

	// 5. iOS App Transport Security (Info.plist)
	for _, af := range rep.ATSAnalysis.Findings {
		sev, ok := mapSeverity(af.Severity)
		if !ok {
			continue
		}
		addFinding("mobsf-ats-"+slugOrUnknown(af.Issue), af.Issue, af.Description, sev, "", "", target+"!/Info.plist", "", 0)
	}

	// 6. Android network security config
	for _, nf := range rep.NetworkSecurity.Findings {
		sev, ok := mapSeverity(nf.Severity)
		if !ok {
			continue
		}
		title := "Insecure network security configuration"
		if len(nf.Scope) > 0 {
			title = fmt.Sprintf("Network security configuration applies to %s", cleanSingleLine(strings.Join(nf.Scope, ", ")))
		}
		addFinding("mobsf-network-security", title, nf.Description, sev, "", "", target+"!/res/xml/network_security_config.xml", cleanSingleLine(title+" "+nf.Description), 0)
	}

	// 7. Signing certificates
	for _, row := range rep.CertificateAnalysis.Findings {
		if len(row) < 3 {
			continue
		}
		sev, ok := mapSeverity(row[0])
		if !ok || sev < findings.Medium {
			continue
		}
		addFinding("mobsf-cert-"+slugOrUnknown(row[2]), row[2], row[1], sev, "", "", target, "", 0)
	}

	// 8. Secrets summary count (never echo raw secret values into findings)
	if len(rep.Secrets) > 0 {
		msg := fmt.Sprintf("MobSF detected %d hardcoded string/secret candidate(s) in the mobile package.", len(rep.Secrets))
		addFinding("mobsf-possible-hardcoded-secrets", "Hardcoded secret candidate detected in mobile package", msg, findings.Medium, "CWE-798", "", target, "", 0)
	}

	out.Findings = findings.Dedupe(out.Findings)
	if out.Findings == nil {
		out.Findings = []findings.Finding{}
	}
	return out, nil
}

func checkEncryptedIPAReport(rep *rawReport) error {
	if rep.MachoAnalysis != nil && rep.MachoAnalysis.Encrypted != nil && rep.MachoAnalysis.Encrypted.IsEncrypted {
		bin := cleanSingleLine(rep.MachoAnalysis.Name)
		if bin == "" {
			bin = cleanSingleLine(rep.FileName)
		}
		return fmt.Errorf("FairPlay-encrypted iOS binary %q cannot be analyzed statically; SiegeKit never decrypts encrypted App Store archives — build an unencrypted .ipa from Xcode instead", bin)
	}
	for _, rawList := range []json.RawMessage{rep.DylibAnalysis, rep.FrameworkAnalysis} {
		trimmed := bytes.TrimSpace(rawList)
		if len(trimmed) == 0 || trimmed[0] != '[' {
			continue
		}
		var libs []struct {
			Name      string      `json:"name"`
			Encrypted *machoCheck `json:"encrypted"`
		}
		if err := json.Unmarshal(trimmed, &libs); err != nil {
			continue
		}
		for _, lib := range libs {
			if lib.Encrypted != nil && lib.Encrypted.IsEncrypted {
				return fmt.Errorf("FairPlay-encrypted iOS Mach-O library %q cannot be analyzed statically; SiegeKit never decrypts encrypted App Store archives — build an unencrypted .ipa from Xcode instead", cleanSingleLine(lib.Name))
			}
		}
	}
	return nil
}

func parseBinaryAnalysis(rep *rawReport, target string, addFinding func(string, string, string, findings.Severity, string, string, string, string, int)) {
	raw := bytes.TrimSpace(rep.BinaryAnalysis)
	if len(raw) == 0 || string(raw) == "null" {
		return
	}
	switch raw[0] {
	case '{':
		var w iosBinaryWrapper
		if err := json.Unmarshal(raw, &w); err != nil {
			return
		}
		keys := make([]string, 0, len(w.Findings))
		for k := range w.Findings {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, title := range keys {
			bf := w.Findings[title]
			sev, ok := mapSeverity(bf.Severity)
			if !ok {
				continue
			}
			addFinding("mobsf-binary-"+slugOrUnknown(title), title, bf.DetailedDesc, sev, bf.CWE, "", target, "", 0)
		}
	case '[':
		var elfs []androidELF
		if err := json.Unmarshal(raw, &elfs); err != nil {
			return
		}
		for _, elf := range elfs {
			uri := joinArchiveURI(target, stripInternalPaths(rep, elf.Name))
			for _, c := range []struct {
				key   string
				title string
				chk   *machoCheck
			}{
				{"nx", "ELF binary lacks NX bit", elf.NX},
				{"stack_canary", "ELF binary lacks stack canary", elf.StackCanary},
				{"relocation_readonly", "ELF binary lacks RELRO", elf.RelocationReadonly},
				{"rpath", "ELF binary sets RPATH", elf.RPath},
				{"runpath", "ELF binary sets RUNPATH", elf.RunPath},
				{"fortify", "ELF binary built without FORTIFY", elf.Fortify},
			} {
				if c.chk == nil {
					continue
				}
				sev, ok := mapSeverity(c.chk.Severity)
				if !ok || sev < findings.Medium {
					continue
				}
				addFinding("mobsf-elf-"+c.key, c.title, c.chk.Description, sev, "", "", uri, "", 0)
			}
		}
	}
}

func mapSeverity(s string) (findings.Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return findings.Critical, true
	case "high":
		return findings.High, true
	case "warning", "medium":
		return findings.Medium, true
	case "low":
		return findings.Low, true
	case "info", "hotspot":
		return findings.Info, true
	default:
		// Ignore MobSF positive-status and suppressed buckets cleanly.
		return findings.Info, false
	}
}

func extractCWEs(raw string) []string {
	matches := reCWE.FindAllString(raw, -1)
	if len(matches) == 0 {
		return nil
	}
	var out []string
	for _, m := range matches {
		if !slices.Contains(out, m) {
			out = append(out, m)
		}
	}
	return out
}

func firstLineNumber(csv string) int {
	for _, part := range strings.Split(csv, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err == nil && n > 0 {
			return n
		}
	}
	return 0
}

func joinArchiveURI(base, entry string) string {
	clean := cleanArchivePath(entry)
	if clean == "" {
		return base
	}
	return base + "!/" + clean
}

func stripInternalPaths(rep *rawReport, raw string) string {
	if raw == "" {
		return ""
	}
	s := strings.ReplaceAll(raw, "\\", "/")
	for _, h := range []string{cleanSingleLine(rep.Hash), cleanSingleLine(rep.MD5)} {
		if len(h) >= 8 {
			s = strings.ReplaceAll(s, "/tmp/.MobSF/uploads/"+h+"/", "")
			s = strings.ReplaceAll(s, "/home/mobsf/.MobSF/uploads/"+h+"/", "")
			s = strings.ReplaceAll(s, "/tmp/.MobSF/uploads/"+h, "")
			s = strings.ReplaceAll(s, "/home/mobsf/.MobSF/uploads/"+h, "")
		}
	}
	for _, prefix := range []string{
		"/siegekit/input/",
		"/siegekit/input",
		"/siegekit/scratch/",
		"/siegekit/scratch",
		"/tmp/.MobSF/uploads/",
		"/home/mobsf/.MobSF/uploads/",
		"/tmp/.MobSF/",
		"/home/mobsf/.MobSF/",
	} {
		s = strings.ReplaceAll(s, prefix, "")
	}
	for _, h := range []string{cleanSingleLine(rep.Hash), cleanSingleLine(rep.MD5)} {
		if len(h) >= 8 {
			s = strings.ReplaceAll(s, h, "[hash]")
		}
	}
	return s
}

func cleanArchiveBase(raw string) string {
	s := cleanArchivePath(raw)
	if s == "" {
		return ""
	}
	base := path.Base(s)
	if base == "." || base == ".." || base == "/" {
		return ""
	}
	return base
}

func cleanMultiURI(raw string) string {
	return cleanSingleLine(strings.ReplaceAll(raw, "..", ""))
}

func slugOrUnknown(candidates ...string) string {
	for _, c := range candidates {
		if s := slug(c); s != "" {
			return s
		}
	}
	return "unknown"
}

func cleanArchivePath(raw string) string {
	s := cleanSingleLine(strings.ReplaceAll(raw, "\\", "/"))
	s = strings.TrimLeft(path.Clean("/"+s), "/")
	if s == "." || s == ".." || strings.HasPrefix(s, "../") {
		return ""
	}
	return s
}

func slug(s string) string {
	var b strings.Builder
	prevDash := false
	for _, r := range strings.ToLower(cleanSingleLine(s)) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9'):
			b.WriteRune(r)
			prevDash = false
		case r == '_' && !prevDash:
			b.WriteRune(r)
			prevDash = false
		case !prevDash && b.Len() > 0:
			b.WriteRune('-')
			prevDash = true
		}
		if b.Len() >= 64 {
			break
		}
	}
	return strings.TrimRight(b.String(), "-_")
}

func cleanSingleLine(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
}

func cleanMultiLine(s string) string {
	return strings.TrimSpace(strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return r
		}
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return -1
		}
		return r
	}, s))
}
