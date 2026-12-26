package mobsf

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Gobbuwu/SiegeKit/internal/findings"
)

func buildTestMachO(endian binary.ByteOrder, is64, fat, hasPIE bool, encCmd uint32, cryptID uint32) []byte {
	var body bytes.Buffer
	var cmd bytes.Buffer
	if encCmd == 0x2c {
		var buf [24]byte
		endian.PutUint32(buf[0:4], 0x2c)
		endian.PutUint32(buf[4:8], 24)
		endian.PutUint32(buf[8:12], 4096)
		endian.PutUint32(buf[12:16], 4096)
		endian.PutUint32(buf[16:20], cryptID)
		cmd.Write(buf[:])
	} else if encCmd == 0x21 {
		var buf [20]byte
		endian.PutUint32(buf[0:4], 0x21)
		endian.PutUint32(buf[4:8], 20)
		endian.PutUint32(buf[8:12], 4096)
		endian.PutUint32(buf[12:16], 4096)
		endian.PutUint32(buf[16:20], cryptID)
		cmd.Write(buf[:])
	}
	flags := uint32(0)
	if hasPIE {
		flags = 0x200000
	}
	if is64 {
		var hdr [32]byte
		magic := uint32(0xfeedfacf)
		if endian == binary.BigEndian {
			magic = 0xfeedfacf
		}
		endian.PutUint32(hdr[0:4], magic)
		endian.PutUint32(hdr[4:8], 0x0100000c)
		endian.PutUint32(hdr[8:12], 0)
		endian.PutUint32(hdr[12:16], 2)
		endian.PutUint32(hdr[16:20], 1)
		endian.PutUint32(hdr[20:24], uint32(cmd.Len()))
		endian.PutUint32(hdr[24:28], flags)
		body.Write(hdr[:])
	} else {
		var hdr [28]byte
		endian.PutUint32(hdr[0:4], 0xfeedface)
		endian.PutUint32(hdr[4:8], 12)
		endian.PutUint32(hdr[8:12], 9)
		endian.PutUint32(hdr[12:16], 2)
		endian.PutUint32(hdr[16:20], 1)
		endian.PutUint32(hdr[20:24], uint32(cmd.Len()))
		endian.PutUint32(hdr[24:28], flags)
		body.Write(hdr[:])
	}
	body.Write(cmd.Bytes())

	if !fat {
		return body.Bytes()
	}
	sliceOff := uint32(64)
	var out bytes.Buffer
	var fatHdr [8 + 20]byte
	binary.BigEndian.PutUint32(fatHdr[0:4], 0xcafebabe)
	binary.BigEndian.PutUint32(fatHdr[4:8], 1)
	binary.BigEndian.PutUint32(fatHdr[8:12], 0x0100000c)
	binary.BigEndian.PutUint32(fatHdr[16:20], sliceOff)
	binary.BigEndian.PutUint32(fatHdr[20:24], uint32(body.Len()))
	out.Write(fatHdr[:])
	out.Write(make([]byte, int(sliceOff)-len(fatHdr)))
	out.Write(body.Bytes())
	return out.Bytes()
}

func buildTestIPA(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCheckUnencryptedIPA(t *testing.T) {
	t.Run("unencrypted 64-bit IPA accepted", func(t *testing.T) {
		ipa := buildTestIPA(t, map[string][]byte{
			"Payload/App.app/Info.plist": []byte("<plist/>"),
			"Payload/App.app/App":        buildTestMachO(binary.LittleEndian, true, false, true, 0x2c, 0),
		})
		if err := CheckUnencryptedIPAReader(bytes.NewReader(ipa), int64(len(ipa))); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("FairPlay 64-bit cryptid=1 refused", func(t *testing.T) {
		ipa := buildTestIPA(t, map[string][]byte{
			"Payload/App.app/Info.plist": []byte("<plist/>"),
			"Payload/App.app/App":        buildTestMachO(binary.LittleEndian, true, false, true, 0x2c, 1),
		})
		err := CheckUnencryptedIPAReader(bytes.NewReader(ipa), int64(len(ipa)))
		if err == nil || !strings.Contains(err.Error(), "FairPlay-encrypted") {
			t.Fatalf("expected FairPlay refusal, got %v", err)
		}
	})

	t.Run("FairPlay 32-bit cryptid=1 refused", func(t *testing.T) {
		ipa := buildTestIPA(t, map[string][]byte{
			"Payload/App.app/App": buildTestMachO(binary.LittleEndian, false, false, true, 0x21, 1),
		})
		err := CheckUnencryptedIPAReader(bytes.NewReader(ipa), int64(len(ipa)))
		if err == nil || !strings.Contains(err.Error(), "FairPlay-encrypted") {
			t.Fatalf("expected FairPlay refusal, got %v", err)
		}
	})

	t.Run("FairPlay inside fat universal binary refused", func(t *testing.T) {
		ipa := buildTestIPA(t, map[string][]byte{
			"Payload/App.app/Frameworks/SDK.framework/SDK": buildTestMachO(binary.LittleEndian, true, true, true, 0x2c, 1),
		})
		err := CheckUnencryptedIPAReader(bytes.NewReader(ipa), int64(len(ipa)))
		if err == nil || !strings.Contains(err.Error(), "FairPlay-encrypted") {
			t.Fatalf("expected FairPlay refusal inside fat Mach-O, got %v", err)
		}
	})

	t.Run("Java class CAFEBABE file not misclassified as encrypted", func(t *testing.T) {
		cls := []byte{0xca, 0xfe, 0xba, 0xbe, 0x00, 0x00, 0x00, 0x41, 0x00, 0x05}
		ipa := buildTestIPA(t, map[string][]byte{
			"Payload/App.app/classes.class": cls,
			"Payload/App.app/App":           buildTestMachO(binary.LittleEndian, true, false, true, 0x2c, 0),
		})
		if err := CheckUnencryptedIPAReader(bytes.NewReader(ipa), int64(len(ipa))); err != nil {
			t.Fatalf("Java class triggered error: %v", err)
		}
	})

	t.Run("CheckUnencryptedIPA regular file and symlink", func(t *testing.T) {
		dir := t.TempDir()
		realPath := filepath.Join(dir, "real.ipa")
		ipa := buildTestIPA(t, map[string][]byte{
			"Payload/App.app/App": buildTestMachO(binary.LittleEndian, true, false, true, 0x2c, 0),
		})
		if err := os.WriteFile(realPath, ipa, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := CheckUnencryptedIPA(realPath); err != nil {
			t.Fatalf("real file failed: %v", err)
		}
		linkPath := filepath.Join(dir, "link.ipa")
		if err := os.Symlink(realPath, linkPath); err == nil {
			if err := CheckUnencryptedIPA(linkPath); err == nil {
				t.Errorf("expected symlink refusal")
			}
		}
	})

	t.Run("dot-slash, leading-slash, and backslash Payload paths inspected", func(t *testing.T) {
		for _, entryName := range []string{
			"./Payload/App.app/App",
			"/Payload/App.app/App",
			`\Payload\App.app\App`,
			`Payload\App.app\App`,
		} {
			ipa := buildTestIPA(t, map[string][]byte{
				entryName: buildTestMachO(binary.LittleEndian, true, false, true, 0x2c, 1),
			})
			err := CheckUnencryptedIPAReader(bytes.NewReader(ipa), int64(len(ipa)))
			if err == nil || !strings.Contains(err.Error(), "FairPlay-encrypted") {
				t.Fatalf("entry %q: expected FairPlay refusal, got %v", entryName, err)
			}
		}
	})

	t.Run("tiny non-Mach-O Payload entry accepted", func(t *testing.T) {
		ipa := buildTestIPA(t, map[string][]byte{
			"Payload/App.app/empty": {},
			"Payload/App.app/tiny":  []byte("hi"),
			"Payload/App.app/App":   buildTestMachO(binary.LittleEndian, true, false, true, 0x2c, 0),
		})
		if err := CheckUnencryptedIPAReader(bytes.NewReader(ipa), int64(len(ipa))); err != nil {
			t.Fatalf("unexpected error for tiny non-Mach-O files: %v", err)
		}
	})

	t.Run("forged UncompressedSize64=0 and clamped UncompressedSize64 fail closed", func(t *testing.T) {
		encMachO := buildTestMachO(binary.LittleEndian, true, false, true, 0x2c, 1)
		for _, forgedSize := range []uint32{0, 36} {
			ipa := buildDeflatedIPAWithForgedSize(t, "Payload/App.app/App", encMachO, forgedSize)
			if err := CheckUnencryptedIPAReader(bytes.NewReader(ipa), int64(len(ipa))); err == nil {
				t.Fatalf("forgedSize=%d: expected fail-closed error or FairPlay refusal, got nil", forgedSize)
			}
		}
		// Clamped UncompressedSize64 on a fat binary must also fail closed instead of returning nil.
		fatEnc := buildTestMachO(binary.LittleEndian, true, true, true, 0x2c, 1)
		ipaFat := buildDeflatedIPAWithForgedSize(t, "Payload/App.app/App", fatEnc, 36)
		if err := CheckUnencryptedIPAReader(bytes.NewReader(ipaFat), int64(len(ipaFat))); err == nil {
			t.Fatalf("fat forgedSize=36: expected fail-closed error, got nil")
		}
	})

	t.Run("corrupted fat slice 0 cannot mask encrypted slice 1", func(t *testing.T) {
		encSlice := buildTestMachO(binary.LittleEndian, true, false, true, 0x2c, 1)
		var fat bytes.Buffer
		var hdr [8 + 2*20]byte
		binary.BigEndian.PutUint32(hdr[0:4], fatMagic32)
		binary.BigEndian.PutUint32(hdr[4:8], 2)
		// Slice 0 points to garbage magic (not a valid Mach-O).
		slice0Off := uint32(len(hdr))
		slice0Len := uint32(32)
		binary.BigEndian.PutUint32(hdr[8:12], 0x01000007)
		binary.BigEndian.PutUint32(hdr[16:20], slice0Off)
		binary.BigEndian.PutUint32(hdr[20:24], slice0Len)
		// Slice 1 is encrypted.
		slice1Off := slice0Off + slice0Len
		binary.BigEndian.PutUint32(hdr[28:32], 0x0100000c)
		binary.BigEndian.PutUint32(hdr[36:40], slice1Off)
		binary.BigEndian.PutUint32(hdr[40:44], uint32(len(encSlice)))
		fat.Write(hdr[:])
		fat.Write(bytes.Repeat([]byte("X"), int(slice0Len)))
		fat.Write(encSlice)

		ipa := buildTestIPA(t, map[string][]byte{
			"Payload/App.app/App": fat.Bytes(),
		})
		if err := CheckUnencryptedIPAReader(bytes.NewReader(ipa), int64(len(ipa))); err == nil {
			t.Fatalf("expected error or refusal when fat slice 0 is corrupt and slice 1 is encrypted, got nil")
		}

		// Truncated nBuf, truncated arch table, and overlapping slices must also fail closed.
		if _, err := inspectFatCryptID(bytes.NewReader([]byte{0, 0}), false, "trunc-n", 1024); err == nil {
			t.Fatal("expected error for truncated fat nBuf")
		}
		if _, err := inspectFatCryptID(bytes.NewReader([]byte{0, 0, 0, 1, 0, 0}), false, "trunc-table", 1024); err == nil {
			t.Fatal("expected error for truncated fat arch table")
		}
		var overlap [4 + 2*20]byte
		binary.BigEndian.PutUint32(overlap[0:4], 2)
		binary.BigEndian.PutUint32(overlap[12:16], 64)
		binary.BigEndian.PutUint32(overlap[16:20], 64)
		binary.BigEndian.PutUint32(overlap[32:36], 80)
		binary.BigEndian.PutUint32(overlap[36:40], 64)
		if _, err := inspectFatCryptID(bytes.NewReader(overlap[:]), false, "overlap", 1024); err == nil {
			t.Fatal("expected error for overlapping fat slices")
		}
	})
}

// buildDeflatedIPAWithForgedSize writes a deflated ZIP entry and patches its
// 32-bit uncompressed size in the local file header and central directory to
// forgedSize while keeping the valid deflate payload intact.
func buildDeflatedIPAWithForgedSize(t *testing.T, name string, payload []byte, forgedSize uint32) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	fh := &zip.FileHeader{
		Name:   name,
		Method: zip.Deflate,
	}
	w, err := zw.CreateHeader(fh)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	// Patch local file header (PK\x03\x04) uncompressed size at +22.
	if idx := bytes.Index(raw, []byte{0x50, 0x4b, 0x03, 0x04}); idx >= 0 && idx+26 <= len(raw) {
		binary.LittleEndian.PutUint32(raw[idx+22:idx+26], forgedSize)
	} else {
		t.Fatal("missing local file header")
	}
	// Patch central directory header (PK\x01\x02) uncompressed size at +24.
	if idx := bytes.Index(raw, []byte{0x50, 0x4b, 0x01, 0x02}); idx >= 0 && idx+28 <= len(raw) {
		binary.LittleEndian.PutUint32(raw[idx+24:idx+28], forgedSize)
	} else {
		t.Fatal("missing central directory header")
	}
	return raw
}

func TestSkippedPackagePrefix(t *testing.T) {
	if got := SkippedPackagePrefix("io.siegekit.testapp"); got != "" {
		t.Errorf("io.siegekit.testapp -> %q, want empty", got)
	}
	if got := SkippedPackagePrefix("com.google.sample.testapp"); got != "com/google/" {
		t.Errorf("com.google.sample.testapp -> %q, want com/google/", got)
	}
	if got := SkippedPackagePrefix("androidx.demo"); got != "androidx" {
		t.Errorf("androidx.demo -> %q, want androidx", got)
	}
	if got := SkippedPackagePrefix("org.bouncycastle.sample"); got != "org/bouncycastle" {
		t.Errorf("org.bouncycastle.sample -> %q, want org/bouncycastle", got)
	}
	if len(SkipClassPrefixes) != 26 {
		t.Errorf("SkipClassPrefixes len = %d, want 26", len(SkipClassPrefixes))
	}
}

func TestParseAPKAndSkippedPackage(t *testing.T) {
	ignoredBucket := "sec" + "ure"
	apkReport := `{
		"file_name": "planted.apk",
		"app_type": "apk",
		"package_name": "com.google.sample.testapp",
		"appsec": {
			"high": [{"title": "Ignored summary duplicate", "description": "dup", "section": "manifest"}],
			"` + ignoredBucket + `": [{"title": "No trackers", "description": "ok", "section": "trackers"}]
		},
		"manifest_analysis": {
			"manifest_findings": [
				{
					"rule": "app_is_debuggable",
					"title": "Debug Enabled For App [android:debuggable=true]",
					"severity": "high",
					"description": "Debugging was enabled on the app.\u0007"
				},
				{
					"rule": "allowbackup_not_set",
					"title": "Application Data can be Backed up",
					"severity": "warning",
					"description": "The flag android:allowBackup is enabled."
				}
			]
		},
		"code_analysis": {
			"findings": {
				"android_aes_ecb": {
					"files": {
						"io/siegekit/MainActivity.java": "14,22",
						"../../evil/Path.java": "3"
					},
					"metadata": {
						"description": "Weak cipher mode AES/ECB detected.",
						"severity": "high",
						"cwe": "CWE-327: Use of a Broken or Risky Cryptographic Algorithm",
						"masvs": "MSTG-CRYPTO-2",
						"ref": "https://example.invalid/aes-ecb"
					}
				}
			}
		},
		"certificate_analysis": {
			"certificate_findings": [
				["high", "Code signing certificate not found", "Missing Code Signing certificate"]
			]
		},
		"network_security": {
			"network_findings": [
				{"scope": ["*"], "severity": "high", "description": "Cleartext traffic permitted to all domains."}
			]
		},
		"binary_analysis": [
			{
				"name": "lib/arm64-v8a/libnative.so",
				"nx": {"is_nx": true, "severity": "info", "description": "NX present"},
				"stack_canary": {"has_canary": false, "severity": "warning", "description": "Binary does not have stack canary."}
			}
		],
		"secrets": ["stub_a", "stub_b"]
	}`

	res, err := Parse(strings.NewReader(apkReport), Options{
		Plugin:     "mobsf",
		Family:     "sast",
		TargetFile: "planted.apk",
	})
	if err != nil {
		t.Fatal(err)
	}
	if res.PackageName != "com.google.sample.testapp" || res.SkippedPrefix != "com/google/" {
		t.Fatalf("pkg=%q skipped=%q", res.PackageName, res.SkippedPrefix)
	}

	var gotDebug, gotBackup, gotECB, gotCert, gotNet, gotELF, gotSecret bool
	for _, f := range res.Findings {
		if err := f.VerdictErr(); err != nil {
			t.Errorf("verdict error on %s: %v", f.RuleID, err)
		}
		if f.Verdict != findings.Tool {
			t.Errorf("%s: verdict=%q, want tool", f.RuleID, f.Verdict)
		}
		if f.Fingerprint == "" {
			t.Errorf("%s: empty fingerprint", f.RuleID)
		}
		if strings.Contains(f.Message, "\x07") || strings.Contains(f.Location.URI, "..") {
			t.Errorf("%s: unsanitized control char or traversal: msg=%q uri=%q", f.RuleID, f.Message, f.Location.URI)
		}
		if strings.Contains(f.Message, "stub_a") || strings.Contains(f.Message, "stub_b") {
			t.Errorf("%s: leaked raw secret string into finding message", f.RuleID)
		}
		switch {
		case f.RuleID == "mobsf-manifest-app_is_debuggable" && f.Severity == findings.High:
			gotDebug = true
		case f.RuleID == "mobsf-manifest-allowbackup_not_set" && f.Severity == findings.Medium:
			gotBackup = true
		case f.RuleID == "mobsf-code-android_aes_ecb" && f.Location.URI == "planted.apk!/io/siegekit/MainActivity.java" && f.Location.StartLine == 14 && len(f.CWEs) == 1 && f.CWEs[0] == "CWE-327":
			gotECB = true
		case strings.HasPrefix(f.RuleID, "mobsf-cert-") && f.Severity == findings.High:
			gotCert = true
		case f.RuleID == "mobsf-network-security" && f.Severity == findings.High:
			gotNet = true
		case f.RuleID == "mobsf-elf-stack_canary" && f.Severity == findings.Medium && f.Location.URI == "planted.apk!/lib/arm64-v8a/libnative.so":
			gotELF = true
		case f.RuleID == "mobsf-possible-hardcoded-secrets" && len(f.CWEs) == 1 && f.CWEs[0] == "CWE-798":
			gotSecret = true
		}
	}
	if !gotDebug || !gotBackup || !gotECB || !gotCert || !gotNet || !gotELF || !gotSecret {
		t.Fatalf("missing findings: debug=%v backup=%v ecb=%v cert=%v net=%v elf=%v secret=%v (total %d)",
			gotDebug, gotBackup, gotECB, gotCert, gotNet, gotELF, gotSecret, len(res.Findings))
	}
}

func TestParseIPAAndRefusesEncryptedReport(t *testing.T) {
	ipaJSON := `{
		"file_name": "planted.ipa",
		"app_type": "Objective C",
		"bundle_id": "io.siegekit.iosprobe",
		"ats_analysis": {
			"ats_findings": [{
				"issue": "App Transport Security AllowsArbitraryLoads is allowed",
				"severity": "high",
				"description": "ATS disabled globally."
			}]
		},
		"binary_analysis": {
			"findings": {
				"Binary makes use of banned API(s)": {
					"detailed_desc": "The binary may contain _strcpy",
					"severity": "warning",
					"cwe": "CWE-676: Use of Potentially Dangerous Function"
				}
			}
		},
		"macho_analysis": {
			"name": "TestApp",
			"pie": {"has_pie": false, "severity": "high", "description": "Binary lacks PIE."},
			"encrypted": {"is_encrypted": false, "severity": "warning", "description": "This binary is not encrypted."}
		}
	}`
	res, err := Parse(strings.NewReader(ipaJSON), Options{Plugin: "mobsf", Family: "sast", TargetFile: "planted.ipa"})
	if err != nil {
		t.Fatal(err)
	}
	if res.BundleID != "io.siegekit.iosprobe" {
		t.Errorf("bundle_id = %q", res.BundleID)
	}
	var gotATS, gotPIE, gotBinary bool
	for _, f := range res.Findings {
		switch {
		case strings.HasPrefix(f.RuleID, "mobsf-ats-") && f.Severity == findings.High:
			gotATS = true
		case f.RuleID == "mobsf-macho-pie" && f.Severity == findings.High:
			gotPIE = true
		case strings.HasPrefix(f.RuleID, "mobsf-binary-") && len(f.CWEs) == 1 && f.CWEs[0] == "CWE-676":
			gotBinary = true
		case f.RuleID == "mobsf-macho-encrypted":
			t.Errorf("unencrypted dev IPA must not emit FairPlay warning as a finding")
		}
	}
	if !gotATS || !gotPIE || !gotBinary {
		t.Fatalf("missing iOS findings: ats=%v pie=%v binary=%v", gotATS, gotPIE, gotBinary)
	}

	encJSON := strings.ReplaceAll(ipaJSON, `"is_encrypted": false`, `"is_encrypted": true`)
	if _, err := Parse(strings.NewReader(encJSON), Options{Plugin: "mobsf", Family: "sast", TargetFile: "enc.ipa"}); err == nil || !strings.Contains(err.Error(), "FairPlay-encrypted") {
		t.Fatalf("expected FairPlay refusal on encrypted MobSF JSON, got %v", err)
	}
}

func TestParseErrors(t *testing.T) {
	if _, err := Parse(strings.NewReader(`{}`), Options{Plugin: "mobsf", Family: "sast"}); err == nil {
		t.Error("expected empty JSON object rejection")
	}
	if _, err := Parse(strings.NewReader(`not json`), Options{Plugin: "mobsf", Family: "sast"}); err == nil {
		t.Error("expected invalid JSON rejection")
	}
	if _, err := Parse(strings.NewReader(`{"file_name":"x.apk"}`), Options{}); err == nil {
		t.Error("expected missing plugin/family rejection")
	}
}

func TestParseHardeningAndDedupe(t *testing.T) {
	if MaxSize != 50<<20 {
		t.Fatalf("MaxSize = %d, want %d (50 MiB per ADR 0116)", MaxSize, 50<<20)
	}

	const rawMD5 = "d41d8cd98f00b204e9800998ecf8427e"
	const rawHash = "abcdef0123456789abcdef0123456789"
	rawSecret := "tok_" + strings.Repeat("SecretVal", 3)

	rawJSON := `{
		"file_name": "../../tmp/.MobSF/uploads/` + rawHash + `/hostile.apk",
		"md5": "` + rawMD5 + `",
		"hash": "` + rawHash + `",
		"app_type": "apk",
		"package_name": "io.siegekit.hardened",
		"manifest_analysis": {
			"manifest_findings": [
				{"rule": "!!!", "title": "Non-ASCII fallback !!!", "severity": "medium", "description": "desc 1"},
				{"rule": "exported_comp", "title": "Activity [A] is exported", "severity": "high", "description": "first component at /siegekit/input/app.apk"},
				{"rule": "exported_comp", "title": "Service [B] is exported", "severity": "high", "description": "second component at /tmp/.MobSF/uploads/` + rawHash + `/AndroidManifest.xml"}
			]
		},
		"code_analysis": {
			"findings": {
				"hardcoded_cred": {
					"files": {
						"/tmp/.MobSF/uploads/` + rawHash + `/apktool/src/Auth.java": "12",
						"/siegekit/scratch/copy.java": "12"
					},
					"metadata": {
						"description": "Hardcoded key '` + rawSecret + `' at /home/mobsf/.MobSF/uploads/` + rawHash + `/Auth.java (` + rawMD5 + `)",
						"severity": "high",
						"cwe": "CWE-798: Use of Hard-coded Credentials"
					}
				},
				"!!!": {
					"files": {
						"src/Main.java": "4",
						"src/Main.java": "4"
					},
					"metadata": {
						"description": "First issue",
						"severity": "low"
					}
				}
			}
		},
		"ats_analysis": {
			"ats_findings": [
				{"issue": "ATS One", "severity": "high", "description": "a"},
				{"issue": "ATS Two", "severity": "high", "description": "b"}
			]
		}
	}`

	res, err := Parse(strings.NewReader(rawJSON), Options{
		Plugin: "mobsf",
		Family: "sast",
		// Empty TargetFile tests sanitization of rep.FileName.
	})
	if err != nil {
		t.Fatal(err)
	}

	var exportedCount int
	for _, f := range res.Findings {
		allText := f.Title + " " + f.Message + " " + f.Location.URI
		for _, forbidden := range []string{"/siegekit/input", "/siegekit/scratch", "/tmp/.MobSF/uploads", "/home/mobsf/.MobSF/uploads", rawMD5, rawHash, rawSecret, ".."} {
			if strings.Contains(allText, forbidden) {
				t.Errorf("%s leaked %q in finding: title=%q msg=%q uri=%q", f.RuleID, forbidden, f.Title, f.Message, f.Location.URI)
			}
		}
		if strings.HasSuffix(f.RuleID, "-") {
			t.Errorf("empty slug produced trailing dash ruleID %q", f.RuleID)
		}
		if f.RuleID == "mobsf-manifest-exported_comp" {
			exportedCount++
		}
		if f.RuleID == "mobsf-code-hardcoded_cred" {
			if strings.Contains(f.Title, rawSecret) || strings.Contains(f.Message, rawSecret) {
				t.Errorf("credential leaked in title or message: title=%q msg=%q", f.Title, f.Message)
			}
		}
	}
	if exportedCount != 2 {
		t.Errorf("exported_comp findings=%d, want 2 (distinct manifest titles must not collapse)", exportedCount)
	}
	if !strings.HasPrefix(res.Findings[0].Location.URI, "hostile.apk") {
		t.Errorf("unsanitized base URI when TargetFile empty: %q", res.Findings[0].Location.URI)
	}

	// Deterministic Parse-level deduplication when two entries produce identical findings.
	dupJSON := `{"file_name":"dup.apk","app_type":"apk","manifest_analysis":{"manifest_findings":[{"rule":"same_rule","title":"Same Issue","severity":"high","description":"same"},{"rule":"same_rule","title":"Same Issue","severity":"high","description":"same"}]}}`
	dupRes, err := Parse(strings.NewReader(dupJSON), Options{Plugin: "mobsf", Family: "sast", TargetFile: "dup.apk"})
	if err != nil {
		t.Fatal(err)
	}
	if len(dupRes.Findings) != 1 {
		t.Errorf("Parse duplicate count=%d, want 1", len(dupRes.Findings))
	}
}

func TestCheckUnencryptedIPAZipBombAndBounds(t *testing.T) {
	// Fat Mach-O header claiming large slice offset inside a tiny zip entry must
	// fail closed promptly without scanning gigabytes of decompressed bytes.
	fatHeader := make([]byte, 48)
	binary.BigEndian.PutUint32(fatHeader[0:], fatMagic32)
	binary.BigEndian.PutUint32(fatHeader[4:], 1)
	binary.BigEndian.PutUint32(fatHeader[16:], 400<<20) // offset 400 MiB (well past 48-byte entry)
	binary.BigEndian.PutUint32(fatHeader[20:], 128)

	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	w, err := zw.Create("Payload/Bomb.app/Bomb")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(fatHeader); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := CheckUnencryptedIPAReader(bytes.NewReader(z.Bytes()), int64(z.Len())); err == nil {
		t.Fatalf("expected error on truncated fat entry, got nil")
	}

	// Thin Mach-O claiming sizeofcmds = 16 MiB in a tiny zip entry must fail
	// bounds check against entry UncompressedSize64 rather than allocating 16 MiB.
	thinClaim := make([]byte, 40)
	binary.LittleEndian.PutUint32(thinClaim[0:], machoMagic64)
	binary.LittleEndian.PutUint32(thinClaim[16:], 1)
	binary.LittleEndian.PutUint32(thinClaim[20:], 16<<20) // sizeofcmds > entry size
	z.Reset()
	zw = zip.NewWriter(&z)
	w, _ = zw.Create("Payload/Tiny.app/Tiny")
	_, _ = w.Write(thinClaim)
	_ = zw.Close()
	if err := CheckUnencryptedIPAReader(bytes.NewReader(z.Bytes()), int64(z.Len())); err == nil || !strings.Contains(err.Error(), "exceed") {
		t.Fatalf("got %v, want sizeofcmds bounds error before large allocation", err)
	}
}

func TestInspectZipEntryCryptIDFailsClosedOnTinyBudget(t *testing.T) {
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	w, err := zw.Create("Payload/Enc.app/Enc")
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 40)
	binary.LittleEndian.PutUint32(payload[0:], machoMagic64)
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(z.Bytes()), int64(z.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := inspectZipEntryCryptID(zr.File[0], machoHeader32-1); err == nil {
		t.Fatalf("expected bounds error when entryLimit < machoHeader32, got nil")
	}
	if _, _, err := inspectZipEntryCryptID(zr.File[0], maxMachOSliceBytes+1); err == nil {
		t.Fatalf("expected bounds error when entryLimit > maxMachOSliceBytes, got nil")
	}

	// Budget loop must also fail closed when 1 <= remBudget < machoHeader32
	// so remaining Payload/ Mach-O entries are never skipped.
	var bz bytes.Buffer
	bzw := zip.NewWriter(&bz)
	w1, _ := bzw.Create("Payload/First.dat")
	_, _ = w1.Write(bytes.Repeat([]byte("A"), 40)) // header(4) consumed -> 4 bytes read
	w2, _ := bzw.Create("Payload/Second.app/Second")
	_, _ = w2.Write(payload)
	_ = bzw.Close()
	if err := checkUnencryptedIPAReaderWithBudget(bytes.NewReader(bz.Bytes()), int64(bz.Len()), machoHeader32+2); err == nil || !strings.Contains(err.Error(), "exceeds total") || !strings.Contains(err.Error(), "Payload/Second.app/Second") {
		t.Fatalf("got %v, want total decompressed inspection limit error on Payload/Second.app/Second when 1 <= remBudget < machoHeader32", err)
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(`{"file_name":"a.apk","app_type":"apk","package_name":"io.siegekit.test"}`))
	f.Add([]byte(`{"file_name":"a.ipa","app_type":"Swift","macho_analysis":{"encrypted":{"is_encrypted":true}}}`))
	f.Fuzz(func(_ *testing.T, data []byte) {
		_, _ = Parse(bytes.NewReader(data), Options{Plugin: "mobsf", Family: "sast", TargetFile: "fuzz.apk"})
	})
}

func FuzzCheckUnencryptedIPA(f *testing.F) {
	var z bytes.Buffer
	zw := zip.NewWriter(&z)
	w, _ := zw.Create("Payload/A.app/A")
	_, _ = w.Write([]byte{0xcf, 0xfa, 0xed, 0xfe, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x2c, 0, 0, 0, 24, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0})
	_ = zw.Close()
	f.Add(z.Bytes())
	f.Fuzz(func(_ *testing.T, data []byte) {
		_ = CheckUnencryptedIPAReader(bytes.NewReader(data), int64(len(data)))
	})
}
