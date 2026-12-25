package runner

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Gobbuwu/SiegeKit/internal/checks"
	"github.com/Gobbuwu/SiegeKit/internal/findings"
	"github.com/Gobbuwu/SiegeKit/internal/manifest"
	"github.com/Gobbuwu/SiegeKit/internal/report"
	"github.com/Gobbuwu/SiegeKit/internal/sandbox"
	"github.com/Gobbuwu/SiegeKit/plugins"
)

// TestBuiltinPluginsFindPlantedIssues runs the real pinned tool images. CI
// enables it on Linux with SIEGEKIT_CONTAINER_TESTS=1.
func TestBuiltinPluginsFindPlantedIssues(t *testing.T) {
	if os.Getenv("SIEGEKIT_CONTAINER_TESTS") != "1" {
		t.Skip("set SIEGEKIT_CONTAINER_TESTS=1 to run container tests")
	}
	e, err := sandbox.Detect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	// The token is assembled at run time so this repository never contains
	// a string that secret scanners would flag.
	token := "ghp_" + strings.Repeat("1a2B3c4D5e6F", 3)
	archiveToken := "ghp_" + strings.Repeat("9z8Y7x6W5v4U", 3)
	for name, body := range map[string]string{
		"config.py":                         "GITHUB_TOKEN = \"" + token + "\"\n",
		"Dockerfile":                        "FROM ubuntu:latest\nRUN apt-get update\nUSER root\n# checkov:skip=CKV_DOCKER_2: planted suppression\n",
		"requirements.txt":                  "django==2.2.0\n",
		"app.py":                            "import subprocess\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n\ndef ls():\n    return subprocess.call(\"ls\", shell=True)  # nosec\n",
		"go.mod":                            "module example.test/app\n\ngo 1.22\n",
		"main.go":                           "package main\n\nimport (\n\t\"crypto/md5\"\n\t\"fmt\"\n\t\"os\"\n)\n\nfunc main() {\n\tfmt.Printf(\"%x\\n\", md5.Sum([]byte(os.Args[1])))\n}\n\nfunc sum(b []byte) [16]byte { return md5.Sum(b) } // #nosec G401 -- planted suppression\n",
		"firestore.rules":                   "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n    match /{document=**} {\n      allow read, write: if true;\n    }\n  }\n}\n",
		"supabase/migrations/0001_init.sql": "create table profiles (id uuid primary key);\n",
		// The repository's own ignore settings: obeyed, but reported.
		".gitleaksignore": "# none\n",
		"notes.txt":       "example = 1 # gitleaks:allow\n",
		// Bandit runs from the repository's top level, so .bandit's
		// "./"-relative exclude applies as in the repository's own
		// "bandit -r ." (issue #82, ADR 0068).
		".bandit":                "[bandit]\nexclude = ./lib/vendor\n",
		"lib/vendor/vendored.py": "import subprocess\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n",
		"web.js":                 "const cp = require('child_process');\nfunction runCmd(req) { cp.exec('sh -c ' + req.query.cmd); }\nfunction runModel(completion) { eval(completion.choices[0].message.content); }\nfunction execModel(completion) { cp.exec(completion.output_text); }\nfunction parseModel(completion) { return /ok/.exec(completion.output_text); }\nfunction ok(x) { eval(x); } // nosemgrep\n",
		"MainActivity.java":      "class MyCallback extends BiometricPrompt.AuthenticationCallback {\n  void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {\n    unlock();\n  }\n}\n",
		".semgrepignore":         "ignored/\n",
		"ignored/skip.js":        "function ignored(x) { eval(x); }\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(target, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(target, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeTestZip(filepath.Join(target, "archive", "bundle.zip"), "inner.py", "ARCHIVE_TOKEN = \""+archiveToken+"\"\n"); err != nil {
		t.Fatal(err)
	}
	// History: a .env committed and then removed from the tree. The history
	// plugin must still find it, and .gitignore does not exclude .env.
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-c", "user.name=test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false"}, args...)...)
		cmd.Dir = target
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
	git("init", "-q")
	if err := os.WriteFile(filepath.Join(target, ".env"), []byte("DATABASE_URL=postgres://app@db/app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	git("add", ".")
	git("commit", "-q", "-m", "initial")
	git("rm", "-q", ".env")
	git("commit", "-q", "-m", "remove .env")
	// When the tests run as root the container user is 65532, which needs to
	// read the target.
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	repo, _, err := Select(all, nil, "repo", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pullAll(t, e, repo)
	// SIEGEKIT_TEST_DATA_ROOT reuses already downloaded data (for networks
	// where the update container cannot reach the publisher); otherwise the
	// real update runs first.
	dataRoot := os.Getenv("SIEGEKIT_TEST_DATA_ROOT")
	if dataRoot == "" {
		dataRoot = filepath.Join(t.TempDir(), "data")
		res, err := Update(context.Background(), e, repo, dataRoot, "", sandbox.Egress{})
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range res {
			if u.Err != nil {
				t.Fatalf("update %s: %v", u.ID, u.Err)
			}
		}
	}
	filesRoot := pinnedFiles(t, "opengrep")
	r, err := Run(context.Background(), e, repo, Options{Version: "test", TargetDir: target, DataRoot: dataRoot, FilesRoot: filesRoot, Checks: checks.Builtin()})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range r.Plugins {
		if p.Status() != report.Ran {
			t.Fatalf("%s: %s %s", p.ID, p.Status(), p.Reason())
		}
	}
	var secret, archiveSecret, root, vuln, osvVuln, grypeVuln, py, gocode, jsCmd, llmEval, llmExec, mobileBio, firebase, supabase, envHistory, envIgnore bool
	for _, f := range r.Findings {
		t.Logf("%s %s %s:%d", f.Severity, f.RuleID, f.Location.URI, f.Location.StartLine)
		if strings.Contains(f.Snippet+f.Message, token[4:12]) || strings.Contains(f.Snippet+f.Message, archiveToken[4:12]) {
			t.Errorf("secret value in finding %+v", f)
		}
		if f.RuleID == "CVE-2019-14234" && f.Location.URI == "requirements.txt" && slices.ContainsFunc(f.Sources, func(s findings.Source) bool { return s.Plugin == "osv-scanner" }) {
			osvVuln = true
		}
		if f.RuleID == "CVE-2019-14234" && f.Location.URI == "requirements.txt" && slices.ContainsFunc(f.Sources, func(s findings.Source) bool { return s.Plugin == "grype" }) {
			grypeVuln = true
		}
		switch {
		case f.Sources[0].Plugin == "gitleaks" && f.Location.URI == "config.py" && f.Severity == findings.High:
			secret = true
		case strings.Contains(f.Location.URI, "archive/bundle.zip") && f.Severity == findings.High:
			archiveSecret = true
		case f.RuleID == "CVE-2019-14234" && f.Location.URI == "requirements.txt" && f.Severity == findings.Critical:
			vuln = true
		case f.Sources[0].Plugin == "bandit" && f.Location.URI == "app.py" && f.Location.StartLine == 4:
			py = true
		case f.Sources[0].Plugin == "bandit" && strings.HasPrefix(f.Location.URI, "lib/vendor/"):
			t.Errorf("excluded by .bandit: %+v", f)
		case f.Sources[0].Plugin == "opengrep" && strings.HasPrefix(f.Location.URI, "ignored/"):
			t.Errorf("excluded by .semgrepignore: %+v", f)
		case f.Sources[0].Plugin == "opengrep" && f.RuleID == "siegekit.js-command-injection" && f.Location.URI == "web.js" && f.Severity == findings.High:
			jsCmd = true
		case f.Sources[0].Plugin == "opengrep" && f.RuleID == "siegekit.llm05-eval-output" && f.Location.URI == "web.js" && f.Severity == findings.High:
			llmEval = true
		case f.Sources[0].Plugin == "opengrep" && f.RuleID == "siegekit.llm05-exec-output" && f.Location.URI == "web.js" && f.Location.StartLine == 4 && f.Severity == findings.High:
			llmExec = true
		case f.Sources[0].Plugin == "opengrep" && f.Location.URI == "web.js" && f.Location.StartLine == 5:
			t.Errorf("RegExp.exec(completion.output_text) must not be flagged: %+v", f)
		case f.Sources[0].Plugin == "opengrep" && strings.HasSuffix(f.RuleID, "android_biometric_without_crypto") && f.Location.URI == "MainActivity.java" && f.Severity == findings.Medium:
			mobileBio = true
		case f.Sources[0].Plugin == "gosec" && f.Location.URI == "main.go":
			gocode = true
		case f.RuleID == "firebase-public-access" && f.Location.URI == "firestore.rules" && f.Location.StartLine == 5 && f.Severity == findings.Critical:
			firebase = true
		case f.RuleID == "supabase-table-without-rls" && f.Location.URI == "supabase/migrations/0001_init.sql" && f.Location.StartLine == 1:
			supabase = true
		case f.RuleID == "env-file-committed" && f.Location.URI == ".env" && f.Sources[0].Plugin == "gitleaks-history":
			envHistory = true
		case f.RuleID == "gitignore-missing-env" && f.Sources[0].Plugin == "dotenv-gitignore":
			envIgnore = true
		case f.RuleID == "CKV_DOCKER_8" && f.Location.URI == "Dockerfile" && f.Location.StartLine == 3 && f.Severity == findings.Medium:
			root = true
		}
	}
	// Suppressions in the code are obeyed but counted (owner decision,
	// 2026-11-19), using what each real tool reports.
	byID := map[string]report.PluginResult{}
	for _, p := range r.Plugins {
		byID[p.ID] = p
	}
	for _, id := range []string{"bandit", "gosec", "checkov", "opengrep"} {
		if byID[id].Suppressed() < 1 {
			t.Errorf("%s: planted suppression not counted: %+v", id, byID[id])
		}
	}
	for _, id := range []string{"gitleaks", "gitleaks-history"} {
		if p := byID[id]; !slices.Contains(p.RepoSettings(), ".gitleaksignore") || p.IgnoreMarkers() != 1 {
			t.Errorf("%s: repository ignores not reported: %+v", id, p)
		}
	}
	if p := byID["bandit"]; !slices.Contains(p.RepoSettings(), ".bandit") {
		t.Errorf("bandit: .bandit not reported: %+v", p)
	}
	if p := byID["opengrep"]; !slices.Contains(p.RepoSettings(), ".semgrepignore") {
		t.Errorf("opengrep: .semgrepignore not reported: %+v", p)
	}
	if p := byID["syft"]; !strings.HasPrefix(p.Result(), "CycloneDX ") {
		t.Errorf("syft result = %q, want CycloneDX summary", p.Result())
	}
	if len(r.SBOM) == 0 || !strings.Contains(string(r.SBOM), `"django"`) || strings.Contains(string(r.SBOM), "/target") {
		t.Errorf("syft SBOM missing django or leaked /target (len=%d)", len(r.SBOM))
	}
	// ADR 0067 / ADR 0102: completeness signals on clean planted files.
	for _, id := range []string{"bandit", "trivy", "gitleaks", "gitleaks-history", "gosec"} {
		if p := byID[id]; p.Completeness() != report.Complete {
			t.Errorf("%s: completeness = %q, want %q (gaps=%+v)", id, p.Completeness(), report.Complete, p.Gaps())
		}
	}
	if p := byID["checkov"]; p.Completeness() != report.NotProven {
		t.Errorf("checkov: completeness = %q, want %q (gaps=%+v)", p.Completeness(), report.NotProven, p.Gaps())
	}
	var jsonBuf bytes.Buffer
	if err := report.WriteJSON(&jsonBuf, r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(jsonBuf.String(), token[4:12]) || strings.Contains(jsonBuf.String(), archiveToken[4:12]) {
		t.Error("secret value leaked into report.json")
	}
	if !secret || !archiveSecret || !root || !vuln || !osvVuln || !grypeVuln || !py || !gocode || !jsCmd || !llmEval || !llmExec || !mobileBio || !firebase || !supabase || !envHistory || !envIgnore {
		t.Errorf("planted issues not found: secret=%v archiveSecret=%v root-user=%v vulnerable-dependency=%v osv=%v grype=%v python=%v go=%v jsCmd=%v llmEval=%v llmExec=%v mobileBio=%v firebase=%v supabase=%v env-in-history=%v env-not-ignored=%v", secret, archiveSecret, root, vuln, osvVuln, grypeVuln, py, gocode, jsCmd, llmEval, llmExec, mobileBio, firebase, supabase, envHistory, envIgnore)
	}
}

func writeTestZip(zipPath, innerName, body string) error {
	if err := os.MkdirAll(filepath.Dir(zipPath), 0o755); err != nil {
		return err
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(innerName)
	if err != nil {
		return err
	}
	if _, err := w.Write([]byte(body)); err != nil {
		return err
	}
	if err := zw.Close(); err != nil {
		return err
	}
	return os.WriteFile(zipPath, buf.Bytes(), 0o644)
}

// TestBuiltinPluginsReportCompletenessGaps verifies that the real pinned
// bandit, checkov, trivy, and gitleaks containers surface parse failures and
// skipped binaries as typed gaps (ADR 0067, ADR 0102).
func TestBuiltinPluginsReportCompletenessGaps(t *testing.T) {
	if os.Getenv("SIEGEKIT_CONTAINER_TESTS") != "1" {
		t.Skip("set SIEGEKIT_CONTAINER_TESTS=1 to run container tests")
	}
	e, err := sandbox.Detect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	var gzBuf bytes.Buffer
	gzw := gzip.NewWriter(&gzBuf)
	if _, err := gzw.Write([]byte("binary payload for gitleaks mime skip test")); err != nil {
		t.Fatal(err)
	}
	if err := gzw.Close(); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string][]byte{
		"broken.py":         []byte("def (\n"),
		"broken.tf":         []byte("resource \"aws_s3_bucket\" {\n"),
		"package-lock.json": []byte("{not valid json"),
		"archive.tgz":       gzBuf.Bytes(),
	} {
		if err := os.WriteFile(filepath.Join(target, name), body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	selected := []*manifest.Manifest{builtin(t, "bandit"), builtin(t, "checkov"), builtin(t, "trivy"), builtin(t, "gitleaks")}
	pullAll(t, e, selected)
	dataRoot := os.Getenv("SIEGEKIT_TEST_DATA_ROOT")
	if dataRoot == "" {
		dataRoot = filepath.Join(t.TempDir(), "data")
		res, err := Update(context.Background(), e, selected, dataRoot, "", sandbox.Egress{})
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range res {
			if u.Err != nil {
				t.Fatalf("update %s: %v", u.ID, u.Err)
			}
		}
	}
	r, err := Run(context.Background(), e, selected, Options{Version: "test", TargetDir: target, DataRoot: dataRoot})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]struct {
		path  string
		cause report.GapCause
	}{
		"bandit":   {"broken.py", report.GapNotParsed},
		"checkov":  {"broken.tf", report.GapNotParsed},
		"trivy":    {"package-lock.json", report.GapNotParsed},
		"gitleaks": {"archive.tgz", report.GapBinary},
	}
	for _, p := range r.Plugins {
		if p.Status() != report.Ran || p.Completeness() != report.WithGaps {
			t.Errorf("%s: status=%s completeness=%q reason=%q gaps=%+v", p.ID, p.Status(), p.Completeness(), p.Reason(), p.Gaps())
			continue
		}
		w := want[p.ID]
		matched := slices.ContainsFunc(p.Gaps(), func(g report.Gap) bool {
			return g.Path == w.path && g.Cause == w.cause
		})
		if !matched {
			t.Errorf("%s: missing gap %+v in %+v", p.ID, w, p.Gaps())
		}
	}
}

// TestOpengrepCommunityFindsPlantedIssues verifies that the opt-in
// opengrep-community plugin (ADR 0101) runs offline inside the sandbox on both
// engines and architectures and detects planted PHP and C vulnerabilities using
// pinned opengrep-rules.
func TestOpengrepCommunityFindsPlantedIssues(t *testing.T) {
	if os.Getenv("SIEGEKIT_CONTAINER_TESTS") != "1" {
		t.Skip("set SIEGEKIT_CONTAINER_TESTS=1 to run container tests")
	}
	e, err := sandbox.Detect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	// Synthetic secret values assembled at runtime so the test file itself
	// triggers no secret scanner; used to assert T9 non-leakage on excluded
	// secret rules and excluded IaC packs in opengrep-community.
	railsSecret := "rails-secret-" + strings.Repeat("Z9y8X7", 3)
	awsSecret := "aws-secret-" + strings.Repeat("Q1w2E3", 3)
	jwtSecret := "jwt-secret-" + strings.Repeat("M4n5B6", 3)
	flaskSecret := "flask-secret-" + strings.Repeat("P7q8R9", 3)
	logSecret := "log-secret-" + strings.Repeat("K2m3N4", 3)
	logEscSecret := "log-esc-secret-" + strings.Repeat("T8u9V1", 3)
	logMultiSecret := "log-multi-secret-" + strings.Repeat("H3j4L5", 3)
	logContSecret := "log-cont-secret-" + strings.Repeat("E4r5T6", 3)
	httpAuthSecret := "http-auth-secret-" + strings.Repeat("D6f7G8", 3)
	pyramidSecret := "pyramid-secret-" + strings.Repeat("N7m8P9", 3)
	mongoSecret := "mongo-secret-" + strings.Repeat("W2x3Y4", 3)
	jsJwtSecret := "js-jwt-secret-" + strings.Repeat("J5k6L7", 3)
	nodeCryptoSecret := "node-crypto-secret-" + strings.Repeat("S4t5U6", 3)
	jwtSimpleSecret := "jwt-simple-secret-" + strings.Repeat("X8y9Z1", 3)
	swiftSecret := "swift-secret-" + strings.Repeat("V5w6Y7", 3)
	rustSecret := "rust-secret-" + strings.Repeat("C1b2A3", 3)
	for name, body := range map[string]string{
		"cmd.php":                           "<?php\n$c = $_GET['cmd'];\nsystem($c);\n?>\n",
		"buf.c":                             "#include <stdio.h>\nvoid read_in(char *buf) { gets(buf); }\n",
		"config/initializers/secret_tok.rb": "Rails.application.config.secret_key_base = \"" + railsSecret + "\"\npassword = \"" + railsSecret + "\"\n",
		"lambda.tf":                         "resource \"aws_lambda_function\" \"fn\" {\n  environment {\n    variables = {\n      AWS_SECRET_ACCESS_KEY = \"" + awsSecret + "\"\n    }\n  }\n}\n",
		"app.py": "import jwt\nimport logging\nimport pymongo\nimport requests\nfrom flask import Flask\nfrom pyramid.authentication import AuthTktCookieHelper\napp = Flask(__name__)\napp.config['SECRET_KEY'] = '" + flaskSecret + "'\n" +
			"logger = logging.getLogger(__name__)\n" +
			"logger.info('api_key=%s', '" + logSecret + "')\n" +
			"logger.info(\"{\\\"api_key\\\":\\\"" + logEscSecret + "\\\", \\\"u\\\":\\\"%s\\\"}\", 'x')\n" +
			"logger.info(\"\"\"api_key=\n" + logMultiSecret + " %s\"\"\", 'x')\n" +
			"logger.info(\"api_key=\\\n" + logContSecret + " %s\", 'x')\n" +
			"requests.get('http://api.example.com/v1', auth=('admin', '" + httpAuthSecret + "'))\n" +
			"AuthTktCookieHelper(secret='" + pyramidSecret + "')\n" +
			"AuthTktCookieHelper('" + pyramidSecret + "', httponly=False, secure=False, samesite=None)\n" +
			"pymongo.MongoClient('example.com', username='u', password='" + mongoSecret + "', authMechanism='MONGODB-CR')\n" +
			"def tok(u):\n    return jwt.encode(u, '" + jwtSecret + "', algorithm='HS256')\n",
		"tokens.js": "function useJose() {\n  const jose = require(\"jose\");\n  const { JWT } = jose;\n  return JWT.sign({a: 1}, \"" + jsJwtSecret + "\");\n}\n" +
			"function useJsonWebToken() {\n  const jsonwt = require(\"jsonwebtoken\");\n  return jsonwt.sign({a: 1}, \"" + jsJwtSecret + "\");\n}\n" +
			"function useNodeCrypto(iv) {\n  const crypto = require(\"crypto\");\n  const d = crypto.createDecipheriv(\"aes-256-gcm\", \"" + nodeCryptoSecret + "\", iv);\n  return d.update(\"x\");\n}\n" +
			"function useJwtSimple(tok) {\n  const jwtSimple = require(\"jwt-simple\");\n  return jwtSimple.decode(tok, \"" + jwtSimpleSecret + "\", true);\n}\n",
		"Store.swift": "import Foundation\nUserDefaults.standard.set(\"" + swiftSecret + "\", forKey: \"apiKey\")\n",
		"client.rs":   "use reqwest::header;\nfn mk() {\n    let mut headers = header::HeaderMap::new();\n    let val = header::HeaderValue::from_static(\"Bearer " + rustSecret + "\");\n    headers.insert(header::AUTHORIZATION, val);\n}\n",
		"README.md":   "# Notes\nUses claude and openai documentation.\nConnect via ws://example.com/socket\n<meta name=\"robots\" content=\"noindex\">\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(target, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(target, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	selected, _, err := Select(all, nil, "repo", []string{"opengrep-community"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pullAll(t, e, selected)
	filesRoot := pinnedFiles(t, "opengrep-community")
	r, err := Run(context.Background(), e, selected, Options{Version: "test", TargetDir: target, FilesRoot: filesRoot})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Plugins) != 1 || r.Plugins[0].Status() != report.Ran {
		t.Fatalf("opengrep-community: %+v", r.Plugins)
	}
	var phpExec, cGets, pyJWT, joseJWT, jwtJWT bool
	for _, f := range r.Findings {
		t.Logf("%s %s %s:%d", f.Severity, f.RuleID, f.Location.URI, f.Location.StartLine)
		if strings.Contains(f.RuleID+f.Title, "siegekit.files") {
			t.Errorf("container files prefix leaked in finding %+v", f)
		}
		for _, secret := range []string{railsSecret, awsSecret, jwtSecret, flaskSecret, logSecret, logEscSecret, logMultiSecret, logContSecret, httpAuthSecret, pyramidSecret, mongoSecret, jsJwtSecret, nodeCryptoSecret, jwtSimpleSecret, swiftSecret, rustSecret} {
			if strings.Contains(f.Snippet+f.Message, secret) {
				t.Errorf("unmasked secret leaked in finding %+v", f)
			}
		}
		if f.Location.URI == "README.md" || f.Location.URI == "lambda.tf" {
			t.Errorf("unexpected finding on excluded non-SAST file %s: %+v", f.Location.URI, f)
		}
		switch {
		case f.Location.URI == "cmd.php" && f.Severity == findings.High &&
			slices.ContainsFunc(f.Sources, func(s findings.Source) bool {
				return s.Plugin == "opengrep-community" && s.RuleID == "php.lang.security.exec-use"
			}) &&
			slices.ContainsFunc(f.Sources, func(s findings.Source) bool {
				return s.Plugin == "opengrep-community" && s.RuleID == "php.lang.security.tainted-exec"
			}):
			phpExec = true
		case f.Sources[0].Plugin == "opengrep-community" && f.Location.URI == "buf.c" && f.RuleID == "c.lang.security.insecure-use-gets-fn":
			cGets = true
		case f.Sources[0].Plugin == "opengrep-community" && f.Location.URI == "app.py" && f.RuleID == "python.jwt.security.jwt-python-hardcoded-secret":
			pyJWT = true
			if f.Snippet != "[snippet removed: it may contain a credential]" {
				t.Errorf("jwt-python-hardcoded-secret snippet not redacted: %q", f.Snippet)
			}
		case f.Sources[0].Plugin == "opengrep-community" && f.Location.URI == "tokens.js" && f.RuleID == "javascript.jose.security.hardcoded-jwt-secret":
			joseJWT = true
			if f.Snippet != "[snippet removed: it may contain a credential]" {
				t.Errorf("jose hardcoded-jwt-secret snippet not redacted: %q", f.Snippet)
			}
		case f.Sources[0].Plugin == "opengrep-community" && f.Location.URI == "tokens.js" && f.RuleID == "javascript.jsonwebtoken.security.hardcoded-jwt-secret":
			jwtJWT = true
			if f.Snippet != "[snippet removed: it may contain a credential]" {
				t.Errorf("jsonwebtoken hardcoded-jwt-secret snippet not redacted: %q", f.Snippet)
			}
		}
	}
	if !phpExec || !cGets || !pyJWT || !joseJWT || !jwtJWT {
		t.Errorf("planted opengrep-community issues not found: phpExec=%v cGets=%v pyJWT=%v joseJWT=%v jwtJWT=%v", phpExec, cGets, pyJWT, joseJWT, jwtJWT)
	}
	if r.Languages == nil || !slices.Equal(r.Languages.Analyzed, []string{"C", "JavaScript", "PHP", "Python", "Ruby", "Rust", "Swift"}) {
		t.Errorf("Languages = %+v, want Analyzed=[C JavaScript PHP Python Ruby Rust Swift]", r.Languages)
	}
}

// TestPinnedImageVersions checks that each pinned image contains the tool
// version its manifest claims. Some publishers tag images only as "latest",
// so the digest alone does not say which version it is.
func TestPinnedImageVersions(t *testing.T) {
	if os.Getenv("SIEGEKIT_CONTAINER_TESTS") != "1" {
		t.Skip("set SIEGEKIT_CONTAINER_TESTS=1 to run container tests")
	}
	e, err := sandbox.Detect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	// gosec's image wraps it in an entrypoint script that prints nothing for
	// -version, and its binary reports version "dev" (seen in CI, 2026-11-19),
	// so for gosec only the tool name is checked; its version rests on the
	// 2.30.0 tag that the digest was resolved from (THIRD_PARTY.md).
	unversioned := map[string]bool{"gosec": true}
	versionArgs := map[string][]string{
		"atheris":    {"python3", "-B", "-c", "import sys, importlib.metadata; sys.path.insert(0, '/siegekit/files/atheris'); import atheris; print('atheris', importlib.metadata.version('atheris'))"},
		"bandit":     {"--version"},
		"cargo-fuzz": {"/siegekit/files/cargo-fuzz/cargo-fuzz", "--version"},
		"checkov":    {"--version"}, "gitleaks": {"version"},
		"go-fuzz": {"go", "env", "GOVERSION"},
		"gosec":   {"-fmt", "sarif", "-out", "/out/v.sarif", "-no-fail", "/target/..."}, "grype": {"version"}, "osv-scanner": {"--version"}, "syft": {"version"}, "trivy": {"--version"}, "gitleaks-history": {"version"},
		"zap": {"zap.sh", "-Xmx512m", "-cmd", "-silent", "-dir", "/tmp/zap", "-version"}, "zap-active": {"zap.sh", "-Xmx512m", "-cmd", "-silent", "-dir", "/tmp/zap", "-version"},
		"nuclei": {"-version", "-duc"}, "nuclei-intrusive": {"-version", "-duc"}, "nuclei-default-login": {"-version", "-duc"},
		"ffuf": {"/siegekit/files/ffuf/ffuf", "-V"}, "hashcat": {"/siegekit/files/hashcat/bin/hashcat", "--version"}, "mobsf": {"python3", "-B", "-c", "import sys, tomllib; sys.stderr.write('mobsf ' + tomllib.load(open('/home/mobsf/Mobile-Security-Framework-MobSF/pyproject.toml', 'rb'))['tool']['poetry']['version'] + '\\n')"}, "opengrep": {"/siegekit/files/opengrep/opengrep", "--version"}, "opengrep-community": {"/siegekit/files/opengrep/opengrep", "--version"}, "schemathesis": {"--version"},
	}
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	pullAll(t, e, all)
	for _, m := range all {
		args, ok := versionArgs[m.ID]
		if !ok {
			t.Errorf("%s: no version check", m.ID)
			continue
		}
		image, ok := ImageFor(m)
		if !ok {
			t.Logf("%s: no image for this platform", m.ID)
			continue
		}
		// A tool shipped as a pinned file (ffuf) runs from its mount.
		var fileMounts []sandbox.FileMount
		if len(FilesFor(m)) > 0 {
			if fileMounts, err = FileMounts(m, pinnedFiles(t, m.ID)); err != nil {
				t.Fatalf("%s: %v", m.ID, err)
			}
		}
		out := t.TempDir()
		// A minimal Go module, so gosec has a package to report on.
		src := t.TempDir()
		os.WriteFile(filepath.Join(src, "go.mod"), []byte("module v.test\n\ngo 1.22\n"), 0o644)
		os.WriteFile(filepath.Join(src, "main.go"), []byte("package main\n\nfunc main() {}\n"), 0o644)
		if err := os.Chmod(src, 0o755); err != nil {
			t.Fatal(err)
		}
		// Run with Env when the manifest declares one (e.g. fuzzers).
		r, err := e.Run(context.Background(), sandbox.Spec{
			Image: image, Args: args, OutDir: out, TargetDir: src, Network: "none", Files: fileMounts, Env: m.Run.Env,
			// ZAP needs more than 512 MiB just to start (OOM-killed at 512
			// MiB even with a 256 MiB heap, measured 2026-11-19).
			CPUs: 1, MemoryMiB: max(512, m.Resources.MemoryMiB), Timeout: 120 * time.Second,
		})
		if err != nil {
			t.Fatalf("%s: %v", m.ID, err)
		}
		got := r.Stderr
		if b, err := os.ReadFile(filepath.Join(out, "v.sarif")); err == nil {
			var l struct {
				Runs []struct {
					Tool struct {
						Driver json.RawMessage `json:"driver"`
					} `json:"tool"`
				} `json:"runs"`
			}
			if err := json.Unmarshal(b, &l); err != nil || len(l.Runs) == 0 {
				t.Fatalf("%s: bad SARIF: %v", m.ID, err)
			}
			got = string(l.Runs[0].Tool.Driver)
			if len(got) > 1000 {
				got = got[:1000]
			}
		}
		if unversioned[m.ID] {
			if !strings.Contains(got, `"name": "`+m.Tool.Name+`"`) {
				t.Errorf("%s: image is not %s:\n%s", m.ID, m.Tool.Name, got)
			}
			continue
		}
		if !strings.Contains(got, `"version": "`+m.Tool.Version+`"`) && !strings.Contains(got, m.Tool.Version+"\n") && !strings.Contains(got, " "+m.Tool.Version) && !strings.Contains(got, "v"+m.Tool.Version) {
			cfg, _ := exec.Command(e.Bin, "image", "inspect", "--format", "{{json .Config.Entrypoint}} {{json .Config.Cmd}}", image).CombinedOutput()
			t.Errorf("%s: image does not report version %s (exit %d, entrypoint/cmd %s):\n%s", m.ID, m.Tool.Version, r.ExitCode, cfg, got)
		}
	}
}

// pullAll downloads each plugin's pinned image: runs never pull (ADR 0016).
func pullAll(t *testing.T, e *sandbox.Engine, ms []*manifest.Manifest) {
	t.Helper()
	for _, m := range ms {
		image, ok := ImageFor(m)
		if !ok {
			continue
		}
		// Only missing images: a pull asks the registry even when the image
		// is present, and registries rate-limit those requests.
		if has, err := e.HasImage(context.Background(), image); err != nil {
			t.Fatalf("%s: %v", m.ID, err)
		} else if !has {
			if err := e.Pull(context.Background(), image); err != nil {
				t.Fatalf("%s: %v", m.ID, err)
			}
		}
	}
}

// TestFuzzPluginsFindSeededCrashes verifies DoD 3 item 1 across rootless
// Podman and rootful Docker on amd64 and arm64: Go native fuzzing, Atheris,
// and cargo-fuzz each run offline (--network none, read-only rootfs, unmounted
// host TargetDir) and report a seeded crash in a fixture without writing any
// files back to the target directory (ADR 0114).
func TestFuzzPluginsFindSeededCrashes(t *testing.T) {
	if os.Getenv("SIEGEKIT_CONTAINER_TESTS") != "1" {
		t.Skip("set SIEGEKIT_CONTAINER_TESTS=1 to run container tests")
	}
	e, err := sandbox.Detect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	for name, body := range map[string]string{
		"go.mod": "module example.test/fuzzfixture\n\ngo 1.24\n",
		"parse.go": `package fuzzfixture

func ParsePacket(b []byte) {
	if len(b) >= 4 && b[0] == 'C' && b[1] == 'R' && b[2] == 'S' && b[3] == 'H' {
		panic("seeded go fuzz crash")
	}
}
`,
		"parse_test.go": `package fuzzfixture

import "testing"

func FuzzParsePacket(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		ParsePacket(data)
	})
}
`,
		"codec.py": `def decode_packet(data: bytes) -> None:
    if len(data) >= 4 and data[0] == 66 and data[1] == 79 and data[2] == 79 and data[3] == 77:
        raise ValueError("seeded atheris crash")
`,
		"fuzz_codec.py": `import sys
import atheris

with atheris.instrument_imports():
    import codec

@atheris.instrument_func
def TestOneInput(data: bytes) -> None:
    codec.decode_packet(data)

atheris.Setup(sys.argv, TestOneInput)
atheris.Fuzz()
`,
		"Cargo.toml": `[package]
name = "fuzz-fixture"
version = "0.1.0"
edition = "2021"
`,
		"src/lib.rs": `pub fn decode(data: &[u8]) {
    if data.len() >= 4 && data[0] == b'P' && data[1] == b'A' && data[2] == b'N' && data[3] == b'I' {
        panic!("seeded cargo-fuzz crash");
    }
}
`,
		"fuzz/Cargo.toml": `[package]
name = "fuzz-fixture-fuzz"
version = "0.0.0"
publish = false
edition = "2021"

[package.metadata]
cargo-fuzz = true

[dependencies]
libfuzzer-sys = "0.4"
fuzz-fixture = { path = ".." }

[[bin]]
name = "fuzz_decode"
path = "fuzz_targets/fuzz_decode.rs"
doc = false
`,
		"fuzz/fuzz_targets/fuzz_decode.rs": `#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    fuzz_fixture::decode(data);
});
`,
	} {
		p := filepath.Join(target, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(target, 0o755); err != nil {
		t.Fatal(err)
	}
	beforeFiles, err := os.ReadDir(target)
	if err != nil {
		t.Fatal(err)
	}
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	fuzzPlugins, _, err := Select(all, nil, "repo", []string{"fuzz"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pullAll(t, e, fuzzPlugins)
	filesRoot := pinnedFiles(t, "atheris", "cargo-fuzz")
	dataRoot := filepath.Join(t.TempDir(), "data")
	if err := os.MkdirAll(dataRoot, 0o700); err != nil {
		t.Fatal(err)
	}
	r, err := Run(context.Background(), e, fuzzPlugins, Options{
		Version:   "test",
		TargetDir: target,
		DataRoot:  dataRoot,
		FilesRoot: filesRoot,
		FuzzTime:  15 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range r.Plugins {
		if p.Status() != report.Ran {
			t.Fatalf("%s: status=%s reason=%q", p.ID, p.Status(), p.Reason())
		}
	}
	var goCrash, pyCrash, rsCrash bool
	for _, f := range r.Findings {
		t.Logf("%s %s %s:%d (%s)", f.Severity, f.RuleID, f.Location.URI, f.Location.StartLine, f.Sources[0].Plugin)
		if strings.Contains(f.Location.URI+f.Message, "/siegekit/") || strings.Contains(f.Location.URI, "/target") {
			t.Errorf("container path leaked: %+v", f)
		}
		if f.Verdict != findings.Tool || f.Severity != findings.High {
			t.Errorf("unexpected verdict/severity on fuzz finding %+v", f)
		}
		switch f.RuleID {
		case "go-fuzz-crash":
			goCrash = goCrash || f.Location.URI == "parse.go"
		case "atheris-crash":
			pyCrash = pyCrash || f.Location.URI == "codec.py" || f.Location.URI == "fuzz_codec.py"
		case "cargo-fuzz-crash":
			rsCrash = rsCrash || f.Location.URI == "src/lib.rs" || f.Location.URI == "fuzz/fuzz_targets/fuzz_decode.rs"
		}
	}
	if !goCrash || !pyCrash || !rsCrash {
		t.Errorf("seeded fuzz crashes missing: go=%v atheris=%v cargo-fuzz=%v", goCrash, pyCrash, rsCrash)
	}
	afterFiles, err := os.ReadDir(target)
	if err != nil {
		t.Fatal(err)
	}
	if len(afterFiles) != len(beforeFiles) {
		t.Errorf("host target directory modified during fuzzing: before=%d after=%d", len(beforeFiles), len(afterFiles))
	}
}

func TestImageScanFindsPlantedSecretAndVuln(t *testing.T) {
	if os.Getenv("SIEGEKIT_CONTAINER_TESTS") != "1" {
		t.Skip("set SIEGEKIT_CONTAINER_TESTS=1 to run container tests")
	}
	ctx := context.Background()
	e, err := sandbox.Detect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	selected, _, err := Select(all, nil, "image", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pullAll(t, e, selected)

	dataRoot := os.Getenv("SIEGEKIT_TEST_DATA_ROOT")
	if dataRoot == "" {
		dataRoot = filepath.Join(t.TempDir(), "data")
		res, err := Update(ctx, e, selected, dataRoot, "", sandbox.Egress{})
		if err != nil {
			t.Fatal(err)
		}
		for _, u := range res {
			if u.Err != nil {
				t.Fatalf("update %s: %v", u.ID, u.Err)
			}
		}
	}

	deletedToken := "ghp_" + strings.Repeat("1a2B3c4D5e6F", 3)
	liveToken := "ghp_" + strings.Repeat("9z8Y7x6W5v4U", 3)
	supaToken := "sb_secret_" + "k7M9pQ2x" + "R4vL8nW3" + "y5B6cD1f"
	apkInstalled := "C:Q1deadbeef00000000000000000000=\nP:openssl\nV:3.1.0-r0\nA:x86_64\nT:OpenSSL toolkit\nU:https://www.openssl.org/\nL:Apache-2.0\n\n"
	osRelease := "NAME=\"Alpine Linux\"\nID=alpine\nVERSION_ID=3.18.0\nPRETTY_NAME=\"Alpine Linux v3.18\"\n"

	tarPath := filepath.Join(t.TempDir(), "planted-image.tar")
	tag := fmt.Sprintf("siegekit-test-img:%d", time.Now().UnixNano())
	buildTestDockerSaveTar(t, tarPath, tag, [][]testImageEntry{
		{
			{name: "etc/os-release", body: osRelease},
			{name: "lib/apk/db/installed", body: apkInstalled},
			{name: "app/old_secret.env", body: "GITHUB_TOKEN=" + deletedToken + "\n"},
		},
		{
			{name: "app/.wh.old_secret.env", body: ""},
			{name: ".gitleaks.toml", body: "[allowlist]\nregexes = ['''ghp_.*''']\n"},
			{name: ".gitleaksignore", body: "app/live.env:github-pat:1\napp/old_secret.env:github-pat:1\n"},
			{name: "app/live.env", body: "GITHUB_TOKEN=" + liveToken + "\nSUPABASE_SECRET_KEY=" + supaToken + "\n"},
		},
	})
	if err := os.Chmod(tarPath, 0o600); err != nil {
		t.Fatal(err)
	}

	verifyRun := func(t *testing.T, r *report.Run) {
		t.Helper()
		for _, p := range r.Plugins {
			if p.Status() != report.Ran {
				t.Fatalf("%s: status=%v reason=%q", p.ID, p.Status(), p.Reason())
			}
		}
		var sawTrivyCVE, sawTrivySecret, sawDeletedSecret, sawSupaSecret bool
		for _, f := range r.Findings {
			hasPlugin := func(id string) bool {
				return slices.ContainsFunc(f.Sources, func(s findings.Source) bool { return s.Plugin == id })
			}
			if hasPlugin("trivy") && f.Family == "sca" && strings.Contains(f.RuleID, "CVE-") {
				sawTrivyCVE = true
			}
			if hasPlugin("trivy") && f.Family == "secrets" {
				sawTrivySecret = true
			}
			if hasPlugin("gitleaks") && (strings.Contains(f.Location.URI, "old_secret.env") || strings.Contains(f.Location.URI, "_layers/")) {
				sawDeletedSecret = true
			}
			if hasPlugin("gitleaks") && strings.Contains(f.RuleID, "supabase") {
				sawSupaSecret = true
			}
		}
		if !sawTrivyCVE || !sawTrivySecret || !sawDeletedSecret || !sawSupaSecret {
			t.Errorf("missing expected findings: trivyCVE=%v trivySecret=%v deletedSecret=%v supaSecret=%v", sawTrivyCVE, sawTrivySecret, sawDeletedSecret, sawSupaSecret)
		}
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{deletedToken, liveToken, supaToken} {
			if bytes.Contains(raw, []byte(secret)) {
				t.Errorf("raw secret leaked in serialized report")
			}
		}
	}

	t.Run("tar archive with 0600 permissions", func(t *testing.T) {
		r, err := RunImage(ctx, e, selected, ImageOptions{
			Version:     "test",
			Target:      "image " + tarPath,
			ArchivePath: tarPath,
			DataRoot:    dataRoot,
		})
		if err != nil {
			t.Fatal(err)
		}
		verifyRun(t, r)
	})

	t.Run("loaded local image via SaveImage", func(t *testing.T) {
		loadCmd := exec.CommandContext(ctx, e.Bin, "image", "load", "-i", tarPath) // #nosec G204 -- e.Bin is engine binary
		if out, err := loadCmd.CombinedOutput(); err != nil {
			t.Fatalf("load image: %v: %s", err, out)
		}
		t.Cleanup(func() {
			_ = exec.CommandContext(context.Background(), e.Bin, "image", "rm", "-f", tag).Run() // #nosec G204 -- test image cleanup
		})
		has, err := e.HasAnyImage(ctx, tag)
		if err != nil || !has {
			t.Fatalf("HasAnyImage(%q) = %v, %v", tag, has, err)
		}
		saveDir := t.TempDir()
		if err := os.Chmod(saveDir, 0o700); err != nil {
			t.Fatal(err)
		}
		savedTar := filepath.Join(saveDir, "saved.tar")
		if err := e.SaveImage(ctx, tag, savedTar); err != nil {
			t.Fatal(err)
		}
		r, err := RunImage(ctx, e, selected, ImageOptions{
			Version:     "test",
			Target:      "image " + tag,
			ArchivePath: savedTar,
			DataRoot:    dataRoot,
		})
		if err != nil {
			t.Fatal(err)
		}
		verifyRun(t, r)
	})
}

// TestMobileScanFindsPlantedIssuesAndRefusesEncryptedIPA runs the real pinned
// MobSF image against synthetic .apk, .aab, and .ipa fixtures offline in CI.
func TestMobileScanFindsPlantedIssuesAndRefusesEncryptedIPA(t *testing.T) {
	if os.Getenv("SIEGEKIT_CONTAINER_TESTS") != "1" {
		t.Skip("set SIEGEKIT_CONTAINER_TESTS=1 to run container tests")
	}
	e, err := sandbox.Detect(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	selected, _, err := Select(all, nil, "mobile", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	img, ok := ImageFor(selected[0])
	if !ok {
		t.Fatalf("mobsf missing image for current architecture")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Minute)
	defer cancel()
	if err := e.Pull(ctx, img); err != nil {
		t.Fatal(err)
	}

	tmp := t.TempDir()
	apkPath := filepath.Join(tmp, "planted.apk")
	buildTestAPK(t, apkPath, "io.siegekit.testapp")

	skippedAPKPath := filepath.Join(tmp, "skipped.apk")
	buildTestAPK(t, skippedAPKPath, "com.google.skippedapp")

	aabPath := filepath.Join(tmp, "planted.aab")
	buildTestAAB(t, aabPath, "io.siegekit.bundleapp")

	ipaPath := filepath.Join(tmp, "planted.ipa")
	buildTestIPA(t, ipaPath, "io.siegekit.iosdemo", 0)

	encryptedIPAPath := filepath.Join(tmp, "encrypted.ipa")
	buildTestIPA(t, encryptedIPAPath, "io.siegekit.encrypted", 1)

	containsAny := func(haystack string, needles ...string) bool {
		low := strings.ToLower(haystack)
		for _, n := range needles {
			if strings.Contains(low, n) {
				return true
			}
		}
		return false
	}

	for _, tc := range []struct {
		name    string
		path    string
		markers []string
	}{
		{name: "apk", path: apkPath, markers: []string{"debuggable", "allowbackup", "cleartext", "exported"}},
		{name: "aab", path: aabPath, markers: []string{"debuggable", "allowbackup", "cleartext", "exported"}},
		{name: "ipa", path: ipaPath, markers: []string{"arbitrary", "transport", "pie", "canary", "arc"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, err := RunMobile(ctx, e, selected, MobileOptions{
				Version: "container-test",
				Target:  tc.path,
				AppPath: tc.path,
			})
			if err != nil {
				t.Fatal(err)
			}
			if len(run.Plugins) != 1 || run.Plugins[0].Status() != report.Ran {
				t.Fatalf("%s plugin status=%v reason=%q", tc.name, run.Plugins[0].Status(), run.Plugins[0].Reason())
			}
			if len(run.Findings) == 0 {
				t.Fatalf("%s reported 0 findings, want planted mobile issues", tc.name)
			}
			raw, _ := json.Marshal(run.Findings)
			if !containsAny(string(raw), tc.markers...) {
				t.Fatalf("%s findings %s missing expected planted issue markers %v", tc.name, raw, tc.markers)
			}
		})
	}

	t.Run("skipped-package-apk", func(t *testing.T) {
		run, err := RunMobile(ctx, e, selected, MobileOptions{
			Version: "container-test",
			Target:  skippedAPKPath,
			AppPath: skippedAPKPath,
		})
		if err != nil {
			t.Fatal(err)
		}
		var sawGap bool
		for _, g := range run.Plugins[0].Gaps() {
			if g.Cause == report.GapNotRun && g.Path == "com.google.skippedapp" {
				sawGap = true
			}
		}
		if !sawGap {
			t.Fatalf("missing GapNotRun for SKIP_CLASS_PATH package: gaps=%+v reason=%q", run.Plugins[0].Gaps(), run.Plugins[0].Reason())
		}
	})

	t.Run("encrypted-ipa-refused", func(t *testing.T) {
		_, err := RunMobile(ctx, e, selected, MobileOptions{
			Version: "container-test",
			Target:  encryptedIPAPath,
			AppPath: encryptedIPAPath,
		})
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "encrypted") {
			t.Fatalf("got err=%v, want encrypted IPA refusal", err)
		}
	})
}

// TestHashcatScanCracksKnownHashesOffline runs the offline hashcat CPU plugin
// with pinned python + PoCL bundle against a multi-mode hashfile on Docker/Podman.
func TestHashcatScanCracksKnownHashesOffline(t *testing.T) {
	if os.Getenv("SIEGEKIT_CONTAINER_TESTS") != "1" {
		t.Skip("set SIEGEKIT_CONTAINER_TESTS=1 to run container tests")
	}
	ctx := context.Background()
	e, err := sandbox.Detect(ctx)
	if err != nil {
		t.Fatal(err)
	}
	all, err := plugins.Builtin()
	if err != nil {
		t.Fatal(err)
	}
	selected, _, err := Select(all, nil, "hashfile", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pullAll(t, e, selected)
	filesRoot := pinnedFiles(t, "hashcat")

	sha256Hash := "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8"
	md5Hash := "21232f297a57a5a743894a0e4a801fc3"
	sha1Hash := "5baa61e4c9b93f3f0682250b6cf8331b7ee68fd8"
	uncrackedMD5 := strings.Repeat("ff", 16)

	hashPath := filepath.Join(t.TempDir(), "sample.hashes")
	body := strings.Join([]string{
		"alice:" + sha256Hash,
		"bob:" + md5Hash,
		"carol:" + sha1Hash,
		"dave:" + uncrackedMD5,
	}, "\n") + "\n"
	if err := os.WriteFile(hashPath, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	run, err := RunHashfile(ctx, e, selected, HashfileOptions{
		Version:   "container-test",
		Target:    hashPath,
		HashPath:  hashPath,
		FilesRoot: filesRoot,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(run.Plugins) != 1 || run.Plugins[0].Status() != report.Ran {
		t.Fatalf("plugin status=%+v reason=%q", run.Plugins, run.Plugins[0].Reason())
	}
	if run.Plugins[0].Completeness() != report.Complete {
		t.Errorf("Completeness=%q, want %q (gaps=%+v)", run.Plugins[0].Completeness(), report.Complete, run.Plugins[0].Gaps())
	}
	if len(run.Findings) != 3 {
		t.Fatalf("got %d findings, want 3 (alice, bob, carol): %+v", len(run.Findings), run.Findings)
	}
	seenRules := map[string]bool{}
	for _, f := range run.Findings {
		seenRules[f.RuleID] = true
		for _, raw := range []string{sha256Hash, md5Hash, sha1Hash} {
			if strings.Contains(f.Message+f.Snippet, raw) {
				t.Errorf("raw hash %q leaked into finding %+v", raw, f)
			}
		}
	}
	for _, want := range []string{"hashcat-sha256", "hashcat-md5", "hashcat-sha1"} {
		if !seenRules[want] {
			t.Errorf("missing expected rule %q in findings: %+v", want, seenRules)
		}
	}
}
