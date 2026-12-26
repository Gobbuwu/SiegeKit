package imagetar

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func addTarFile(t *testing.T, tw *tar.Writer, name string, data []byte, typeflag byte, linkname string, mode int64) {
	t.Helper()
	hdr := &tar.Header{
		Name:     name,
		Typeflag: typeflag,
		Linkname: linkname,
		Mode:     mode,
	}
	if typeflag == tar.TypeReg {
		hdr.Size = int64(len(data))
	}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if typeflag == tar.TypeReg && len(data) > 0 {
		if _, err := tw.Write(data); err != nil {
			t.Fatal(err)
		}
	}
}

func makeLayerTar(t *testing.T, gz bool, fn func(tw *tar.Writer)) []byte {
	t.Helper()
	var buf bytes.Buffer
	var gw *gzip.Writer
	var tw *tar.Writer
	if gz {
		gw = gzip.NewWriter(&buf)
		tw = tar.NewWriter(gw)
	} else {
		tw = tar.NewWriter(&buf)
	}
	fn(tw)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if gw != nil {
		if err := gw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

func TestExtractDockerSavePreservesDeletedAndOverwrittenLayers(t *testing.T) {
	tarPath := filepath.Join(t.TempDir(), "app.tar")
	err := BuildFixtureTar(tarPath, FixtureSpec{
		RepoTag: "fixture:local",
		Arch:    "amd64",
		OS:      "linux",
		Env:     []string{"APP_ENV=prod"},
		Layers: []FixtureLayer{
			{
				Files: map[string]string{
					"etc/alpine-release":  "3.18.0\n",
					"app/deleted.env":     "OLD=deleted\n",
					"app/overwritten.env": "VER=0\n",
				},
			},
			{
				Files: map[string]string{
					"app/.wh.deleted.env": "",
					"app/overwritten.env": "VER=1\n",
					"app/active.env":      "KEY=active\n",
				},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	dst := filepath.Join(t.TempDir(), "extracted")
	res, err := Extract(context.Background(), tarPath, dst)
	if err != nil {
		t.Fatal(err)
	}
	if res.Format != "docker-save" || res.Layers != 2 {
		t.Errorf("res = %+v, want docker-save with 2 layers", res)
	}
	// Whiteout-deleted file remains preserved at its original path.
	if b, err := os.ReadFile(filepath.Join(dst, "app", "deleted.env")); err != nil || string(b) != "OLD=deleted\n" {
		t.Errorf("deleted.env = %q err=%v", b, err)
	}
	// Overwritten file keeps layer 1 at primary path and layer 0 under _layers/0.
	if b, err := os.ReadFile(filepath.Join(dst, "app", "overwritten.env")); err != nil || string(b) != "VER=1\n" {
		t.Errorf("overwritten.env = %q err=%v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "_layers", "0", "app", "overwritten.env")); err != nil || string(b) != "VER=0\n" {
		t.Errorf("_layers/0/app/overwritten.env = %q err=%v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "image-config.json")); err != nil || !strings.Contains(string(b), "APP_ENV=prod") {
		t.Errorf("image-config.json = %q err=%v", b, err)
	}
}

func TestExtractOCILayoutNestedIndexAndGzip(t *testing.T) {
	layerBytes := makeLayerTar(t, true, func(tw *tar.Writer) {
		addTarFile(t, tw, "app/oci.env", []byte("OCI=1\n"), tar.TypeReg, "", 0o644)
	})
	layerSum := sha256.Sum256(layerBytes)
	layerHex := hex.EncodeToString(layerSum[:])

	cfgBytes := []byte(`{"architecture":"arm64","os":"linux","config":{"Env":["OCI_ENV=1"]}}`)
	cfgSum := sha256.Sum256(cfgBytes)
	cfgHex := hex.EncodeToString(cfgSum[:])

	manifestJSON := []byte(`{"schemaVersion":2,"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"sha256:` + cfgHex + `","size":` + strconv.Itoa(len(cfgBytes)) + `},"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"sha256:` + layerHex + `","size":` + strconv.Itoa(len(layerBytes)) + `}]}`)
	manSum := sha256.Sum256(manifestJSON)
	manHex := hex.EncodeToString(manSum[:])

	nestedIdx := []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"sha256:` + manHex + `","size":` + strconv.Itoa(len(manifestJSON)) + `}]}`)
	nestedSum := sha256.Sum256(nestedIdx)
	nestedHex := hex.EncodeToString(nestedSum[:])

	topIdx := []byte(`{"schemaVersion":2,"manifests":[{"mediaType":"application/vnd.oci.image.index.v1+json","digest":"sha256:` + nestedHex + `","size":` + strconv.Itoa(len(nestedIdx)) + `}]}`)

	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	addTarFile(t, tw, "oci-layout", []byte(`{"imageLayoutVersion":"1.0.0"}`), tar.TypeReg, "", 0o644)
	addTarFile(t, tw, "index.json", topIdx, tar.TypeReg, "", 0o644)
	addTarFile(t, tw, "blobs/sha256/"+nestedHex, nestedIdx, tar.TypeReg, "", 0o644)
	addTarFile(t, tw, "blobs/sha256/"+manHex, manifestJSON, tar.TypeReg, "", 0o644)
	addTarFile(t, tw, "blobs/sha256/"+cfgHex, cfgBytes, tar.TypeReg, "", 0o644)
	addTarFile(t, tw, "blobs/sha256/"+layerHex, layerBytes, tar.TypeReg, "", 0o644)
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	tarPath := filepath.Join(t.TempDir(), "oci.tar")
	if err := os.WriteFile(tarPath, out.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "extracted")
	res, err := Extract(context.Background(), tarPath, dst)
	if err != nil {
		t.Fatal(err)
	}
	if res.Format != "oci" || res.Layers != 1 {
		t.Errorf("res = %+v, want oci with 1 layer", res)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "app", "oci.env")); err != nil || string(b) != "OCI=1\n" {
		t.Errorf("app/oci.env = %q err=%v", b, err)
	}
	if b, err := os.ReadFile(filepath.Join(dst, "image-config.json")); err != nil || !strings.Contains(string(b), "OCI_ENV=1") {
		t.Errorf("image-config.json = %q err=%v", b, err)
	}
}

func TestExtractHostileDefenses(t *testing.T) {
	t.Run("non-image archive rejected", func(t *testing.T) {
		tarPath := filepath.Join(t.TempDir(), "plain.tar")
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		addTarFile(t, tw, "hello.txt", []byte("hi"), tar.TypeReg, "", 0o644)
		tw.Close()
		os.WriteFile(tarPath, buf.Bytes(), 0o644)
		if _, err := Extract(context.Background(), tarPath, filepath.Join(t.TempDir(), "out")); err == nil {
			t.Fatal("expected error for non-image tar")
		}
	})

	t.Run("symlinks hardlinks traversal and size limits blocked", func(t *testing.T) {
		prevFileLimit := maxFileBytes
		maxFileBytes = 32
		defer func() { maxFileBytes = prevFileLimit }()

		outsideDir := t.TempDir()
		outsideVictim := filepath.Join(outsideDir, "victim.txt")
		os.WriteFile(outsideVictim, []byte("keep"), 0o644)

		l0 := makeLayerTar(t, false, func(tw *tar.Writer) {
			addTarFile(t, tw, "linkdir", nil, tar.TypeSymlink, outsideDir, 0o777)
			addTarFile(t, tw, "hard.txt", nil, tar.TypeLink, outsideVictim, 0o644)
			addTarFile(t, tw, "../../escape.txt", []byte("bad"), tar.TypeReg, "", 0o644)
			addTarFile(t, tw, "/abs.txt", []byte("abs"), tar.TypeReg, "", 0o644)
			addTarFile(t, tw, "big.bin", []byte(strings.Repeat("x", 64)), tar.TypeReg, "", 0o644)
		})
		l1 := makeLayerTar(t, false, func(tw *tar.Writer) {
			addTarFile(t, tw, "linkdir/pwn.txt", []byte("not-outside"), tar.TypeReg, "", 0o644)
		})

		cfg := []byte(`{"architecture":"amd64","os":"linux"}`)
		var out bytes.Buffer
		tw := tar.NewWriter(&out)
		addTarFile(t, tw, "config.json", cfg, tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "l0.tar", l0, tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "l1.tar", l1, tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "manifest.json", []byte(`[{"Config":"config.json","Layers":["l0.tar","l1.tar"]}]`), tar.TypeReg, "", 0o644)
		tw.Close()

		tarPath := filepath.Join(t.TempDir(), "hostile.tar")
		os.WriteFile(tarPath, out.Bytes(), 0o644)
		dst := filepath.Join(t.TempDir(), "dst")
		res, err := Extract(context.Background(), tarPath, dst)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(outsideDir, "pwn.txt")); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("symlink escaped to host: err=%v", err)
		}
		if !slices.ContainsFunc(res.Skipped, func(s Skipped) bool { return s.Kind == SkipSymlink && s.Path == "linkdir" }) {
			t.Errorf("missing SkipSymlink linkdir in %+v", res.Skipped)
		}
		if !slices.ContainsFunc(res.Skipped, func(s Skipped) bool { return s.Kind == SkipSymlink && s.Path == "hard.txt" }) {
			t.Errorf("missing SkipSymlink hard.txt in %+v", res.Skipped)
		}
		if !slices.ContainsFunc(res.Skipped, func(s Skipped) bool { return s.Kind == SkipTooLarge && s.Path == "big.bin" }) {
			t.Errorf("missing SkipTooLarge big.bin in %+v", res.Skipped)
		}
		// l1 writing into linkdir creates a regular file inside dst rather than following symlink.
		if b, err := os.ReadFile(filepath.Join(dst, "linkdir", "pwn.txt")); err != nil || string(b) != "not-outside" {
			t.Errorf("linkdir/pwn.txt = %q err=%v", b, err)
		}
	})

	t.Run("max files cap triggers TooManyFiles", func(t *testing.T) {
		prevMax := maxFiles
		maxFiles = 3
		defer func() { maxFiles = prevMax }()

		l0 := makeLayerTar(t, false, func(tw *tar.Writer) {
			for _, n := range []string{"a.txt", "b.txt", "c.txt", "d.txt"} {
				addTarFile(t, tw, n, []byte("x"), tar.TypeReg, "", 0o644)
			}
		})
		var out bytes.Buffer
		tw := tar.NewWriter(&out)
		addTarFile(t, tw, "cfg.json", []byte(`{}`), tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "l0.tar", l0, tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "manifest.json", []byte(`[{"Config":"cfg.json","Layers":["l0.tar"]}]`), tar.TypeReg, "", 0o644)
		tw.Close()

		tarPath := filepath.Join(t.TempDir(), "many.tar")
		os.WriteFile(tarPath, out.Bytes(), 0o644)
		res, err := Extract(context.Background(), tarPath, filepath.Join(t.TempDir(), "dst"))
		if err != nil {
			t.Fatal(err)
		}
		if !res.TooManyFiles {
			t.Fatalf("expected TooManyFiles, got %+v", res)
		}
	})

	t.Run("extracts layers in plan order when layer 1 precedes layer 0 in tar", func(t *testing.T) {
		l0 := makeLayerTar(t, false, func(tw *tar.Writer) {
			addTarFile(t, tw, "app/cfg", []byte("old-file"), tar.TypeReg, "", 0o644)
			addTarFile(t, tw, "app/shared.txt", []byte("v0"), tar.TypeReg, "", 0o644)
		})
		l1 := makeLayerTar(t, false, func(tw *tar.Writer) {
			addTarFile(t, tw, "app/cfg", nil, tar.TypeDir, "", 0o755)
			addTarFile(t, tw, "app/cfg/sub.txt", []byte("new-child"), tar.TypeReg, "", 0o644)
			addTarFile(t, tw, "app/shared.txt", []byte("v1"), tar.TypeReg, "", 0o644)
		})
		var out bytes.Buffer
		tw := tar.NewWriter(&out)
		addTarFile(t, tw, "cfg.json", []byte(`{}`), tar.TypeReg, "", 0o644)
		// Write layer 1 before layer 0 in outer tar.
		addTarFile(t, tw, "l1.tar", l1, tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "l0.tar", l0, tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "manifest.json", []byte(`[{"Config":"cfg.json","Layers":["l0.tar","l1.tar"]}]`), tar.TypeReg, "", 0o644)
		tw.Close()

		tarPath := filepath.Join(t.TempDir(), "reordered.tar")
		os.WriteFile(tarPath, out.Bytes(), 0o644)
		dst := filepath.Join(t.TempDir(), "dst")
		if _, err := Extract(context.Background(), tarPath, dst); err != nil {
			t.Fatalf("Extract failed on out-of-order layers: %v", err)
		}
		if b, err := os.ReadFile(filepath.Join(dst, "app", "cfg", "sub.txt")); err != nil || string(b) != "new-child" {
			t.Errorf("app/cfg/sub.txt = %q err=%v", b, err)
		}
		if b, err := os.ReadFile(filepath.Join(dst, "app", "shared.txt")); err != nil || string(b) != "v1" {
			t.Errorf("app/shared.txt = %q err=%v", b, err)
		}
		if b, err := os.ReadFile(filepath.Join(dst, "_layers", "0", "app", "shared.txt")); err != nil || string(b) != "v0" {
			t.Errorf("_layers/0/app/shared.txt = %q err=%v", b, err)
		}
		if b, err := os.ReadFile(filepath.Join(dst, "_layers", "0", "app", "cfg")); err != nil || string(b) != "old-file" {
			t.Errorf("_layers/0/app/cfg = %q err=%v", b, err)
		}
	})

	t.Run("dir-to-file transition preserves incoming file and skips duplicate layer blobs", func(t *testing.T) {
		prevMax := maxFiles
		maxFiles = 4
		defer func() { maxFiles = prevMax }()

		l0 := makeLayerTar(t, false, func(tw *tar.Writer) {
			addTarFile(t, tw, "app/item", nil, tar.TypeDir, "", 0o755)
			addTarFile(t, tw, "app/item/inside.txt", []byte("dir-v0"), tar.TypeReg, "", 0o644)
			addTarFile(t, tw, "app/two.txt", []byte("two"), tar.TypeReg, "", 0o644)
		})
		l1 := makeLayerTar(t, false, func(tw *tar.Writer) {
			addTarFile(t, tw, "app/item", []byte("file-v2"), tar.TypeReg, "", 0o644)
		})
		var out bytes.Buffer
		tw := tar.NewWriter(&out)
		addTarFile(t, tw, "cfg.json", []byte(`{}`), tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "l0.tar", l0, tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "l1.tar", l1, tar.TypeReg, "", 0o644)
		// Duplicate l0.tar: without deduplication, 2+2+1=5 > maxFiles(4) would trip TooManyFiles.
		addTarFile(t, tw, "manifest.json", []byte(`[{"Config":"cfg.json","Layers":["l0.tar","l0.tar","l1.tar"]}]`), tar.TypeReg, "", 0o644)
		tw.Close()

		tarPath := filepath.Join(t.TempDir(), "dir2file.tar")
		os.WriteFile(tarPath, out.Bytes(), 0o644)
		dst := filepath.Join(t.TempDir(), "dst")
		res, err := Extract(context.Background(), tarPath, dst)
		if err != nil {
			t.Fatalf("Extract failed on dir-to-file transition: %v", err)
		}
		if res.TooManyFiles {
			t.Fatalf("unexpected TooManyFiles from duplicate layer blob: %+v", res)
		}
		if b, err := os.ReadFile(filepath.Join(dst, "app", "item", "inside.txt")); err != nil || string(b) != "dir-v0" {
			t.Errorf("app/item/inside.txt = %q err=%v", b, err)
		}
		if b, err := os.ReadFile(filepath.Join(dst, "_layers", "2", "app", "item")); err != nil || string(b) != "file-v2" {
			t.Errorf("_layers/2/app/item = %q err=%v", b, err)
		}
	})

	t.Run("oversized skipped file past total byte budget keeps subsequent files", func(t *testing.T) {
		prevFile, prevTotal := maxFileBytes, maxTotalBytes
		maxFileBytes = 512
		maxTotalBytes = 1024
		defer func() {
			maxFileBytes = prevFile
			maxTotalBytes = prevTotal
		}()

		l0 := makeLayerTar(t, false, func(tw *tar.Writer) {
			addTarFile(t, tw, "big.bin", bytes.Repeat([]byte("A"), 2048), tar.TypeReg, "", 0o644)
			addTarFile(t, tw, "small.txt", []byte("kept"), tar.TypeReg, "", 0o644)
		})
		var out bytes.Buffer
		tw := tar.NewWriter(&out)
		addTarFile(t, tw, "cfg.json", []byte(`{}`), tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "l0.tar", l0, tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "manifest.json", []byte(`[{"Config":"cfg.json","Layers":["l0.tar"]}]`), tar.TypeReg, "", 0o644)
		tw.Close()

		tarPath := filepath.Join(t.TempDir(), "bigskip.tar")
		os.WriteFile(tarPath, out.Bytes(), 0o644)
		dst := filepath.Join(t.TempDir(), "dst")
		res, err := Extract(context.Background(), tarPath, dst)
		if err != nil {
			t.Fatalf("Extract failed on oversized skipped file: %v", err)
		}
		if !slices.ContainsFunc(res.Skipped, func(s Skipped) bool { return s.Kind == SkipTooLarge && s.Path == "big.bin" }) {
			t.Errorf("missing SkipTooLarge for big.bin: %+v", res.Skipped)
		}
		if b, err := os.ReadFile(filepath.Join(dst, "small.txt")); err != nil || string(b) != "kept" {
			t.Errorf("small.txt = %q err=%v", b, err)
		}
	})

	t.Run("parent preserve error is returned instead of skipped", func(t *testing.T) {
		l0 := makeLayerTar(t, false, func(tw *tar.Writer) {
			addTarFile(t, tw, "app/cfg", []byte("old-file"), tar.TypeReg, "", 0o644)
		})
		l1 := makeLayerTar(t, false, func(tw *tar.Writer) {
			addTarFile(t, tw, "app/cfg/sub.txt", []byte("child"), tar.TypeReg, "", 0o644)
		})
		var out bytes.Buffer
		tw := tar.NewWriter(&out)
		addTarFile(t, tw, "cfg.json", []byte(`{}`), tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "l0.tar", l0, tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "l1.tar", l1, tar.TypeReg, "", 0o644)
		addTarFile(t, tw, "manifest.json", []byte(`[{"Config":"cfg.json","Layers":["l0.tar","l1.tar"]}]`), tar.TypeReg, "", 0o644)
		tw.Close()

		tarPath := filepath.Join(t.TempDir(), "parent-err.tar")
		os.WriteFile(tarPath, out.Bytes(), 0o644)
		dst := filepath.Join(t.TempDir(), "dst")
		// Block _layers/0/app/cfg with a pre-existing directory so preserveExistingLayerFile fails.
		if err := os.MkdirAll(filepath.Join(dst, "_layers", "0", "app", "cfg"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := Extract(context.Background(), tarPath, dst); err == nil {
			t.Fatal("Extract succeeded despite parent preserve error, want error")
		}
	})

	t.Run("symlink archive refused", func(t *testing.T) {
		dir := t.TempDir()
		realTar := filepath.Join(dir, "real.tar")
		if err := BuildFixtureTar(realTar, FixtureSpec{
			RepoTag: "fixture:local",
			Arch:    "amd64",
			OS:      "linux",
			Layers:  []FixtureLayer{{Files: map[string]string{"a.txt": "ok\n"}}},
		}); err != nil {
			t.Fatal(err)
		}
		linkTar := filepath.Join(dir, "link.tar")
		if err := os.Symlink(realTar, linkTar); err != nil {
			if runtime.GOOS == "windows" {
				t.Skipf("symlink creation unavailable on Windows without privileges: %v", err)
			}
			t.Fatal(err)
		}
		if _, err := Extract(context.Background(), linkTar, filepath.Join(dir, "dst")); err == nil {
			t.Fatal("expected symlink archive to be refused by Extract")
		}
		if _, err := inspectPlan(context.Background(), linkTar); err == nil {
			t.Fatal("expected symlink archive to be refused by inspectPlan")
		}
	})
}

func FuzzExtractImageTar(f *testing.F) {
	var seed bytes.Buffer
	tw := tar.NewWriter(&seed)
	var lb bytes.Buffer
	ltw := tar.NewWriter(&lb)
	_ = ltw.WriteHeader(&tar.Header{Name: "app/a.txt", Mode: 0o644, Size: 2})
	_, _ = ltw.Write([]byte("hi"))
	_ = ltw.Close()
	_ = tw.WriteHeader(&tar.Header{Name: "cfg.json", Mode: 0o644, Size: 2})
	_, _ = tw.Write([]byte("{}"))
	_ = tw.WriteHeader(&tar.Header{Name: "l0.tar", Mode: 0o644, Size: int64(lb.Len())})
	_, _ = tw.Write(lb.Bytes())
	man := `[{"Config":"cfg.json","Layers":["l0.tar"]}]`
	_ = tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0o644, Size: int64(len(man))})
	_, _ = tw.Write([]byte(man))
	_ = tw.Close()
	f.Add(seed.Bytes())
	f.Add([]byte("not a tar"))
	f.Fuzz(func(t *testing.T, b []byte) {
		tmp := t.TempDir()
		p := filepath.Join(tmp, "in.tar")
		if err := os.WriteFile(p, b, 0o644); err != nil {
			t.Fatal(err)
		}
		_, _ = Extract(context.Background(), p, filepath.Join(tmp, "out"))
	})
}
