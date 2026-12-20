package imagetar

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
)

// FixtureLayer defines files included in one synthetic image layer.
type FixtureLayer struct {
	Files map[string]string
}

// FixtureSpec describes a minimal Docker save tar image for offline tests.
type FixtureSpec struct {
	RepoTag string
	Arch    string
	OS      string
	Env     []string
	Layers  []FixtureLayer
}

// BuildFixtureTar writes a deterministic Docker save tar archive at dstTar
// suitable for trivy image --input, docker/podman load, and Extract.
func BuildFixtureTar(dstTar string, spec FixtureSpec) error {
	if spec.Arch == "" {
		spec.Arch = "amd64"
	}
	if spec.OS == "" {
		spec.OS = "linux"
	}
	if len(spec.Layers) == 0 {
		return errors.New("fixture needs at least one layer")
	}
	if err := os.MkdirAll(filepath.Dir(dstTar), 0o755); err != nil { // #nosec G301 -- test fixture helper
		return err
	}

	var layerNames []string
	var diffIDs []string
	type layerBlob struct {
		name string
		data []byte
	}
	var blobs []layerBlob
	for _, layer := range spec.Layers {
		var lbuf bytes.Buffer
		ltw := tar.NewWriter(&lbuf)
		keys := make([]string, 0, len(layer.Files))
		for k := range layer.Files {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			body := []byte(layer.Files[k])
			hdr := &tar.Header{
				Name: k,
				Mode: 0o644,
				Size: int64(len(body)),
			}
			if err := ltw.WriteHeader(hdr); err != nil {
				return err
			}
			if _, err := ltw.Write(body); err != nil {
				return err
			}
		}
		if err := ltw.Close(); err != nil {
			return err
		}
		sum := sha256.Sum256(lbuf.Bytes())
		h := hex.EncodeToString(sum[:])
		name := h + "/layer.tar"
		layerNames = append(layerNames, name)
		diffIDs = append(diffIDs, "sha256:"+h)
		blobs = append(blobs, layerBlob{name: name, data: lbuf.Bytes()})
	}

	cfg := map[string]any{
		"architecture": spec.Arch,
		"os":           spec.OS,
		"config": map[string]any{
			"Env": spec.Env,
		},
		"rootfs": map[string]any{
			"type":     "layers",
			"diff_ids": diffIDs,
		},
	}
	cfgBytes, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	cfgSum := sha256.Sum256(cfgBytes)
	cfgName := hex.EncodeToString(cfgSum[:]) + ".json"

	man := []dockerManifestEntry{{
		Config: cfgName,
		Layers: layerNames,
	}}
	if spec.RepoTag != "" {
		man[0].RepoTags = []string{spec.RepoTag}
	}
	manBytes, err := json.Marshal(man)
	if err != nil {
		return err
	}

	var out bytes.Buffer
	tw := tar.NewWriter(&out)
	writeEntry := func(name string, data []byte) error {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data))}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}
	if err := writeEntry(cfgName, cfgBytes); err != nil {
		return err
	}
	for _, b := range blobs {
		if err := writeEntry(b.name, b.data); err != nil {
			return err
		}
	}
	if err := writeEntry("manifest.json", manBytes); err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return err
	}
	return os.WriteFile(dstTar, out.Bytes(), 0o644) // #nosec G306 -- test fixture tar
}
