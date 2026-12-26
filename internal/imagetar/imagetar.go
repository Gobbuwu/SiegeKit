// Package imagetar extracts Docker save and OCI layout container image
// archives into a bounded directory tree for offline scanning (ADR 0115).
//
// Symlinks and hardlinks are never created (threat model T5), whiteout deletion
// markers are ignored so deleted secrets stay visible across layers, and
// overwritten files retain earlier layer copies under _layers/<index>/.
package imagetar

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
)

// SkipKind identifies why an archive entry was not materialized on disk.
type SkipKind string

const (
	SkipSymlink  SkipKind = "symlink"
	SkipTooLarge SkipKind = "too-large"
)

// Skipped records an archive entry skipped during extraction.
type Skipped struct {
	Kind   SkipKind
	Path   string
	Detail string
}

// Result summarizes an extracted container image archive.
type Result struct {
	Format       string
	Layers       int
	Skipped      []Skipped
	TooManyFiles bool
}

var (
	maxFileBytes  int64 = 64 << 20
	maxFiles            = 200_000
	maxTotalBytes int64 = 1 << 30
)

const (
	maxMetadataBytes    = 16 << 20
	maxBlobMetaBytes    = 1 << 20
	maxSkippedReport    = 10_000
	maxTarEntries       = 500_000
	maxOCIDepth         = 4
	maxLayerStreamBytes = 4 << 30
)

type dockerManifestEntry struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags,omitempty"`
	Layers   []string `json:"Layers"`
}

type ociDescriptor struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

type ociIndex struct {
	Manifests []ociDescriptor `json:"manifests"`
}

type ociManifest struct {
	Config ociDescriptor   `json:"config"`
	Layers []ociDescriptor `json:"layers"`
}

type imagePlan struct {
	format     string
	configPath string
	layers     []string
}

func openRegularArchive(tarPath string) (*os.File, error) {
	st, err := os.Lstat(tarPath)
	if err != nil {
		return nil, fmt.Errorf("stat image archive: %w", err)
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("image archive %q must not be a symbolic link", tarPath)
	}
	if !st.Mode().IsRegular() {
		return nil, errors.New("image archive must be a regular file")
	}
	f, err := openArchiveNoFollow(tarPath)
	if err != nil {
		return nil, err
	}
	fst, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	if !fst.Mode().IsRegular() {
		_ = f.Close()
		return nil, errors.New("image archive must be a regular file")
	}
	return f, nil
}

// Extract unpacks a Docker save or OCI layout tar archive at tarPath into
// dstDir, preserving whiteout-deleted and overwritten files while enforcing
// symlink, entry-count, per-file, and total byte caps.
func Extract(ctx context.Context, tarPath, dstDir string) (Result, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	plan, err := inspectPlan(ctx, tarPath)
	if err != nil {
		return Result{}, err
	}
	if err := os.MkdirAll(dstDir, 0o755); err != nil { // #nosec G301 -- inside caller's private 0700 work directory
		return Result{}, fmt.Errorf("create extract directory: %w", err)
	}
	dstRoot, err := os.OpenRoot(dstDir)
	if err != nil {
		return Result{}, fmt.Errorf("open extract root: %w", err)
	}
	defer dstRoot.Close()

	res := Result{Format: plan.format, Layers: len(plan.layers)}
	layerSet := map[string]bool{}
	for _, lp := range plan.layers {
		layerSet[lp] = true
	}

	f, err := openRegularArchive(tarPath)
	if err != nil {
		return Result{}, err
	}
	defer f.Close()

	type layerSlice struct {
		off  int64
		size int64
	}
	tr := tar.NewReader(f)
	var (
		configDone  bool
		layerLocs   = map[string]layerSlice{}
		seenEntries = 0
	)
	for {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Result{}, fmt.Errorf("read image archive: %w", err)
		}
		seenEntries++
		if seenEntries > maxTarEntries {
			res.TooManyFiles = true
			return res, nil
		}
		rel, ok := cleanArchivePath(hdr.Name)
		if !ok || hdr.Typeflag != tar.TypeReg {
			continue
		}
		if plan.configPath != "" && rel == plan.configPath && !configDone {
			if err := writeRootFile(dstRoot, "image-config.json", io.LimitReader(tr, maxMetadataBytes+1), maxMetadataBytes); err != nil {
				return Result{}, fmt.Errorf("write image config: %w", err)
			}
			configDone = true
			continue
		}
		if !layerSet[rel] || hdr.Size < 0 {
			continue
		}
		if _, dup := layerLocs[rel]; dup {
			continue
		}
		off, err := f.Seek(0, io.SeekCurrent)
		if err != nil {
			return Result{}, fmt.Errorf("seek layer %s: %w", rel, err)
		}
		layerLocs[rel] = layerSlice{off: off, size: hdr.Size}
	}

	var (
		totalBytes     int64
		fileCount      int
		layerOwner     = map[string]int{}
		seenBlobs      = map[string]bool{}
		extractedCount = 0
	)
	for layerIdx, lp := range plan.layers {
		if ctx.Err() != nil {
			return res, ctx.Err()
		}
		if seenBlobs[lp] {
			continue
		}
		loc, ok := layerLocs[lp]
		if !ok {
			continue
		}
		seenBlobs[lp] = true
		extractedCount++
		sr := io.NewSectionReader(f, loc.off, loc.size)
		if err := extractLayer(ctx, sr, dstRoot, layerIdx, layerOwner, &totalBytes, &fileCount, &res); err != nil {
			return res, err
		}
		if res.TooManyFiles {
			return res, nil
		}
	}
	if extractedCount == 0 {
		return Result{}, errors.New("image archive contained none of the declared layer blobs")
	}
	return res, nil
}

func inspectPlan(ctx context.Context, tarPath string) (imagePlan, error) {
	f, err := openRegularArchive(tarPath)
	if err != nil {
		return imagePlan{}, err
	}
	defer f.Close()

	tr := tar.NewReader(f)
	var (
		dockerRaw []byte
		ociLayout []byte
		indexRaw  []byte
		blobs     = map[string][]byte{}
		blobBytes int64
		entries   = 0
	)
	for {
		if ctx.Err() != nil {
			return imagePlan{}, ctx.Err()
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return imagePlan{}, fmt.Errorf("read image archive: %w", err)
		}
		entries++
		if entries > maxTarEntries {
			break
		}
		rel, ok := cleanArchivePath(hdr.Name)
		if !ok || hdr.Typeflag != tar.TypeReg {
			continue
		}
		switch {
		case rel == "manifest.json":
			b, err := readBounded(tr, maxMetadataBytes)
			if err != nil {
				return imagePlan{}, fmt.Errorf("read manifest.json: %w", err)
			}
			dockerRaw = b
		case rel == "oci-layout":
			b, err := readBounded(tr, 4096)
			if err == nil {
				ociLayout = b
			}
		case rel == "index.json":
			b, err := readBounded(tr, maxMetadataBytes)
			if err != nil {
				return imagePlan{}, fmt.Errorf("read index.json: %w", err)
			}
			indexRaw = b
		case strings.HasPrefix(rel, "blobs/") && hdr.Size >= 0 && hdr.Size <= maxBlobMetaBytes && blobBytes+hdr.Size <= maxMetadataBytes:
			b, err := readBounded(tr, maxBlobMetaBytes)
			if err == nil && len(bytes.TrimSpace(b)) > 0 && bytes.TrimSpace(b)[0] == '{' {
				blobs[rel] = b
				blobBytes += int64(len(b))
			}
		}
	}

	if len(dockerRaw) > 0 {
		var dm []dockerManifestEntry
		if err := json.Unmarshal(dockerRaw, &dm); err != nil {
			return imagePlan{}, fmt.Errorf("decode manifest.json: %w", err)
		}
		if len(dm) == 0 || len(dm[0].Layers) == 0 {
			return imagePlan{}, errors.New("manifest.json contains no image layers")
		}
		cfgPath, _ := cleanArchivePath(dm[0].Config)
		var layers []string
		for _, l := range dm[0].Layers {
			cl, ok := cleanArchivePath(l)
			if !ok {
				return imagePlan{}, fmt.Errorf("invalid layer path %q in manifest.json", l)
			}
			layers = append(layers, cl)
		}
		return imagePlan{format: "docker-save", configPath: cfgPath, layers: layers}, nil
	}

	if len(ociLayout) > 0 && len(indexRaw) > 0 {
		var top ociIndex
		if err := json.Unmarshal(indexRaw, &top); err != nil {
			return imagePlan{}, fmt.Errorf("decode index.json: %w", err)
		}
		manDesc, ok := resolveOCIManifest(&top, blobs, 0)
		if !ok {
			return imagePlan{}, errors.New("index.json references no OCI image manifest")
		}
		manBlobPath, ok := blobPathFromDigest(manDesc.Digest)
		if !ok {
			return imagePlan{}, fmt.Errorf("invalid OCI manifest digest %q", manDesc.Digest)
		}
		manRaw, ok := blobs[manBlobPath]
		if !ok {
			return imagePlan{}, fmt.Errorf("missing OCI manifest blob %q", manBlobPath)
		}
		var man ociManifest
		if err := json.Unmarshal(manRaw, &man); err != nil {
			return imagePlan{}, fmt.Errorf("decode OCI manifest: %w", err)
		}
		if len(man.Layers) == 0 {
			return imagePlan{}, errors.New("OCI manifest contains no image layers")
		}
		cfgPath, _ := blobPathFromDigest(man.Config.Digest)
		var layers []string
		for _, l := range man.Layers {
			lp, ok := blobPathFromDigest(l.Digest)
			if !ok {
				return imagePlan{}, fmt.Errorf("invalid OCI layer digest %q", l.Digest)
			}
			layers = append(layers, lp)
		}
		return imagePlan{format: "oci", configPath: cfgPath, layers: layers}, nil
	}

	return imagePlan{}, errors.New("not a Docker save or OCI layout container image archive")
}

func resolveOCIManifest(idx *ociIndex, blobs map[string][]byte, depth int) (ociDescriptor, bool) {
	if depth > maxOCIDepth {
		return ociDescriptor{}, false
	}
	for _, d := range idx.Manifests {
		if strings.Contains(d.MediaType, "image.manifest") {
			return d, true
		}
	}
	for _, d := range idx.Manifests {
		if strings.Contains(d.MediaType, "image.index") || d.MediaType == "" {
			bp, ok := blobPathFromDigest(d.Digest)
			if !ok {
				continue
			}
			if raw, ok := blobs[bp]; ok {
				var nested ociIndex
				if json.Unmarshal(raw, &nested) == nil {
					if found, ok := resolveOCIManifest(&nested, blobs, depth+1); ok {
						return found, true
					}
				}
			}
		}
	}
	return ociDescriptor{}, false
}

func blobPathFromDigest(digest string) (string, bool) {
	alg, hexPart, ok := strings.Cut(digest, ":")
	if !ok || alg != "sha256" || len(hexPart) != 64 {
		return "", false
	}
	for _, c := range hexPart {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", false
		}
	}
	return "blobs/sha256/" + hexPart, true
}

func extractLayer(
	ctx context.Context,
	raw io.Reader,
	dstRoot *os.Root,
	layerIdx int,
	layerOwner map[string]int,
	totalBytes *int64,
	fileCount *int,
	res *Result,
) error {
	br := bufio.NewReader(raw)
	magic, _ := br.Peek(2)
	var lr io.Reader = br
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return fmt.Errorf("open gzip layer %d: %w", layerIdx, err)
		}
		defer gz.Close()
		lr = gz
	}
	tr := tar.NewReader(io.LimitReader(lr, maxLayerStreamBytes))

	seen := 0
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("read layer %d tar: %w", layerIdx, err)
		}
		seen++
		if seen > maxTarEntries {
			res.TooManyFiles = true
			return nil
		}
		rel, ok := cleanArchivePath(hdr.Name)
		if !ok || isWhiteout(rel) {
			continue
		}
		// Never conflict with our reserved layer history directory or config output.
		if rel == "_layers" || strings.HasPrefix(rel, "_layers/") || rel == "image-config.json" {
			continue
		}

		preserveBeforeRemove := func(cur string) error {
			if prevLayer, ok := layerOwner[cur]; ok {
				delete(layerOwner, cur)
				return preserveExistingLayerFile(dstRoot, cur, prevLayer, totalBytes, fileCount, res)
			}
			return nil
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := mkdirAllRoot(dstRoot, rel, preserveBeforeRemove); err != nil {
				return err
			}
			if res.TooManyFiles {
				return nil
			}
		case tar.TypeSymlink, tar.TypeLink:
			appendSkipped(res, Skipped{
				Kind:   SkipSymlink,
				Path:   rel,
				Detail: "symlink or hardlink entry skipped in image layer",
			})
		case tar.TypeReg:
			if *fileCount >= maxFiles {
				res.TooManyFiles = true
				return nil
			}
			if hdr.Size < 0 || hdr.Size > maxFileBytes || *totalBytes+hdr.Size > maxTotalBytes {
				appendSkipped(res, Skipped{
					Kind:   SkipTooLarge,
					Path:   rel,
					Detail: "exceeds image layer file size cap",
				})
				continue
			}
			if err := ensureParentRootCB(dstRoot, rel, preserveBeforeRemove); err != nil {
				return err
			}
			if res.TooManyFiles {
				return nil
			}
			writeRel := rel
			if st, serr := dstRoot.Stat(filepath.FromSlash(rel)); serr == nil && st.IsDir() {
				// Earlier layer created a directory at rel; keep incoming file under _layers/.
				writeRel = path.Join("_layers", strconv.Itoa(layerIdx), rel)
			} else if prevLayer, overwritten := layerOwner[rel]; overwritten {
				if err := preserveExistingLayerFile(dstRoot, rel, prevLayer, totalBytes, fileCount, res); err != nil {
					return err
				}
				if res.TooManyFiles {
					return nil
				}
			}
			n, tooBig, err := writeRootFileCount(dstRoot, writeRel, io.LimitReader(tr, maxFileBytes+1), maxFileBytes)
			if tooBig {
				appendSkipped(res, Skipped{
					Kind:   SkipTooLarge,
					Path:   writeRel,
					Detail: "exceeds image layer file size cap",
				})
				continue
			}
			if err != nil {
				return fmt.Errorf("extract layer %d file %s: %w", layerIdx, rel, err)
			}
			if writeRel == rel {
				layerOwner[rel] = layerIdx
			}
			*totalBytes += n
			*fileCount++
		}
	}
}

func preserveExistingLayerFile(dstRoot *os.Root, rel string, prevLayer int, totalBytes *int64, fileCount *int, res *Result) error {
	archiveRel := path.Join("_layers", strconv.Itoa(prevLayer), rel)
	oldFile, err := dstRoot.Open(filepath.FromSlash(rel))
	if err != nil {
		return nil
	}
	defer oldFile.Close()

	stOld, err := oldFile.Stat()
	if err != nil || !stOld.Mode().IsRegular() {
		return nil
	}
	if *fileCount >= maxFiles {
		res.TooManyFiles = true
		return nil
	}
	if stOld.Size() > maxTotalBytes-*totalBytes {
		appendSkipped(res, Skipped{
			Kind:   SkipTooLarge,
			Path:   archiveRel,
			Detail: "exceeds image extract total byte cap",
		})
		return nil
	}
	nOld, tooBigOld, werr := writeRootFileCount(dstRoot, archiveRel, io.LimitReader(oldFile, maxFileBytes+1), maxFileBytes)
	if werr != nil || tooBigOld {
		return fmt.Errorf("preserve layer file %s: %v", archiveRel, werr)
	}
	*totalBytes += nOld
	*fileCount++
	return nil
}

func writeRootFile(root *os.Root, rel string, r io.Reader, limit int64) error {
	_, tooBig, err := writeRootFileCount(root, rel, r, limit)
	if tooBig {
		return fmt.Errorf("entry %s exceeds %d byte limit", rel, limit)
	}
	return err
}

func writeRootFileCount(root *os.Root, rel string, r io.Reader, limit int64) (int64, bool, error) {
	if err := ensureParentRootCB(root, rel, nil); err != nil {
		return 0, false, err
	}
	osPath := filepath.FromSlash(rel)
	f, err := root.OpenFile(osPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644) // #nosec G302 G304 -- bounded extraction into private 0700 work dir via os.Root, readable by non-root UID 65532
	if err != nil {
		return 0, false, err
	}
	n, cpErr := io.Copy(f, io.LimitReader(r, limit+1))
	chErr := f.Chmod(0o644) // #nosec G302 -- readable inside read-only container mount by UID 65532
	clErr := f.Close()
	if n > limit {
		_ = root.Remove(osPath)
		return 0, true, nil
	}
	if cpErr != nil {
		return 0, false, cpErr
	}
	if chErr != nil {
		return 0, false, chErr
	}
	return n, false, clErr
}

func ensureParentRootCB(root *os.Root, rel string, beforeRemove func(cur string) error) error {
	dir := path.Dir(rel)
	if dir == "." || dir == "" {
		return nil
	}
	return mkdirAllRoot(root, dir, beforeRemove)
}

func mkdirAllRoot(root *os.Root, rel string, beforeRemove func(cur string) error) error {
	parts := strings.Split(rel, "/")
	cur := ""
	for _, p := range parts {
		if p == "" || p == "." {
			continue
		}
		if cur == "" {
			cur = p
		} else {
			cur += "/" + p
		}
		osCur := filepath.FromSlash(cur)
		if st, err := root.Stat(osCur); err == nil {
			if st.IsDir() {
				continue
			}
			// Preserve an earlier layer's regular file before replacing it with a directory.
			if beforeRemove != nil {
				if err := beforeRemove(cur); err != nil {
					return err
				}
			}
			if err := root.Remove(osCur); err != nil {
				return err
			}
		}
		if err := root.Mkdir(osCur, 0o755); err != nil { // #nosec G301 -- bounded extraction dir inside private 0700 work dir, traversable by UID 65532
			return err
		}
		if d, err := root.Open(osCur); err == nil {
			_ = d.Chmod(0o755) // #nosec G302 -- traversable inside read-only container mount by UID 65532
			_ = d.Close()
		}
	}
	return nil
}

func cleanArchivePath(raw string) (string, bool) {
	p := strings.ReplaceAll(strings.TrimSpace(raw), `\`, `/`)
	p = strings.TrimLeft(p, "/")
	p = path.Clean(p)
	if p == "." || p == ".." || strings.HasPrefix(p, "../") || strings.ContainsRune(p, 0) {
		return "", false
	}
	parts := strings.Split(p, "/")
	if slices.Contains(parts, "..") {
		return "", false
	}
	return p, true
}

func isWhiteout(rel string) bool {
	base := path.Base(rel)
	return strings.HasPrefix(base, ".wh.")
}

func readBounded(r io.Reader, limit int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("entry exceeds %d byte limit", limit)
	}
	return b, nil
}

func appendSkipped(res *Result, s Skipped) {
	if len(res.Skipped) < maxSkippedReport {
		res.Skipped = append(res.Skipped, s)
	}
}
