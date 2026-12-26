package mobsf

import (
	"archive/zip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"sort"
	"strings"
)

const (
	maxIPABytes        = 1 << 30
	maxIPAEntries      = 50000
	maxMachOSliceBytes = 512 << 20
	maxMachOCmds       = 4096
	maxMachOSizeofCmds = 16 << 20
)

const (
	machoMagic32    uint32 = 0xfeedface
	machoCigam32    uint32 = 0xcefaedfe
	machoMagic64    uint32 = 0xfeedfacf
	machoCigam64    uint32 = 0xcffaedfe
	fatMagic32      uint32 = 0xcafebabe
	fatMagic64      uint32 = 0xcafebabf
	lcEncInfo       uint32 = 0x21
	lcEncInfo64     uint32 = 0x2c
	maxFatArches           = 32
	fatHeaderSize          = 8
	fatArchSize32          = 20
	fatArchSize64          = 32
	machoHeaderSize        = 32
	machoHeader32          = 28
)

// CheckUnencryptedIPA opens the iOS .ipa archive at path without following a
// top-level symbolic link and refuses FairPlay-encrypted binaries (ADR 0033).
func CheckUnencryptedIPA(path string) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("iOS archive %q must not be a symbolic link", path)
	}
	if !st.Mode().IsRegular() {
		return fmt.Errorf("iOS archive %q must be a regular file", path)
	}
	if st.Size() == 0 {
		return fmt.Errorf("iOS archive %q is empty", path)
	}
	if st.Size() > maxIPABytes {
		return fmt.Errorf("iOS archive %q exceeds %d MiB limit", path, maxIPABytes>>20)
	}
	f, err := openArchiveNoFollow(path)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	fst, err := f.Stat()
	if err != nil {
		return err
	}
	if !fst.Mode().IsRegular() || fst.Size() != st.Size() {
		return fmt.Errorf("iOS archive %q changed during inspection", path)
	}
	return CheckUnencryptedIPAReader(f, fst.Size())
}

// CheckUnencryptedIPAReader inspects every regular Mach-O binary under Payload/
// in an .ipa ZIP stream and refuses any slice whose LC_ENCRYPTION_INFO or
// LC_ENCRYPTION_INFO_64 command reports a non-zero cryptid.
func CheckUnencryptedIPAReader(r io.ReaderAt, size int64) error {
	return checkUnencryptedIPAReaderWithBudget(r, size, maxIPABytes)
}

func checkUnencryptedIPAReaderWithBudget(r io.ReaderAt, size int64, totalBudget int64) error {
	if size <= 0 || size > maxIPABytes {
		return fmt.Errorf("iOS archive size %d out of range", size)
	}
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return fmt.Errorf("read iOS archive: %w", err)
	}
	if len(zr.File) > maxIPAEntries {
		return fmt.Errorf("iOS archive has more than %d entries", maxIPAEntries)
	}
	var totalDecompressed int64
	for _, e := range zr.File {
		norm := strings.TrimLeft(path.Clean(strings.ReplaceAll(e.Name, "\\", "/")), "/")
		if !e.FileInfo().Mode().IsRegular() || !strings.HasPrefix(norm, "Payload/") {
			continue
		}
		remBudget := totalBudget - totalDecompressed
		if remBudget < machoHeader32 {
			return fmt.Errorf("iOS archive %q exceeds total %d MiB decompressed inspection limit", e.Name, maxIPABytes>>20)
		}
		entryLimit := min(int64(maxMachOSliceBytes), remBudget)
		cryptID, readBytes, err := inspectZipEntryCryptID(e, entryLimit)
		totalDecompressed += readBytes
		if err != nil {
			return err
		}
		if cryptID != 0 {
			return fmt.Errorf("FairPlay-encrypted iOS binary %q (cryptid=%d) cannot be analyzed statically; SiegeKit never decrypts encrypted App Store archives — build an unencrypted .ipa from Xcode instead", e.Name, cryptID)
		}
	}
	return nil
}

func inspectZipEntryCryptID(e *zip.File, entryLimit int64) (uint32, int64, error) {
	if entryLimit < machoHeader32 || entryLimit > maxMachOSliceBytes {
		return 0, 0, fmt.Errorf("iOS archive %q inspection limit %d out of bounds", e.Name, entryLimit)
	}
	rc, err := e.Open()
	if err != nil {
		return 0, 0, fmt.Errorf("open iOS archive entry %q: %w", e.Name, err)
	}
	defer func() { _ = rc.Close() }()

	lr := &io.LimitedReader{R: rc, N: entryLimit}
	consumed := func() int64 {
		rem := lr.N
		if rem < 0 {
			rem = 0
		}
		if rem >= entryLimit {
			return 0
		}
		return entryLimit - rem
	}
	var magicBuf [4]byte
	if _, err := io.ReadFull(lr, magicBuf[:]); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return 0, consumed(), nil
		}
		return 0, consumed(), fmt.Errorf("read iOS binary header %q: %w", e.Name, err)
	}
	beMagic := binary.BigEndian.Uint32(magicBuf[:])
	switch beMagic {
	case fatMagic32, fatMagic64:
		cid, err := inspectFatCryptID(lr, beMagic == fatMagic64, e.Name, uint64(entryLimit))
		return cid, consumed(), err
	default:
		endian, is64, ok := thinMagic(magicBuf[:])
		if !ok {
			return 0, consumed(), nil
		}
		cid, _, err := inspectThinCryptIDCounted(lr, endian, is64, e.Name, uint64(entryLimit-4))
		return cid, consumed(), err
	}
}

func thinMagic(magic4 []byte) (binary.ByteOrder, bool, bool) {
	be := binary.BigEndian.Uint32(magic4)
	switch be {
	case machoMagic32:
		return binary.BigEndian, false, true
	case machoCigam32:
		return binary.LittleEndian, false, true
	case machoMagic64:
		return binary.BigEndian, true, true
	case machoCigam64:
		return binary.LittleEndian, true, true
	default:
		return nil, false, false
	}
}

type fatSlice struct {
	offset uint64
	size   uint64
}

func inspectFatCryptID(rc io.Reader, isFat64 bool, name string, entryLimit uint64) (uint32, error) {
	var nBuf [4]byte
	if _, err := io.ReadFull(rc, nBuf[:]); err != nil {
		return 0, fmt.Errorf("read fat Mach-O arch count %q: %w", name, err)
	}
	nfat := binary.BigEndian.Uint32(nBuf[:])
	if nfat == 0 || nfat > maxFatArches {
		// Java .class files also begin with 0xcafebabe (minor/major version).
		return 0, nil
	}
	archSize := fatArchSize32
	if isFat64 {
		archSize = fatArchSize64
	}
	table := make([]byte, int(nfat)*archSize)
	if _, err := io.ReadFull(rc, table); err != nil {
		return 0, fmt.Errorf("read fat Mach-O arch table %q: %w", name, err)
	}
	pos := uint64(fatHeaderSize + len(table))
	slices := make([]fatSlice, 0, nfat)
	for i := range int(nfat) {
		row := table[i*archSize : (i+1)*archSize]
		var off, sz uint64
		if isFat64 {
			off = binary.BigEndian.Uint64(row[8:16])
			sz = binary.BigEndian.Uint64(row[16:24])
		} else {
			off = uint64(binary.BigEndian.Uint32(row[8:12]))
			sz = uint64(binary.BigEndian.Uint32(row[12:16]))
		}
		if off < pos || off >= entryLimit || sz < machoHeader32 || sz > maxMachOSliceBytes || off+sz > entryLimit {
			return 0, fmt.Errorf("fat Mach-O slice %d in %q out of bounds (off=%d, size=%d, limit=%d)", i, name, off, sz, entryLimit)
		}
		slices = append(slices, fatSlice{offset: off, size: sz})
	}
	sort.Slice(slices, func(i, j int) bool { return slices[i].offset < slices[j].offset })
	for i := 1; i < len(slices); i++ {
		if slices[i].offset < slices[i-1].offset+slices[i-1].size {
			return 0, fmt.Errorf("fat Mach-O slices in %q overlap", name)
		}
	}
	for _, s := range slices {
		if s.offset > pos {
			delta := s.offset - pos
			if delta > maxMachOSliceBytes {
				return 0, fmt.Errorf("fat Mach-O slice gap in %q exceeds limit", name)
			}
			n, err := io.CopyN(io.Discard, rc, int64(delta)) // #nosec G115 -- delta bounded <= maxMachOSliceBytes (512 MiB)
			if n > 0 {
				pos += uint64(n)
			}
			if err != nil {
				return 0, fmt.Errorf("seek fat Mach-O slice in %q: %w", name, err)
			}
		}
		var mbuf [4]byte
		n, err := io.ReadFull(rc, mbuf[:])
		if n > 0 {
			pos += uint64(n)
		}
		if err != nil {
			return 0, fmt.Errorf("read fat Mach-O slice magic in %q: %w", name, err)
		}
		endian, is64, ok := thinMagic(mbuf[:])
		if !ok {
			return 0, fmt.Errorf("invalid Mach-O slice magic in %q", name)
		}
		sliceRem := entryLimit - pos
		if s.size > 4 && s.size-4 < sliceRem {
			sliceRem = s.size - 4
		}
		cid, readBytes, err := inspectThinCryptIDCounted(rc, endian, is64, name, sliceRem)
		pos += readBytes
		if err != nil {
			return 0, err
		}
		if cid != 0 {
			return cid, nil
		}
	}
	return 0, nil
}

func inspectThinCryptIDCounted(rc io.Reader, endian binary.ByteOrder, is64 bool, name string, remBytes uint64) (uint32, uint64, error) {
	remHdr := machoHeader32 - 4
	if is64 {
		remHdr = machoHeaderSize - 4
	}
	if uint64(remHdr) > remBytes {
		return 0, 0, fmt.Errorf("read Mach-O header %q: header size %d exceeds entry bounds", name, remHdr)
	}
	hdr := make([]byte, remHdr)
	if _, err := io.ReadFull(rc, hdr); err != nil {
		return 0, 0, fmt.Errorf("read Mach-O header %q: %w", name, err)
	}
	read := uint64(len(hdr))
	// After 4-byte magic: cputype(4), cpusubtype(4), filetype(4), ncmds(4), sizeofcmds(4)
	ncmds := endian.Uint32(hdr[12:16])
	sizeofcmds := endian.Uint32(hdr[16:20])
	if ncmds == 0 || sizeofcmds == 0 {
		return 0, read, nil
	}
	if ncmds > maxMachOCmds || sizeofcmds > maxMachOSizeofCmds || uint64(sizeofcmds) > remBytes-read {
		return 0, read, fmt.Errorf("Mach-O load commands in %q exceed bounds (ncmds=%d, size=%d)", name, ncmds, sizeofcmds)
	}
	cmds, err := io.ReadAll(io.LimitReader(rc, int64(sizeofcmds)))
	read += uint64(len(cmds))
	if err != nil {
		return 0, read, fmt.Errorf("read Mach-O load commands %q: %w", name, err)
	}
	if uint64(len(cmds)) < uint64(sizeofcmds) {
		return 0, read, fmt.Errorf("Mach-O load commands in %q exceed entry bounds (%d > %d)", name, sizeofcmds, len(cmds))
	}

	off := 0
	for range int(ncmds) {
		if off+8 > len(cmds) {
			break
		}
		cmd := endian.Uint32(cmds[off : off+4])
		cmdsize := endian.Uint32(cmds[off+4 : off+8])
		if cmdsize < 8 || uint64(cmdsize) > uint64(len(cmds)-off) {
			break
		}
		if (cmd == lcEncInfo && cmdsize >= 20) || (cmd == lcEncInfo64 && cmdsize >= 24) {
			if cryptID := endian.Uint32(cmds[off+16 : off+20]); cryptID != 0 {
				return cryptID, read, nil
			}
		}
		off += int(cmdsize)
	}
	return 0, read, nil
}
