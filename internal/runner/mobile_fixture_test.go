package runner

import (
	"archive/zip"
	"bytes"
	"crypto/sha1" // #nosec G505 -- standard DEX v035 header signature checksum for test fixture
	"encoding/binary"
	"hash/adler32"
	"os"
	"testing"
)

func buildTestAPK(t *testing.T, dst, pkgName string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	addZipFile(t, zw, "AndroidManifest.xml", buildBinaryAXMLManifest(pkgName))
	dexClass := "L" + bytesToClassDesc(pkgName+".MainActivity") + ";"
	addZipFile(t, zw, "classes.dex", buildMinimalDEX(dexClass))

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func buildTestAAB(t *testing.T, dst, pkgName string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	// BundleConfig { Bundletool { version: "1.17.2" } } (Bundletool.version is field 2, 0x12).
	bundleCfg := []byte{0x0a, 0x08, 0x12, 0x06, '1', '.', '1', '7', '.', '2'}
	addZipFile(t, zw, "BundleConfig.pb", bundleCfg)
	addZipFile(t, zw, "base/manifest/AndroidManifest.xml", buildProtoManifest(pkgName))
	dexClass := "L" + bytesToClassDesc(pkgName+".MainActivity") + ";"
	addZipFile(t, zw, "base/dex/classes.dex", buildMinimalDEX(dexClass))

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func buildTestIPA(t *testing.T, dst, bundleID string, cryptID uint32) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)

	plist := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleIdentifier</key>
	<string>` + bundleID + `</string>
	<key>CFBundleName</key>
	<string>DemoApp</string>
	<key>CFBundleExecutable</key>
	<string>DemoApp</string>
	<key>CFBundleShortVersionString</key>
	<string>1.0</string>
	<key>CFBundleVersion</key>
	<string>1</string>
	<key>MinimumOSVersion</key>
	<string>15.0</string>
	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<true/>
	</dict>
</dict>
</plist>
`
	addZipFile(t, zw, "Payload/DemoApp.app/Info.plist", []byte(plist))
	addZipFile(t, zw, "Payload/DemoApp.app/DemoApp", buildTestMachO64(cryptID))

	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func addZipFile(t *testing.T, zw *zip.Writer, name string, data []byte) {
	t.Helper()
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		t.Fatal(err)
	}
}

func bytesToClassDesc(dotName string) string {
	b := []byte(dotName)
	for i, c := range b {
		if c == '.' {
			b[i] = '/'
		}
	}
	return string(b)
}

func buildTestMachO64(cryptID uint32) []byte {
	const fileSize = 0x1000
	buf := make([]byte, fileSize)
	le := binary.LittleEndian

	// mach_header_64 (32 bytes): MH_EXECUTE without MH_PIE, 2 load commands.
	const (
		headerSize  = 32
		segCmdSize  = 72 + 80 // LC_SEGMENT_64 + 1 section_64
		encCmdSize  = 24      // LC_ENCRYPTION_INFO_64
		sizeOfCmds  = segCmdSize + encCmdSize
		textFileOff = 256
	)
	le.PutUint32(buf[0:], 0xfeedfacf) // MH_MAGIC_64
	le.PutUint32(buf[4:], 0x0100000c) // CPU_TYPE_ARM64
	le.PutUint32(buf[8:], 0)          // CPU_SUBTYPE_ARM64_ALL
	le.PutUint32(buf[12:], 2)         // MH_EXECUTE
	le.PutUint32(buf[16:], 2)         // ncmds
	le.PutUint32(buf[20:], sizeOfCmds)
	le.PutUint32(buf[24:], 0x1) // MH_NOUNDEFS (no MH_PIE)
	le.PutUint32(buf[28:], 0)

	// Load command 0: LC_SEGMENT_64 (__TEXT) with __text section.
	off := headerSize
	le.PutUint32(buf[off:], 0x19) // LC_SEGMENT_64
	le.PutUint32(buf[off+4:], segCmdSize)
	copy(buf[off+8:off+24], "__TEXT")
	le.PutUint64(buf[off+24:], 0x100000000) // vmaddr
	le.PutUint64(buf[off+32:], fileSize)    // vmsize
	le.PutUint64(buf[off+40:], 0)           // fileoff
	le.PutUint64(buf[off+48:], fileSize)    // filesize
	le.PutUint32(buf[off+56:], 5)           // maxprot r-x
	le.PutUint32(buf[off+60:], 5)           // initprot r-x
	le.PutUint32(buf[off+64:], 1)           // nsects
	le.PutUint32(buf[off+68:], 0)

	sec := off + 72
	copy(buf[sec:sec+16], "__text")
	copy(buf[sec+16:sec+32], "__TEXT")
	le.PutUint64(buf[sec+32:], 0x100000000+textFileOff)
	le.PutUint64(buf[sec+40:], 4)
	le.PutUint32(buf[sec+48:], textFileOff)
	le.PutUint32(buf[sec+52:], 2)
	le.PutUint32(buf[sec+64:], 0x80000400) // S_REGULAR | S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS

	// ARM64 RET instruction at textFileOff.
	le.PutUint32(buf[textFileOff:], 0xd65f03c0)

	// Load command 1: LC_ENCRYPTION_INFO_64
	enc := off + segCmdSize
	le.PutUint32(buf[enc:], 0x2c) // LC_ENCRYPTION_INFO_64
	le.PutUint32(buf[enc+4:], encCmdSize)
	le.PutUint32(buf[enc+8:], 0)        // cryptoff
	le.PutUint32(buf[enc+12:], 0)       // cryptsize
	le.PutUint32(buf[enc+16:], cryptID) // cryptid
	le.PutUint32(buf[enc+20:], 0)       // pad
	return buf
}

func buildMinimalDEX(classDesc string) []byte {
	const (
		headerSize  = 0x70
		stringIDOff = headerSize
		typeIDOff   = stringIDOff + 4
		classDefOff = typeIDOff + 4
		dataOff     = classDefOff + 32
	)
	var strItem bytes.Buffer
	writeVarUint(&strItem, uint32(len(classDesc)))
	strItem.WriteString(classDesc)
	strItem.WriteByte(0)
	for (dataOff+strItem.Len())%4 != 0 {
		strItem.WriteByte(0)
	}
	mapOff := dataOff + strItem.Len()

	type mapEntry struct {
		typ  uint16
		size uint32
		off  uint32
	}
	entries := []mapEntry{
		{0x0000, 1, 0},
		{0x0001, 1, stringIDOff},
		{0x0002, 1, typeIDOff},
		{0x0006, 1, classDefOff},
		{0x2002, 1, uint32(dataOff)},
		{0x1000, 1, uint32(mapOff)},
	}
	fileSize := mapOff + 4 + len(entries)*12
	buf := make([]byte, fileSize)
	le := binary.LittleEndian

	copy(buf[0:], "dex\n035\x00")
	le.PutUint32(buf[0x20:], uint32(fileSize))
	le.PutUint32(buf[0x24:], headerSize)
	le.PutUint32(buf[0x28:], 0x12345678) // ENDIAN_CONSTANT
	le.PutUint32(buf[0x34:], uint32(mapOff))
	le.PutUint32(buf[0x38:], 1) // string_ids_size
	le.PutUint32(buf[0x3c:], stringIDOff)
	le.PutUint32(buf[0x40:], 1) // type_ids_size
	le.PutUint32(buf[0x44:], typeIDOff)
	le.PutUint32(buf[0x60:], 1) // class_defs_size
	le.PutUint32(buf[0x64:], classDefOff)
	le.PutUint32(buf[0x68:], uint32(fileSize-dataOff))
	le.PutUint32(buf[0x6c:], dataOff)

	le.PutUint32(buf[stringIDOff:], dataOff)
	le.PutUint32(buf[typeIDOff:], 0)
	le.PutUint32(buf[classDefOff:], 0)            // class_idx
	le.PutUint32(buf[classDefOff+4:], 0x1)        // ACC_PUBLIC
	le.PutUint32(buf[classDefOff+8:], 0xffffffff) // NO_INDEX superclass
	le.PutUint32(buf[classDefOff+16:], 0xffffffff)

	copy(buf[dataOff:], strItem.Bytes())
	le.PutUint32(buf[mapOff:], uint32(len(entries)))
	for i, e := range entries {
		off := mapOff + 4 + i*12
		le.PutUint16(buf[off:], e.typ)
		le.PutUint16(buf[off+2:], 0)
		le.PutUint32(buf[off+4:], e.size)
		le.PutUint32(buf[off+8:], e.off)
	}

	sig := sha1.Sum(buf[32:]) // #nosec G401 -- DEX header signature format requires SHA-1
	copy(buf[12:32], sig[:])
	le.PutUint32(buf[8:12], adler32.Checksum(buf[12:]))
	return buf
}

func writeVarUint(b *bytes.Buffer, v uint32) {
	for {
		c := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			c |= 0x80
		}
		b.WriteByte(c)
		if v == 0 {
			break
		}
	}
}

type axmlAttr struct {
	ns, name, raw uint32
	valType       uint8
	valData       uint32
}

func buildBinaryAXMLManifest(pkgName string) []byte {
	const androidNS = "http://schemas.android.com/apk/res/android"
	// Indices 0..6 must match resIDs 0..6 one-to-one.
	strs := []string{
		"debuggable",           // 0
		"allowBackup",          // 1
		"usesCleartextTraffic", // 2
		"name",                 // 3
		"exported",             // 4
		"minSdkVersion",        // 5
		"targetSdkVersion",     // 6
		androidNS,              // 7
		"android",              // 8
		"manifest",             // 9
		"package",              // 10
		pkgName,                // 11
		"uses-sdk",             // 12
		"application",          // 13
		"activity",             // 14
		pkgName + ".MainActivity",
	}
	resIDs := []uint32{
		0x0101000f, // debuggable
		0x01010280, // allowBackup
		0x010104ec, // usesCleartextTraffic
		0x01010003, // name
		0x01010010, // exported
		0x0101020c, // minSdkVersion
		0x01010270, // targetSdkVersion
	}

	const (
		nsIdx   = uint32(7)
		noIdx   = uint32(0xffffffff)
		typeStr = uint8(0x03)
		typeDec = uint8(0x10)
		typeBol = uint8(0x12)
	)

	strPool := encodeAXMLStringPool(strs)
	resMap := encodeAXMLResourceMap(resIDs)

	var body bytes.Buffer
	body.Write(encodeAXMLNamespace(0x0100, 8, 7))
	body.Write(encodeAXMLStartElement(noIdx, 9, []axmlAttr{
		{ns: noIdx, name: 10, raw: 11, valType: typeStr, valData: 11},
	}))
	body.Write(encodeAXMLStartElement(noIdx, 12, []axmlAttr{
		{ns: nsIdx, name: 5, raw: noIdx, valType: typeDec, valData: 21},
		{ns: nsIdx, name: 6, raw: noIdx, valType: typeDec, valData: 33},
	}))
	body.Write(encodeAXMLEndElement(noIdx, 12))
	body.Write(encodeAXMLStartElement(noIdx, 13, []axmlAttr{
		{ns: nsIdx, name: 0, raw: noIdx, valType: typeBol, valData: 0xffffffff},
		{ns: nsIdx, name: 1, raw: noIdx, valType: typeBol, valData: 0xffffffff},
		{ns: nsIdx, name: 2, raw: noIdx, valType: typeBol, valData: 0xffffffff},
	}))
	body.Write(encodeAXMLStartElement(noIdx, 14, []axmlAttr{
		{ns: nsIdx, name: 3, raw: 15, valType: typeStr, valData: 15},
		{ns: nsIdx, name: 4, raw: noIdx, valType: typeBol, valData: 0xffffffff},
	}))
	body.Write(encodeAXMLEndElement(noIdx, 14))
	body.Write(encodeAXMLEndElement(noIdx, 13))
	body.Write(encodeAXMLEndElement(noIdx, 9))
	body.Write(encodeAXMLNamespace(0x0101, 8, 7))

	total := 8 + len(strPool) + len(resMap) + body.Len()
	out := make([]byte, 0, total)
	hdr := make([]byte, 8)
	binary.LittleEndian.PutUint16(hdr[0:], 0x0003) // RES_XML_TYPE
	binary.LittleEndian.PutUint16(hdr[2:], 8)
	binary.LittleEndian.PutUint32(hdr[4:], uint32(total))
	out = append(out, hdr...)
	out = append(out, strPool...)
	out = append(out, resMap...)
	out = append(out, body.Bytes()...)
	return out
}

func encodeAXMLStringPool(strs []string) []byte {
	var data bytes.Buffer
	offsets := make([]uint32, len(strs))
	for i, s := range strs {
		offsets[i] = uint32(data.Len())
		data.WriteByte(byte(len(s)))
		data.WriteByte(byte(len(s)))
		data.WriteString(s)
		data.WriteByte(0)
	}
	for data.Len()%4 != 0 {
		data.WriteByte(0)
	}
	hdrSize := uint32(28)
	strStart := hdrSize + uint32(len(strs)*4)
	total := strStart + uint32(data.Len())

	out := make([]byte, strStart)
	le := binary.LittleEndian
	le.PutUint16(out[0:], 0x0001) // RES_STRING_POOL_TYPE
	le.PutUint16(out[2:], uint16(hdrSize))
	le.PutUint32(out[4:], total)
	le.PutUint32(out[8:], uint32(len(strs)))
	le.PutUint32(out[12:], 0)
	le.PutUint32(out[16:], 0x00000100) // UTF8_FLAG
	le.PutUint32(out[20:], strStart)
	le.PutUint32(out[24:], 0)
	for i, off := range offsets {
		le.PutUint32(out[28+i*4:], off)
	}
	return append(out, data.Bytes()...)
}

func encodeAXMLResourceMap(ids []uint32) []byte {
	total := 8 + len(ids)*4
	out := make([]byte, total)
	le := binary.LittleEndian
	le.PutUint16(out[0:], 0x0180) // RES_XML_RESOURCE_MAP_TYPE
	le.PutUint16(out[2:], 8)
	le.PutUint32(out[4:], uint32(total))
	for i, id := range ids {
		le.PutUint32(out[8+i*4:], id)
	}
	return out
}

func encodeAXMLNamespace(typ uint16, prefix, uri uint32) []byte {
	out := make([]byte, 24)
	le := binary.LittleEndian
	le.PutUint16(out[0:], typ)
	le.PutUint16(out[2:], 16)
	le.PutUint32(out[4:], 24)
	le.PutUint32(out[8:], 1)
	le.PutUint32(out[12:], 0xffffffff)
	le.PutUint32(out[16:], prefix)
	le.PutUint32(out[20:], uri)
	return out
}

func encodeAXMLStartElement(ns, name uint32, attrs []axmlAttr) []byte {
	total := 36 + len(attrs)*20
	out := make([]byte, total)
	le := binary.LittleEndian
	le.PutUint16(out[0:], 0x0102) // RES_XML_START_ELEMENT_TYPE
	le.PutUint16(out[2:], 16)
	le.PutUint32(out[4:], uint32(total))
	le.PutUint32(out[8:], 1)
	le.PutUint32(out[12:], 0xffffffff)
	le.PutUint32(out[16:], ns)
	le.PutUint32(out[20:], name)
	le.PutUint16(out[24:], 20)                 // attributeStart
	le.PutUint16(out[26:], 20)                 // attributeSize
	le.PutUint16(out[28:], uint16(len(attrs))) // attributeCount
	for i, a := range attrs {
		off := 36 + i*20
		le.PutUint32(out[off:], a.ns)
		le.PutUint32(out[off+4:], a.name)
		le.PutUint32(out[off+8:], a.raw)
		le.PutUint16(out[off+12:], 8) // Res_value size
		out[off+14] = 0
		out[off+15] = a.valType
		le.PutUint32(out[off+16:], a.valData)
	}
	return out
}

func encodeAXMLEndElement(ns, name uint32) []byte {
	out := make([]byte, 24)
	le := binary.LittleEndian
	le.PutUint16(out[0:], 0x0103) // RES_XML_END_ELEMENT_TYPE
	le.PutUint16(out[2:], 16)
	le.PutUint32(out[4:], 24)
	le.PutUint32(out[8:], 1)
	le.PutUint32(out[12:], 0xffffffff)
	le.PutUint32(out[16:], ns)
	le.PutUint32(out[20:], name)
	return out
}

func buildProtoManifest(pkgName string) []byte {
	const androidNS = "http://schemas.android.com/apk/res/android"
	usesSDK := protoElem("", "uses-sdk", nil, []protoAttr{
		{ns: androidNS, name: "minSdkVersion", value: "21", resID: 0x0101020c, compiledItem: protoPrimInt(21)},
		{ns: androidNS, name: "targetSdkVersion", value: "33", resID: 0x01010270, compiledItem: protoPrimInt(33)},
	}, nil)
	mainAct := protoElem("", "activity", nil, []protoAttr{
		{ns: androidNS, name: "name", value: pkgName + ".MainActivity", resID: 0x01010003},
		{ns: androidNS, name: "exported", value: "true", resID: 0x01010010, compiledItem: protoPrimBool(true)},
	}, nil)
	app := protoElem("", "application", nil, []protoAttr{
		{ns: androidNS, name: "debuggable", value: "true", resID: 0x0101000f, compiledItem: protoPrimBool(true)},
		{ns: androidNS, name: "allowBackup", value: "true", resID: 0x01010280, compiledItem: protoPrimBool(true)},
		{ns: androidNS, name: "usesCleartextTraffic", value: "true", resID: 0x010104ec, compiledItem: protoPrimBool(true)},
	}, [][]byte{mainAct})
	manifestNode := protoElem("", "manifest", [][2]string{{"android", androidNS}}, []protoAttr{
		{name: "package", value: pkgName},
		{ns: androidNS, name: "versionCode", value: "1", resID: 0x0101021b, compiledItem: protoPrimInt(1)},
		{ns: androidNS, name: "versionName", value: "1.0", resID: 0x0101021c},
	}, [][]byte{usesSDK, app})
	return manifestNode
}

type protoAttr struct {
	ns, name, value string
	resID           uint32
	compiledItem    []byte
}

func protoPrimInt(v uint32) []byte {
	var prim, item bytes.Buffer
	writeVarUint(&prim, 6<<3)
	writeVarUint(&prim, v)
	protoBytes(&item, 7, prim.Bytes())
	return item.Bytes()
}

func protoPrimBool(b bool) []byte {
	var prim, item bytes.Buffer
	writeVarUint(&prim, 8<<3)
	if b {
		writeVarUint(&prim, 1)
	} else {
		writeVarUint(&prim, 0)
	}
	protoBytes(&item, 7, prim.Bytes())
	return item.Bytes()
}

func protoElem(nsURI, name string, nsDecls [][2]string, attrs []protoAttr, children [][]byte) []byte {
	var elem bytes.Buffer
	for _, d := range nsDecls {
		var ns bytes.Buffer
		protoStr(&ns, 1, d[0])
		protoStr(&ns, 2, d[1])
		protoBytes(&elem, 1, ns.Bytes())
	}
	if nsURI != "" {
		protoStr(&elem, 2, nsURI)
	}
	protoStr(&elem, 3, name)
	for _, a := range attrs {
		var ab bytes.Buffer
		if a.ns != "" {
			protoStr(&ab, 1, a.ns)
		}
		protoStr(&ab, 2, a.name)
		protoStr(&ab, 3, a.value)
		if a.resID != 0 {
			writeVarUint(&ab, uint32(5<<3))
			writeVarUint(&ab, a.resID)
		}
		if len(a.compiledItem) > 0 {
			protoBytes(&ab, 6, a.compiledItem)
		}
		protoBytes(&elem, 4, ab.Bytes())
	}
	for _, ch := range children {
		protoBytes(&elem, 5, ch)
	}
	var node bytes.Buffer
	protoBytes(&node, 1, elem.Bytes())
	return node.Bytes()
}

func protoStr(b *bytes.Buffer, field uint32, s string) {
	protoBytes(b, field, []byte(s))
}

func protoBytes(b *bytes.Buffer, field uint32, data []byte) {
	writeVarUint(b, field<<3|2)
	writeVarUint(b, uint32(len(data)))
	b.Write(data)
}
