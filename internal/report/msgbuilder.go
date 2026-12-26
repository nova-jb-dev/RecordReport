package report

import (
	"encoding/binary"
	"math"
	"unicode/utf16"
)

func checkedUint32(n int) uint32 {
	if n < 0 {
		return 0
	}
	if uint64(n) > math.MaxUint32 {
		return math.MaxUint32
	}
	return uint32(n)
}

// MSGAttachment represents one binary attachment to embed into a synthetic Outlook .msg file.
type MSGAttachment struct {
	Filename string
	Data     []byte
}

// BuildMinimalMSG generates a spec-compliant MS-CFB v3 (OLE2) .msg file in memory
// readable by richardlehane/mscfb, used exclusively by offline tests and cmd/genfixtures.
func BuildMinimalMSG(attachments []MSGAttachment) []byte {
	const (
		sectorSize = 512
		freeSect   = uint32(0xFFFFFFFF)
		endOfChain = uint32(0xFFFFFFFE)
		fatSect    = uint32(0xFFFFFFFD)
		noStream   = uint32(0xFFFFFFFF)
	)

	type dirEntry struct {
		name       string
		objType    byte // 1=storage, 2=stream, 5=root
		leftSib    uint32
		rightSib   uint32
		childID    uint32
		startSect  uint32
		streamSize uint32
		data       []byte
	}

	// Build directory entries:
	// 0: Root Entry (storage) -> child 1
	// For each attachment i:
	//   storage: __attach_version1.0_#0000000i -> child = filenameStream
	//   stream:  __substg1.0_3707001F (UTF-16LE filename) -> rightSib = dataStream
	//   stream:  __substg1.0_37010102 (binary attachment bytes)
	entries := []dirEntry{{
		name:      "Root Entry",
		objType:   5,
		leftSib:   noStream,
		rightSib:  noStream,
		childID:   noStream,
		startSect: endOfChain,
	}}

	var attachStorageIDs []uint32
	for idx, att := range attachments {
		storageID := checkedUint32(len(entries))
		attachStorageIDs = append(attachStorageIDs, storageID)

		nameStreamID := storageID + 1
		dataStreamID := storageID + 2

		// Pad data streams to >= 4096 bytes? No: if we set MiniStreamCutoffSize = 0 or put streams >= 4096
		// Wait: MS-CFB v3 spec uses MiniStreamCutoffSize = 4096 (0x1000). To keep regular FAT streams
		// without needing a MiniFAT, store filename in MiniStream OR pad? Wait: mscfb checks header
		// MiniStreamCutoffSize or size < 4096! Let's pad or check: setting filename stream via
		// standard regular sectors works cleanly if we also build a tiny MiniStream, OR let's put
		// streams < 4096 bytes in the Root Entry's MiniStream + MiniFAT cleanly!
		entries = append(entries,
			dirEntry{
				name:      formatAttachDirName(idx),
				objType:   1,
				leftSib:   noStream,
				rightSib:  noStream,
				childID:   nameStreamID,
				startSect: 0,
			},
			dirEntry{
				name:       "__substg1.0_3707001F",
				objType:    2,
				leftSib:    noStream,
				rightSib:   dataStreamID,
				childID:    noStream,
				streamSize: checkedUint32(len(encodeUTF16LE(att.Filename))),
				data:       encodeUTF16LE(att.Filename),
			},
			dirEntry{
				name:       "__substg1.0_37010102",
				objType:    2,
				leftSib:    noStream,
				rightSib:   noStream,
				childID:    noStream,
				streamSize: checkedUint32(len(att.Data)),
				data:       att.Data,
			},
		)
	}

	if len(attachStorageIDs) > 0 {
		entries[0].childID = attachStorageIDs[0]
		for i := 0; i < len(attachStorageIDs)-1; i++ {
			entries[attachStorageIDs[i]].rightSib = attachStorageIDs[i+1]
		}
	}

	// Build MiniStream (64-byte mini sectors) for all streams < 4096 bytes,
	// and regular sectors (512 bytes) for streams >= 4096 bytes.
	const miniSectorSize = 64
	const miniCutoff = 4096

	var miniStream []byte
	var miniFAT []uint32

	allocMini := func(data []byte) uint32 {
		if len(data) == 0 {
			return endOfChain
		}
		start := checkedUint32(len(miniFAT))
		nSects := (len(data) + miniSectorSize - 1) / miniSectorSize
		for i := 0; i < nSects; i++ {
			if i == nSects-1 {
				miniFAT = append(miniFAT, endOfChain)
			} else {
				miniFAT = append(miniFAT, start+checkedUint32(i)+1)
			}
		}
		miniStream = append(miniStream, data...)
		if rem := len(data) % miniSectorSize; rem != 0 {
			miniStream = append(miniStream, make([]byte, miniSectorSize-rem)...)
		}
		return start
	}

	var sectors [][]byte
	var fat []uint32

	allocRegular := func(data []byte) uint32 {
		if len(data) == 0 {
			return endOfChain
		}
		start := checkedUint32(len(sectors))
		nSects := (len(data) + sectorSize - 1) / sectorSize
		for i := 0; i < nSects; i++ {
			sec := make([]byte, sectorSize)
			lo := i * sectorSize
			hi := lo + sectorSize
			if hi > len(data) {
				hi = len(data)
			}
			copy(sec, data[lo:hi])
			sectors = append(sectors, sec)
			if i == nSects-1 {
				fat = append(fat, endOfChain)
			} else {
				fat = append(fat, start+checkedUint32(i)+1)
			}
		}
		return start
	}

	// Allocate all non-root stream entries.
	for i := 1; i < len(entries); i++ {
		if entries[i].objType != 2 {
			continue
		}
		if len(entries[i].data) < miniCutoff {
			entries[i].startSect = allocMini(entries[i].data)
		} else {
			entries[i].startSect = allocRegular(entries[i].data)
		}
	}

	// Store MiniStream in Root Entry if non-empty.
	miniFATStart := endOfChain
	miniFATCount := uint32(0)
	if len(miniStream) > 0 {
		entries[0].startSect = allocRegular(miniStream)
		entries[0].streamSize = checkedUint32(len(miniStream))

		// Pack miniFAT into regular sectors.
		mfBytes := make([]byte, ((len(miniFAT)*4+sectorSize-1)/sectorSize)*sectorSize)
		for i := range mfBytes {
			mfBytes[i] = 0xFF
		}
		for i, v := range miniFAT {
			binary.LittleEndian.PutUint32(mfBytes[i*4:], v)
		}
		miniFATStart = allocRegular(mfBytes)
		miniFATCount = checkedUint32(len(mfBytes) / sectorSize)
	}

	// Pack directory entries (128 bytes each, 4 per 512-byte sector).
	dirBytes := make([]byte, ((len(entries)*128+sectorSize-1)/sectorSize)*sectorSize)
	for i, e := range entries {
		off := i * 128
		u16 := utf16.Encode([]rune(e.name))
		for j, ch := range u16 {
			if j >= 31 {
				break
			}
			binary.LittleEndian.PutUint16(dirBytes[off+j*2:], ch)
		}
		nameByteLen := (len(u16) + 1) * 2
		if nameByteLen > 64 {
			nameByteLen = 64
		}
		binary.LittleEndian.PutUint16(dirBytes[off+64:], uint16(nameByteLen))
		dirBytes[off+66] = e.objType
		dirBytes[off+67] = 1 // black (RB-tree colour)
		binary.LittleEndian.PutUint32(dirBytes[off+68:], e.leftSib)
		binary.LittleEndian.PutUint32(dirBytes[off+72:], e.rightSib)
		binary.LittleEndian.PutUint32(dirBytes[off+76:], e.childID)
		binary.LittleEndian.PutUint32(dirBytes[off+116:], e.startSect)
		binary.LittleEndian.PutUint32(dirBytes[off+120:], e.streamSize)
	}
	dirStart := allocRegular(dirBytes)

	// Allocate FAT sector(s) — each 512-byte FAT sector holds 128 uint32 entries.
	entriesPerFAT := sectorSize / 4
	fatSectCount := 1
	for (len(fat) + fatSectCount) > fatSectCount*entriesPerFAT {
		fatSectCount++
	}
	var fatSectIDs []uint32
	for i := 0; i < fatSectCount; i++ {
		id := checkedUint32(len(sectors))
		fatSectIDs = append(fatSectIDs, id)
		sectors = append(sectors, make([]byte, sectorSize))
		fat = append(fat, fatSect)
	}
	for i := 0; i < fatSectCount; i++ {
		sec := sectors[fatSectIDs[i]]
		for j := 0; j < entriesPerFAT; j++ {
			idx := i*entriesPerFAT + j
			val := freeSect
			if idx < len(fat) {
				val = fat[idx]
			}
			binary.LittleEndian.PutUint32(sec[j*4:], val)
		}
	}

	// Build 512-byte MS-CFB v3 header.
	hdr := make([]byte, sectorSize)
	copy(hdr[0:8], []byte{0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1})
	binary.LittleEndian.PutUint16(hdr[24:26], 0x003E) // minor version
	binary.LittleEndian.PutUint16(hdr[26:28], 0x0003) // major version 3
	binary.LittleEndian.PutUint16(hdr[28:30], 0xFFFE) // little-endian BOM
	binary.LittleEndian.PutUint16(hdr[30:32], 9)      // sector shift (2^9 = 512)
	binary.LittleEndian.PutUint16(hdr[32:34], 6)      // mini sector shift (2^6 = 64)
	binary.LittleEndian.PutUint32(hdr[44:48], uint32(fatSectCount))
	binary.LittleEndian.PutUint32(hdr[48:52], dirStart)
	binary.LittleEndian.PutUint32(hdr[56:60], miniCutoff)
	binary.LittleEndian.PutUint32(hdr[60:64], miniFATStart)
	binary.LittleEndian.PutUint32(hdr[64:68], miniFATCount)
	binary.LittleEndian.PutUint32(hdr[68:72], endOfChain) // first DIFAT sector (none)
	binary.LittleEndian.PutUint32(hdr[72:76], 0)          // num DIFAT sectors
	for i := 0; i < 109; i++ {
		val := freeSect
		if i < len(fatSectIDs) {
			val = fatSectIDs[i]
		}
		binary.LittleEndian.PutUint32(hdr[76+i*4:], val)
	}

	out := make([]byte, 0, (1+len(sectors))*sectorSize)
	out = append(out, hdr...)
	for _, sec := range sectors {
		out = append(out, sec...)
	}
	return out
}

func formatAttachDirName(idx int) string {
	const hexDigits = "0123456789ABCDEF"
	buf := []byte("__attach_version1.0_#00000000")
	for i := 7; i >= 0; i-- {
		buf[len(buf)-1-(7-i)] = hexDigits[(idx>>(uint(7-i)*4))&0xF]
	}
	return string(buf)
}

func encodeUTF16LE(s string) []byte {
	u := utf16.Encode([]rune(s))
	b := make([]byte, (len(u)+1)*2)
	for i, c := range u {
		binary.LittleEndian.PutUint16(b[i*2:], c)
	}
	return b
}
