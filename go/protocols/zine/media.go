// SPDX-License-Identifier: AGPL-3.0-only

package zine

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	MIMEWebP    = "image/webp"
	MIMEAVIF    = "image/avif"
	MIMEOggOpus = "audio/ogg"
	MIMEMOD     = "audio/x-mod"
	MIMEXM      = "audio/x-xm"
	MIMEIT      = "audio/x-it"
	MIMEMIDI    = "audio/midi"
)

// DetectMIME infers an allowlisted zine MIME type from file extension and/or magic bytes.
func DetectMIME(filename string, data []byte) (string, error) {
	// Prefer binary magic inspection first so renamed files cannot spoof MIME.
	if len(data) >= 12 && string(data[0:4]) == "RIFF" && string(data[8:12]) == "WEBP" {
		return MIMEWebP, nil
	}
	if len(data) >= 12 && string(data[4:8]) == "ftyp" && isAVIFBrand(data) {
		return MIMEAVIF, nil
	}
	if len(data) >= 36 && string(data[0:4]) == "OggS" && bytes.Contains(data[:min(len(data), 128)], []byte("OpusHead")) {
		return MIMEOggOpus, nil
	}
	if len(data) >= 17 && string(data[0:17]) == "Extended Module: " {
		return MIMEXM, nil
	}
	if len(data) >= 4 && string(data[0:4]) == "IMPM" {
		return MIMEIT, nil
	}
	if len(data) >= 4 && string(data[0:4]) == "MThd" {
		return MIMEMIDI, nil
	}
	if isValidMOD(data) {
		return MIMEMOD, nil
	}
	// Extension hint only for clearer error reporting.
	ext := strings.ToLower(filepath.Ext(filename))
	return "", fmt.Errorf("%w (ext=%q)", ErrUnsupportedMIME, ext)
}

// MediaLimit returns the maximum allowed payload size in bytes for a MIME type.
func MediaLimit(mime string) (int, error) {
	switch mime {
	case MIMEWebP, MIMEAVIF:
		return MaxImageBytes, nil
	case MIMEOggOpus:
		return MaxAudioBytes, nil
	case MIMEMOD, MIMEXM, MIMEIT, MIMEMIDI:
		return MaxTrackerBytes, nil
	default:
		return 0, fmt.Errorf("%w: %s", ErrUnsupportedMIME, mime)
	}
}

// SanitizeMedia validates magic bytes, enforces MIME size caps, and strips
// identifying metadata (WebP EXIF/XMP/ICCP, Ogg OpusTags comments) in pure Go.
// For AVIF, it strips safe trailing metadata boxes and rejects payloads with
// embedded EXIF/XMP markers so iloc offsets are never corrupted and metadata
// never leaks.
func SanitizeMedia(mime string, raw []byte) ([]byte, error) {
	limit, err := MediaLimit(mime)
	if err != nil {
		return nil, err
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("%w: empty payload", ErrInvalidMedia)
	}
	if len(raw) > limit {
		return nil, fmt.Errorf("%w: %s is %d bytes (limit %d)", ErrMediaTooLarge, mime, len(raw), limit)
	}

	switch mime {
	case MIMEWebP:
		out, err := scrubWebP(raw)
		if err != nil {
			return nil, err
		}
		if len(out) > limit {
			return nil, fmt.Errorf("%w: scrubbed webp exceeds limit", ErrMediaTooLarge)
		}
		return out, nil
	case MIMEAVIF:
		return validateAndScrubAVIF(raw)
	case MIMEOggOpus:
		return scrubOggOpus(raw)
	case MIMEMOD:
		if !isValidMOD(raw) {
			return nil, fmt.Errorf("%w: invalid ProTracker MOD signature", ErrInvalidMedia)
		}
		return append([]byte(nil), raw...), nil
	case MIMEXM:
		if len(raw) < 60 || string(raw[0:17]) != "Extended Module: " {
			return nil, fmt.Errorf("%w: invalid FastTracker XM header", ErrInvalidMedia)
		}
		return append([]byte(nil), raw...), nil
	case MIMEIT:
		if len(raw) < 64 || string(raw[0:4]) != "IMPM" {
			return nil, fmt.Errorf("%w: invalid Impulse Tracker IT header", ErrInvalidMedia)
		}
		return append([]byte(nil), raw...), nil
	case MIMEMIDI:
		if len(raw) < 14 || string(raw[0:4]) != "MThd" {
			return nil, fmt.Errorf("%w: invalid MIDI header", ErrInvalidMedia)
		}
		return append([]byte(nil), raw...), nil
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedMIME, mime)
	}
}

// scrubWebP parses a RIFF/WEBP container, removes EXIF, XMP, and ICCP chunks,
// clears the corresponding VP8X header flag bits, and updates the RIFF size.
func scrubWebP(raw []byte) ([]byte, error) {
	if len(raw) < 20 || string(raw[0:4]) != "RIFF" || string(raw[8:12]) != "WEBP" {
		return nil, fmt.Errorf("%w: not a RIFF/WEBP file", ErrInvalidMedia)
	}
	riffSize := int(binary.LittleEndian.Uint32(raw[4:8]))
	if riffSize+8 > len(raw) || riffSize < 12 {
		return nil, fmt.Errorf("%w: truncated RIFF/WEBP container", ErrInvalidMedia)
	}

	end := 8 + riffSize
	pos := 12
	var body bytes.Buffer
	body.WriteString("WEBP")

	hasImageChunk := false
	for pos+8 <= end {
		fourCC := string(raw[pos : pos+4])
		chunkSize := int(binary.LittleEndian.Uint32(raw[pos+4 : pos+8]))
		dataStart := pos + 8
		padded := chunkSize + (chunkSize & 1)
		if dataStart+chunkSize > end || dataStart+padded > len(raw) {
			return nil, fmt.Errorf("%w: truncated WEBP chunk %q", ErrInvalidMedia, fourCC)
		}
		payload := raw[dataStart : dataStart+chunkSize]
		pos = dataStart + padded

		switch fourCC {
		case "EXIF", "XMP ", "ICCP":
			// Strip metadata chunks completely.
			continue
		case "VP8X":
			if len(payload) != 10 {
				return nil, fmt.Errorf("%w: invalid VP8X chunk size %d", ErrInvalidMedia, len(payload))
			}
			cp := append([]byte(nil), payload...)
			// Clear ICC (bit 5 = 0x20), EXIF (bit 3 = 0x08), XMP (bit 2 = 0x04).
			cp[0] &^= 0x20 | 0x08 | 0x04
			writeRIFFChunk(&body, fourCC, cp)
		case "VP8 ", "VP8L", "ANIM", "ANMF":
			hasImageChunk = true
			writeRIFFChunk(&body, fourCC, payload)
		default:
			// Preserve unknown non-metadata chunks only if explicitly safe (ALPH).
			if fourCC == "ALPH" {
				writeRIFFChunk(&body, fourCC, payload)
			}
		}
	}
	if !hasImageChunk {
		return nil, fmt.Errorf("%w: WEBP missing image bitstream chunk", ErrInvalidMedia)
	}

	out := make([]byte, 8+body.Len())
	copy(out[0:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], uint32(body.Len()))
	copy(out[8:], body.Bytes())
	return out, nil
}

func writeRIFFChunk(w *bytes.Buffer, fourCC string, payload []byte) {
	w.WriteString(fourCC)
	var sz [4]byte
	binary.LittleEndian.PutUint32(sz[:], uint32(len(payload)))
	w.Write(sz[:])
	w.Write(payload)
	if len(payload)&1 == 1 {
		w.WriteByte(0)
	}
}

func isAVIFBrand(raw []byte) bool {
	if len(raw) < 16 || string(raw[4:8]) != "ftyp" {
		return false
	}
	boxSize := int(binary.BigEndian.Uint32(raw[0:4]))
	if boxSize < 16 || boxSize > len(raw) {
		return false
	}
	major := string(raw[8:12])
	if major == "avif" || major == "avis" {
		return true
	}
	for off := 16; off+4 <= boxSize; off += 4 {
		b := string(raw[off : off+4])
		if b == "avif" || b == "avis" {
			return true
		}
	}
	return false
}

// validateAndScrubAVIF checks ISO-BMFF AVIF box structure, strips trailing
// uuid/udta boxes after mdat (preserving iloc offsets), and rejects payloads
// containing EXIF or XMP metadata blocks.
func validateAndScrubAVIF(raw []byte) ([]byte, error) {
	if !isAVIFBrand(raw) {
		return nil, fmt.Errorf("%w: not an AVIF ISO-BMFF file", ErrInvalidMedia)
	}
	pos := 0
	seenMdat := false
	seenMeta := false
	cutAt := len(raw)

	for pos < len(raw) {
		if pos+8 > len(raw) {
			return nil, fmt.Errorf("%w: truncated ISO-BMFF box header", ErrInvalidMedia)
		}
		boxSize := int(binary.BigEndian.Uint32(raw[pos : pos+4]))
		boxType := string(raw[pos+4 : pos+8])
		if boxSize == 0 {
			boxSize = len(raw) - pos
		}
		if boxSize < 8 || pos+boxSize > len(raw) {
			return nil, fmt.Errorf("%w: invalid ISO-BMFF box %q size %d", ErrInvalidMedia, boxType, boxSize)
		}
		switch boxType {
		case "meta":
			seenMeta = true
		case "mdat":
			seenMdat = true
			cutAt = pos + boxSize
		case "uuid", "udta":
			if !seenMdat {
				return nil, fmt.Errorf("%w: AVIF contains %q metadata box before mdat", ErrUnstrippedMeta, boxType)
			}
			// Trailing uuid/udta after mdat can be dropped safely without shifting iloc offsets.
		default:
			if seenMdat {
				cutAt = pos + boxSize
			}
		}
		pos += boxSize
	}
	if !seenMeta || !seenMdat {
		return nil, fmt.Errorf("%w: AVIF missing meta or mdat box", ErrInvalidMedia)
	}
	out := append([]byte(nil), raw[:cutAt]...)
	if bytes.Contains(out, []byte("Exif\x00\x00")) ||
		bytes.Contains(out, []byte("<x:xmpmeta")) ||
		bytes.Contains(out, []byte("http://ns.adobe.com/xap/")) {
		return nil, ErrUnstrippedMeta
	}
	return out, nil
}

// scrubOggOpus validates an Ogg Opus stream (OpusHead + OpusTags) and wipes
// the vendor string and all comment tags in the OpusTags page, recalculating
// the Ogg CRC-32 checksum.
func scrubOggOpus(raw []byte) ([]byte, error) {
	var pages [][]byte
	pos := 0
	for pos < len(raw) {
		if pos+27 > len(raw) || string(raw[pos:pos+4]) != "OggS" {
			return nil, fmt.Errorf("%w: invalid Ogg page header at offset %d", ErrInvalidMedia, pos)
		}
		nSegs := int(raw[pos+26])
		if pos+27+nSegs > len(raw) {
			return nil, fmt.Errorf("%w: truncated Ogg segment table", ErrInvalidMedia)
		}
		bodyLen := 0
		for i := 0; i < nSegs; i++ {
			bodyLen += int(raw[pos+27+i])
		}
		pageLen := 27 + nSegs + bodyLen
		if pos+pageLen > len(raw) {
			return nil, fmt.Errorf("%w: truncated Ogg page body", ErrInvalidMedia)
		}
		pages = append(pages, append([]byte(nil), raw[pos:pos+pageLen]...))
		pos += pageLen
	}
	if len(pages) < 2 {
		return nil, fmt.Errorf("%w: Ogg Opus requires at least OpusHead and OpusTags pages", ErrInvalidMedia)
	}
	headBody := oggPageBody(pages[0])
	if !bytes.HasPrefix(headBody, []byte("OpusHead")) {
		return nil, fmt.Errorf("%w: Ogg stream is not Opus (missing OpusHead)", ErrInvalidMedia)
	}
	tagsBody := oggPageBody(pages[1])
	if !bytes.HasPrefix(tagsBody, []byte("OpusTags")) {
		return nil, fmt.Errorf("%w: Ogg Opus missing OpusTags page", ErrInvalidMedia)
	}

	// Build minimal clean OpusTags packet: "OpusTags" + uint32(0) vendorLen + uint32(0) commentCount.
	cleanTags := make([]byte, 16)
	copy(cleanTags[0:8], "OpusTags")
	pages[1] = rebuildOggPage(pages[1], cleanTags)

	var out bytes.Buffer
	for _, p := range pages {
		out.Write(p)
	}
	return out.Bytes(), nil
}

func oggPageBody(page []byte) []byte {
	return page[27+int(page[26]):]
}

func rebuildOggPage(origHeader []byte, newBody []byte) []byte {
	// Split newBody into Ogg lacing segments (max 255 bytes each).
	var segs []byte
	rem := len(newBody)
	for rem >= 255 {
		segs = append(segs, 255)
		rem -= 255
	}
	segs = append(segs, byte(rem))

	page := make([]byte, 27+len(segs)+len(newBody))
	copy(page[:26], origHeader[:26])
	page[22], page[23], page[24], page[25] = 0, 0, 0, 0
	page[26] = byte(len(segs))
	copy(page[27:27+len(segs)], segs)
	copy(page[27+len(segs):], newBody)

	crc := oggCRC32(page)
	binary.LittleEndian.PutUint32(page[22:26], crc)
	return page
}

var oggCRCTable = func() [256]uint32 {
	var t [256]uint32
	for i := uint32(0); i < 256; i++ {
		r := i << 24
		for j := 0; j < 8; j++ {
			if r&0x80000000 != 0 {
				r = (r << 1) ^ 0x04c11db7
			} else {
				r <<= 1
			}
		}
		t[i] = r
	}
	return t
}()

func oggCRC32(data []byte) uint32 {
	var crc uint32
	for _, b := range data {
		crc = (crc << 8) ^ oggCRCTable[byte(crc>>24)^b]
	}
	return crc
}

var validMODTags = map[string]bool{
	"M.K.": true, "M!K!": true, "FLT4": true, "FLT8": true,
	"4CHN": true, "6CHN": true, "8CHN": true, "CD81": true,
	"OCTA": true, "OKTA": true, "TDZ1": true, "TDZ2": true, "TDZ3": true,
}

func isValidMOD(raw []byte) bool {
	if len(raw) < 1084 {
		return false
	}
	tag := string(raw[1080:1084])
	if validMODTags[tag] {
		return true
	}
	// Match nnCH (e.g. 16CH, 32CH)
	if len(tag) == 4 && tag[2] == 'C' && tag[3] == 'H' &&
		tag[0] >= '0' && tag[0] <= '9' && tag[1] >= '0' && tag[1] <= '9' {
		return true
	}
	return false
}
