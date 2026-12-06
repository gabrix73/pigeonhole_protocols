// SPDX-License-Identifier: AGPL-3.0-only

package zine

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/hpqc/bacap"
	"github.com/stretchr/testify/require"
)

func buildTestWebP(withEXIF bool) []byte {
	var body bytes.Buffer
	body.WriteString("WEBP")
	vp8x := make([]byte, 10)
	if withEXIF {
		vp8x[0] = 0x20 | 0x08 | 0x04 // ICC | EXIF | XMP
	}
	writeRIFFChunk(&body, "VP8X", vp8x)
	if withEXIF {
		writeRIFFChunk(&body, "EXIF", []byte("Exif\x00\x00GPS=43.6,1.44Camera=Secret"))
		writeRIFFChunk(&body, "XMP ", []byte("<x:xmpmeta>author=leaked</x:xmpmeta>"))
		writeRIFFChunk(&body, "ICCP", []byte("FAKEICC"))
	}
	writeRIFFChunk(&body, "VP8L", []byte{0x2f, 0x00, 0x00, 0x00, 0x10, 0x07, 0x10, 0x11})
	out := make([]byte, 8+body.Len())
	copy(out[0:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], uint32(body.Len()))
	copy(out[8:], body.Bytes())
	return out
}

func buildTestAVIF(withEXIF bool) []byte {
	box := func(t string, payload []byte) []byte {
		b := make([]byte, 8+len(payload))
		binary.BigEndian.PutUint32(b[0:4], uint32(len(b)))
		copy(b[4:8], t)
		copy(b[8:], payload)
		return b
	}
	var out bytes.Buffer
	out.Write(box("ftyp", []byte("avif\x00\x00\x00\x00avifmif1")))
	metaPayload := []byte{0, 0, 0, 0, 'h', 'd', 'l', 'r'}
	if withEXIF {
		metaPayload = append(metaPayload, []byte("Exif\x00\x00secret")...)
	}
	out.Write(box("meta", metaPayload))
	out.Write(box("mdat", []byte{0x12, 0x00, 0x0a, 0x08, 0x00, 0x00}))
	if !withEXIF {
		// Trailing uuid after mdat should be stripped cleanly.
		out.Write(box("uuid", []byte("0123456789abcdeftrailing-meta")))
	}
	return out.Bytes()
}

func buildTestOggOpus(vendor, comment string) []byte {
	makePage := func(seq uint32, body []byte) []byte {
		hdr := make([]byte, 27)
		copy(hdr[0:4], "OggS")
		binary.LittleEndian.PutUint32(hdr[14:18], 0x11223344)
		binary.LittleEndian.PutUint32(hdr[18:22], seq)
		return rebuildOggPage(hdr, body)
	}
	head := make([]byte, 19)
	copy(head[0:8], "OpusHead")
	head[8] = 1
	head[9] = 1

	var tags bytes.Buffer
	tags.WriteString("OpusTags")
	var l [4]byte
	binary.LittleEndian.PutUint32(l[:], uint32(len(vendor)))
	tags.Write(l[:])
	tags.WriteString(vendor)
	binary.LittleEndian.PutUint32(l[:], 1)
	tags.Write(l[:])
	binary.LittleEndian.PutUint32(l[:], uint32(len(comment)))
	tags.Write(l[:])
	tags.WriteString(comment)

	var out bytes.Buffer
	out.Write(makePage(0, head))
	out.Write(makePage(1, tags.Bytes()))
	out.Write(makePage(2, []byte{0xf8, 0xff, 0xfe}))
	return out.Bytes()
}

func buildTestMOD() []byte {
	buf := make([]byte, 1200)
	copy(buf[0:10], "chiptune01")
	copy(buf[1080:1084], "M.K.")
	return buf
}

func TestWebPScrubbingRemovesMetadataAndFlags(t *testing.T) {
	dirty := buildTestWebP(true)
	require.True(t, bytes.Contains(dirty, []byte("GPS=43.6")))
	require.True(t, bytes.Contains(dirty, []byte("author=leaked")))

	clean, err := SanitizeMedia(MIMEWebP, dirty)
	require.NoError(t, err)
	require.False(t, bytes.Contains(clean, []byte("EXIF")))
	require.False(t, bytes.Contains(clean, []byte("XMP ")))
	require.False(t, bytes.Contains(clean, []byte("ICCP")))
	require.False(t, bytes.Contains(clean, []byte("GPS=43.6")))
	require.True(t, bytes.Contains(clean, []byte("VP8L")))

	// VP8X flags for ICC/EXIF/XMP must be cleared.
	vp8xIdx := bytes.Index(clean, []byte("VP8X"))
	require.Greater(t, vp8xIdx, 0)
	require.Equal(t, byte(0), clean[vp8xIdx+8]&(0x20|0x08|0x04))

	// Re-sanitizing clean WebP must succeed and be idempotent.
	clean2, err := SanitizeMedia(MIMEWebP, clean)
	require.NoError(t, err)
	require.Equal(t, clean, clean2)
}

func TestAVIFValidationAndUnstrippedRejection(t *testing.T) {
	cleanIn := buildTestAVIF(false)
	out, err := SanitizeMedia(MIMEAVIF, cleanIn)
	require.NoError(t, err)
	require.False(t, bytes.Contains(out, []byte("trailing-meta")))

	dirty := buildTestAVIF(true)
	_, err = SanitizeMedia(MIMEAVIF, dirty)
	require.ErrorIs(t, err, ErrUnstrippedMeta)
}

func TestOggOpusScrubsVendorAndComments(t *testing.T) {
	dirty := buildTestOggOpus("Lavf60.16.100", "TITLE=Secret Location Recording")
	require.True(t, bytes.Contains(dirty, []byte("Lavf60")))
	require.True(t, bytes.Contains(dirty, []byte("Secret Location")))

	clean, err := SanitizeMedia(MIMEOggOpus, dirty)
	require.NoError(t, err)
	require.False(t, bytes.Contains(clean, []byte("Lavf60")))
	require.False(t, bytes.Contains(clean, []byte("Secret Location")))
	require.True(t, bytes.Contains(clean, []byte("OpusHead")))
	require.True(t, bytes.Contains(clean, []byte("OpusTags")))

	// Verify Ogg CRC-32 on rebuilt OpusTags page is valid.
	page0Len := 27 + int(clean[26]) + int(clean[27])
	page1 := clean[page0Len : page0Len+27+1+16]
	gotCRC := binary.LittleEndian.Uint32(page1[22:26])
	cp := append([]byte(nil), page1...)
	cp[22], cp[23], cp[24], cp[25] = 0, 0, 0, 0
	require.Equal(t, oggCRC32(cp), gotCRC)
}

func TestTrackerMediaDetectionAndLimits(t *testing.T) {
	mod := buildTestMOD()
	m, err := DetectMIME("song.mod", mod)
	require.NoError(t, err)
	require.Equal(t, MIMEMOD, m)
	_, err = SanitizeMedia(MIMEMOD, mod)
	require.NoError(t, err)

	oversized := make([]byte, MaxTrackerBytes+1)
	copy(oversized[1080:1084], "M.K.")
	_, err = SanitizeMedia(MIMEMOD, oversized)
	require.ErrorIs(t, err, ErrMediaTooLarge)
}

func TestGemtextRendererEscapesAndBlocksUnsafeLinks(t *testing.T) {
	src := "# Hello <script>alert(1)</script>\n\n=> javascript:alert(1) Evil\n=> https://example.org Safe Link\n* Item <b>one</b>\n> Quote\n```\n<code>raw</code>\n```\n"
	htmlOut := RenderGemtextHTML(src)
	require.NotContains(t, htmlOut, "<script>")
	require.NotContains(t, htmlOut, `href="javascript:`)
	require.Contains(t, htmlOut, "[blocked link scheme]")
	require.Contains(t, htmlOut, `href="https://example.org"`)
	require.Contains(t, htmlOut, "&lt;script&gt;alert(1)&lt;/script&gt;")
	require.Contains(t, htmlOut, "<blockquote>Quote</blockquote>")
}

func TestReadCapURIAndPostValidation(t *testing.T) {
	wc, err := bacap.NewWriteCap(rand.Reader)
	require.NoError(t, err)
	rc := wc.ReadCap()

	uri, err := FormatReadCapURI(rc)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(uri, URIScheme))

	parsed, err := ParseReadCapURI(uri)
	require.NoError(t, err)
	id1, err := FeedIDFromReadCap(rc)
	require.NoError(t, err)
	id2, err := FeedIDFromReadCap(parsed)
	require.NoError(t, err)
	require.Equal(t, id1, id2)
	require.Len(t, id1, 32)

	webp := buildTestWebP(false)
	att := Attachment{
		Filename: SanitizeFilename("../../photo.webp"),
		MIME:     MIMEWebP,
		AltText:  "test photo",
		SHA256:   sha256.Sum256(webp),
		Size:     uint32(len(webp)),
		Data:     webp,
	}
	require.Equal(t, "photo.webp", att.Filename)
	post := PostRecord{
		Version:     ProtocolVersion,
		CreatedAt:   CoarseUTC(time.Now()),
		Title:       "First BBS zine post",
		BodyGemtext: "# Hello Mixnet\nThis is a test.",
		Tags:        []string{"zine", "mixnet"},
		Attachments: []Attachment{att},
	}
	require.NoError(t, post.Validate())
	require.Len(t, post.PostID, 32)
}
