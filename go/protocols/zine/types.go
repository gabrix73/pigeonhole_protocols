// SPDX-License-Identifier: AGPL-3.0-only

// Package zine implements the wire format, media metadata scrubbers, and
// safe Gemtext renderer for pigeonhole-zine, a 1-to-many Gemini-style
// multimedia feed and micro-podcast protocol over Katzenpost Pigeonhole.
package zine

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/katzenpost/hpqc/bacap"
	"github.com/katzenpost/katzenpost/pigeonservice/common"
)

const (
	// ProtocolVersion is the current CBOR schema version for pigeonhole-zine.
	ProtocolVersion uint8 = 1

	// URIScheme is the shareable read-capability URI scheme.
	URIScheme = "pigeonhole-zine://"

	// Size limits enforced on both publish and receive to prevent traffic-analysis
	// bursts and resource exhaustion on mixnet clients.
	MaxDisplayNameBytes   = 64
	MaxTitleBytes         = 120
	MaxBioBytes           = 2 * 1024
	MaxBodyBytes          = 16 * 1024
	MaxAvatarBytes        = 16 * 1024
	MaxImageBytes         = 64 * 1024
	MaxAudioBytes         = 256 * 1024
	MaxTrackerBytes       = 64 * 1024
	MaxAttachmentsPerPost = 4
	MaxTagsPerPost        = 8
	MaxTagBytes           = 32
	MaxFilenameBytes      = 64
	MaxAltTextBytes       = 200
	MaxEntryBytes         = 512 * 1024

	// EnvelopeType values written to the main BACAP feed stream.
	EnvelopeProfile   = "profile"
	EnvelopePost      = "post"
	EnvelopeStreamRef = "stream_ref"

	// CoarseTimestampStep rounds published timestamps to 1-hour UTC buckets
	// to reduce timing correlation between posting and mixnet ingress.
	CoarseTimestampStep = time.Hour
)

var (
	ErrInvalidURI      = errors.New("zine: invalid pigeonhole-zine URI")
	ErrUnsupportedVer  = errors.New("zine: unsupported protocol version")
	ErrInvalidEnvelope = errors.New("zine: invalid envelope")
	ErrInvalidRecord   = errors.New("zine: invalid record")
	ErrUnsupportedMIME = errors.New("zine: unsupported media MIME type")
	ErrMediaTooLarge   = errors.New("zine: media attachment exceeds size limit")
	ErrInvalidMedia    = errors.New("zine: media payload failed magic/structure validation")
	ErrUnstrippedMeta  = errors.New("zine: media contains unstripped metadata (EXIF/XMP); re-encode with metadata stripped")
	ErrHashMismatch    = errors.New("zine: payload SHA-256 mismatch")
	ErrPayloadTooLarge = errors.New("zine: offloaded payload exceeds MaxEntryBytes")
)

// BoxEnvelope is the CBOR record stored directly in each sequential box of a
// zine's main BACAP stream. Large records (such as posts with media) are
// offloaded to a dedicated go/protocols/stream referenced via StreamReadCap.
type BoxEnvelope struct {
	Version       uint8    `cbor:"1,keyasint"`
	Type          string   `cbor:"2,keyasint"`
	PayloadType   string   `cbor:"3,keyasint,omitempty"`
	Inline        []byte   `cbor:"4,keyasint,omitempty"`
	StreamReadCap []byte   `cbor:"5,keyasint,omitempty"`
	PayloadSHA256 [32]byte `cbor:"6,keyasint,omitempty"`
	PayloadSize   uint32   `cbor:"7,keyasint,omitempty"`
}

// ProfileRecord announces or updates a zine author's public profile.
type ProfileRecord struct {
	Version     uint8  `cbor:"1,keyasint"`
	DisplayName string `cbor:"2,keyasint"`
	BioGemtext  string `cbor:"3,keyasint,omitempty"`
	AvatarMIME  string `cbor:"4,keyasint,omitempty"`
	AvatarData  []byte `cbor:"5,keyasint,omitempty"`
	UpdatedAt   int64  `cbor:"6,keyasint"`
}

// Attachment holds a validated, metadata-scrubbed multimedia payload.
type Attachment struct {
	Filename string   `cbor:"1,keyasint"`
	MIME     string   `cbor:"2,keyasint"`
	AltText  string   `cbor:"3,keyasint,omitempty"`
	SHA256   [32]byte `cbor:"4,keyasint"`
	Size     uint32   `cbor:"5,keyasint"`
	Data     []byte   `cbor:"6,keyasint"`
}

// PostRecord is a single zine entry containing Gemtext and optional media.
type PostRecord struct {
	Version     uint8        `cbor:"1,keyasint"`
	PostID      string       `cbor:"2,keyasint"`
	CreatedAt   int64        `cbor:"3,keyasint"`
	Title       string       `cbor:"4,keyasint,omitempty"`
	BodyGemtext string       `cbor:"5,keyasint"`
	ReplyTo     string       `cbor:"6,keyasint,omitempty"`
	Tags        []string     `cbor:"7,keyasint,omitempty"`
	Attachments []Attachment `cbor:"8,keyasint,omitempty"`
}

// FeedIDFromReadCap derives a stable 32-hex-character feed identifier from
// a BACAP ReadCap's root Ed25519 public key.
func FeedIDFromReadCap(rc *bacap.ReadCap) (string, error) {
	if rc == nil {
		return "", errors.New("zine: nil ReadCap")
	}
	pub := rc.RootPublicKey()
	if pub == nil {
		return "", errors.New("zine: ReadCap has empty root public key")
	}
	pubBytes := pub.Bytes()
	if len(pubBytes) == 0 {
		return "", errors.New("zine: ReadCap has empty root public key")
	}
	sum := sha256.Sum256(pubBytes)
	return hex.EncodeToString(sum[:16]), nil
}

// FormatReadCapURI encodes a BACAP ReadCap as a shareable pigeonhole-zine:// URI.
func FormatReadCapURI(rc *bacap.ReadCap) (string, error) {
	raw, err := rc.MarshalBinary()
	if err != nil {
		return "", fmt.Errorf("zine: marshal ReadCap: %w", err)
	}
	return URIScheme + base64.RawURLEncoding.EncodeToString(raw), nil
}

// ParseReadCapURI decodes a pigeonhole-zine:// URI (or raw base64url ReadCap)
// into a BACAP ReadCap.
func ParseReadCapURI(uri string) (*bacap.ReadCap, error) {
	s := strings.TrimSpace(uri)
	s = strings.TrimPrefix(s, URIScheme)
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, ErrInvalidURI
	}
	raw, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		raw, err = base64.URLEncoding.DecodeString(s)
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrInvalidURI, err)
		}
	}
	rc, err := bacap.ReadCapFromBytes(raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidURI, err)
	}
	return rc, nil
}

// CoarseUTC rounds t down to the nearest CoarseTimestampStep in UTC.
func CoarseUTC(t time.Time) int64 {
	return t.UTC().Truncate(CoarseTimestampStep).Unix()
}

// ComputePostID computes a deterministic 16-byte (32-hex) identifier for a post.
func ComputePostID(p *PostRecord) string {
	h := sha256.New()
	fmt.Fprintf(h, "v=%d\nt=%d\ntitle=%s\nreply=%s\nbody=%s\n",
		p.Version, p.CreatedAt, p.Title, p.ReplyTo, p.BodyGemtext)
	for _, tag := range p.Tags {
		fmt.Fprintf(h, "tag=%s\n", tag)
	}
	for _, a := range p.Attachments {
		fmt.Fprintf(h, "att=%s:%x:%d\n", a.MIME, a.SHA256, a.Size)
	}
	sum := h.Sum(nil)
	return hex.EncodeToString(sum[:16])
}

// SanitizeFilename strips directory paths and unsafe characters from an attachment name.
func SanitizeFilename(name string) string {
	base := filepath.Base(strings.TrimSpace(name))
	if base == "" || base == "." || base == "/" || base == ".." {
		base = "attachment"
	}
	var b strings.Builder
	for _, r := range base {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	out := strings.TrimLeft(b.String(), ".")
	if out == "" {
		out = "attachment"
	}
	if len(out) > MaxFilenameBytes {
		out = out[:MaxFilenameBytes]
	}
	return out
}

// Validate checks a ProfileRecord against protocol limits and media rules.
func (p *ProfileRecord) Validate() error {
	if p.Version != ProtocolVersion {
		return fmt.Errorf("%w: profile v%d", ErrUnsupportedVer, p.Version)
	}
	if strings.TrimSpace(p.DisplayName) == "" || len(p.DisplayName) > MaxDisplayNameBytes {
		return fmt.Errorf("%w: display_name must be 1..%d bytes", ErrInvalidRecord, MaxDisplayNameBytes)
	}
	if len(p.BioGemtext) > MaxBioBytes {
		return fmt.Errorf("%w: bio exceeds %d bytes", ErrInvalidRecord, MaxBioBytes)
	}
	if len(p.AvatarData) > 0 {
		if len(p.AvatarData) > MaxAvatarBytes {
			return fmt.Errorf("%w: avatar exceeds %d bytes", ErrMediaTooLarge, MaxAvatarBytes)
		}
		if p.AvatarMIME != MIMEWebP && p.AvatarMIME != MIMEAVIF {
			return fmt.Errorf("%w: avatar must be image/webp or image/avif", ErrUnsupportedMIME)
		}
		if _, err := SanitizeMedia(p.AvatarMIME, p.AvatarData); err != nil {
			return fmt.Errorf("avatar validation: %w", err)
		}
	}
	return nil
}

// Validate checks a PostRecord against protocol limits, hashes, and media rules.
func (p *PostRecord) Validate() error {
	if p.Version != ProtocolVersion {
		return fmt.Errorf("%w: post v%d", ErrUnsupportedVer, p.Version)
	}
	if len(p.Title) > MaxTitleBytes {
		return fmt.Errorf("%w: title exceeds %d bytes", ErrInvalidRecord, MaxTitleBytes)
	}
	if len(p.BodyGemtext) > MaxBodyBytes {
		return fmt.Errorf("%w: body exceeds %d bytes", ErrInvalidRecord, MaxBodyBytes)
	}
	if strings.TrimSpace(p.BodyGemtext) == "" && len(p.Attachments) == 0 {
		return fmt.Errorf("%w: post requires body text or at least one attachment", ErrInvalidRecord)
	}
	if len(p.Tags) > MaxTagsPerPost {
		return fmt.Errorf("%w: max %d tags allowed", ErrInvalidRecord, MaxTagsPerPost)
	}
	for _, tag := range p.Tags {
		if strings.TrimSpace(tag) == "" || len(tag) > MaxTagBytes {
			return fmt.Errorf("%w: invalid tag %q", ErrInvalidRecord, tag)
		}
	}
	if p.ReplyTo != "" {
		parts := strings.Split(p.ReplyTo, "/")
		if len(parts) != 2 || len(parts[0]) != 32 || len(parts[1]) != 32 {
			return fmt.Errorf("%w: reply_to must be <32-hex-feed>/<32-hex-post>", ErrInvalidRecord)
		}
		if _, err := hex.DecodeString(parts[0]); err != nil {
			return fmt.Errorf("%w: reply_to feed id not hex", ErrInvalidRecord)
		}
		if _, err := hex.DecodeString(parts[1]); err != nil {
			return fmt.Errorf("%w: reply_to post id not hex", ErrInvalidRecord)
		}
	}
	if len(p.Attachments) > MaxAttachmentsPerPost {
		return fmt.Errorf("%w: max %d attachments allowed", ErrInvalidRecord, MaxAttachmentsPerPost)
	}
	var totalBytes int
	for i := range p.Attachments {
		a := &p.Attachments[i]
		if err := a.Validate(); err != nil {
			return fmt.Errorf("attachment[%d]: %w", i, err)
		}
		totalBytes += len(a.Data)
	}
	if totalBytes+len(p.BodyGemtext) > MaxEntryBytes {
		return fmt.Errorf("%w: combined post size exceeds %d bytes", ErrPayloadTooLarge, MaxEntryBytes)
	}
	expected := ComputePostID(p)
	if p.PostID != "" && p.PostID != expected {
		return fmt.Errorf("%w: post_id mismatch (got %s want %s)", ErrInvalidRecord, p.PostID, expected)
	}
	if p.PostID == "" {
		p.PostID = expected
	}
	return nil
}

// Validate checks a single attachment's MIME, size, hash, and clean binary structure.
func (a *Attachment) Validate() error {
	if len(a.AltText) > MaxAltTextBytes {
		return fmt.Errorf("%w: alt_text exceeds %d bytes", ErrInvalidRecord, MaxAltTextBytes)
	}
	if len(a.Data) == 0 {
		return fmt.Errorf("%w: empty attachment", ErrInvalidMedia)
	}
	if uint32(len(a.Data)) != a.Size {
		return fmt.Errorf("%w: size header mismatch", ErrInvalidRecord)
	}
	sum := sha256.Sum256(a.Data)
	if sum != a.SHA256 {
		return ErrHashMismatch
	}
	if _, err := SanitizeMedia(a.MIME, a.Data); err != nil {
		return err
	}
	return nil
}

// MarshalCBOR encodes v using Katzenpost's canonical CBOR serializer.
func MarshalCBOR(v any) ([]byte, error) {
	return common.Marshal(v)
}

// UnmarshalCBOR decodes canonical CBOR into v.
func UnmarshalCBOR(b []byte, v any) error {
	return common.Unmarshal(b, v)
}
