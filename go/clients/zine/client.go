// SPDX-License-Identifier: AGPL-3.0-only

package zine

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"math/big"
	"strings"
	"time"

	"github.com/katzenpost/hpqc/bacap"
	"github.com/katzenpost/katzenpost/pigeonservice/common"

	"github.com/katzenpost/pigeonhole_protocols/go/protocols/stream"
	proto "github.com/katzenpost/pigeonhole_protocols/go/protocols/zine"
)

// Options configures pacing and stream tuning for mixnet publishing/sync.
type Options struct {
	// StreamTuning controls box concurrency and poll interval for go/protocols/stream.
	StreamTuning *stream.Tuning
	// TrickleDelay adds an optional base delay (with +/-50% random jitter) before
	// publishing stream payloads to smooth out burst signatures on the mixnet.
	TrickleDelay time.Duration
	// MaxBoxesPerSync caps how many boxes one Sync call reads per feed to avoid
	// unbounded loops on pathological streams.
	MaxBoxesPerSync int
	// Clock overrides time.Now for deterministic tests.
	Clock func() time.Time
}

// Client manages a local zine identity, follows, publishing, and async syncing
// over any common.Pigeonhole backend (kpclientd thin client or phtest mock).
type Client struct {
	ph    common.Pigeonhole
	store *Store
	opts  Options
}

// NewClient constructs a zine Client bound to a Pigeonhole backend and local Store.
func NewClient(ph common.Pigeonhole, store *Store, opts Options) *Client {
	if opts.MaxBoxesPerSync <= 0 {
		opts.MaxBoxesPerSync = 64
	}
	if opts.Clock == nil {
		opts.Clock = time.Now
	}
	return &Client{ph: ph, store: store, opts: opts}
}

// Store returns the underlying local bbolt store.
func (c *Client) Store() *Store { return c.store }

// AttachmentInput specifies a media file to sanitize and attach to a post.
type AttachmentInput struct {
	Filename string
	MIME     string
	AltText  string
	Data     []byte
}

// PostInput describes a new zine post to publish.
type PostInput struct {
	Title       string
	BodyGemtext string
	ReplyTo     string
	Tags        []string
	Attachments []AttachmentInput
}

// SyncResult summarizes one sync pass across followed feeds.
type SyncResult struct {
	FeedsChecked int
	NewPosts     int
	ProfilesSeen int
	Tombstones   int
	Errors       map[string]error
}

// InitIdentity creates a new BACAP stream, persists the WriteCap/ReadCap in the
// local store, and publishes the initial ProfileRecord at box 0.
func (c *Client) InitIdentity(ctx context.Context, displayName, bioGemtext string, avatarMIME string, avatarRaw []byte) (*LocalIdentity, string, error) {
	if c.ph == nil {
		return nil, "", errors.New("zine: nil Pigeonhole transport")
	}
	var cleanAvatar []byte
	if len(avatarRaw) > 0 {
		var err error
		cleanAvatar, err = proto.SanitizeMedia(avatarMIME, avatarRaw)
		if err != nil {
			return nil, "", err
		}
		if len(cleanAvatar) > proto.MaxAvatarBytes {
			return nil, "", fmt.Errorf("%w: avatar %d > %d", proto.ErrMediaTooLarge, len(cleanAvatar), proto.MaxAvatarBytes)
		}
	}

	prof := proto.ProfileRecord{
		Version:     proto.ProtocolVersion,
		DisplayName: strings.TrimSpace(displayName),
		BioGemtext:  bioGemtext,
		AvatarMIME:  avatarMIME,
		AvatarData:  cleanAvatar,
		UpdatedAt:   proto.CoarseUTC(c.opts.Clock()),
	}
	if err := prof.Validate(); err != nil {
		return nil, "", err
	}

	wc, rc, idx, err := c.ph.NewStream()
	if err != nil {
		return nil, "", fmt.Errorf("zine: new BACAP stream: %w", err)
	}
	feedID, err := proto.FeedIDFromReadCap(rc)
	if err != nil {
		return nil, "", err
	}

	nextIdx, err := c.writeRecord(ctx, wc, idx, proto.EnvelopeProfile, &prof)
	if err != nil {
		return nil, "", fmt.Errorf("zine: publish initial profile: %w", err)
	}

	wcBytes, err := wc.MarshalBinary()
	if err != nil {
		return nil, "", err
	}
	rcBytes, err := rc.MarshalBinary()
	if err != nil {
		return nil, "", err
	}
	nextIdxBytes, err := nextIdx.MarshalBinary()
	if err != nil {
		return nil, "", err
	}

	id := &LocalIdentity{
		FeedID:       feedID,
		WriteCap:     wcBytes,
		ReadCap:      rcBytes,
		NextBoxIndex: nextIdxBytes,
		NextSeq:      1,
		Profile:      prof,
	}
	if err := c.store.SaveIdentity(id); err != nil {
		return nil, "", err
	}
	uri, err := proto.FormatReadCapURI(rc)
	if err != nil {
		return nil, "", err
	}
	return id, uri, nil
}

// PublishPost sanitizes attachments, publishes a post to the author's BACAP
// stream (offloading oversized payloads via go/protocols/stream), advances the
// stored box cursor, and caches the post locally.
func (c *Client) PublishPost(ctx context.Context, in PostInput) (*StoredPost, error) {
	if c.ph == nil {
		return nil, errors.New("zine: nil Pigeonhole transport")
	}
	id, err := c.store.LoadIdentity()
	if err != nil {
		return nil, err
	}
	wc, err := bacap.NewWriteCapFromBytes(id.WriteCap)
	if err != nil {
		return nil, fmt.Errorf("zine: decode WriteCap: %w", err)
	}
	idx, err := bacap.NewEmptyMessageBoxIndexFromBytes(id.NextBoxIndex)
	if err != nil {
		return nil, fmt.Errorf("zine: decode NextBoxIndex: %w", err)
	}

	var atts []proto.Attachment
	for _, a := range in.Attachments {
		mimeType := strings.TrimSpace(a.MIME)
		if mimeType == "" {
			mimeType, err = proto.DetectMIME(a.Filename, a.Data)
			if err != nil {
				return nil, fmt.Errorf("attachment %q: %w", a.Filename, err)
			}
		}
		clean, err := proto.SanitizeMedia(mimeType, a.Data)
		if err != nil {
			return nil, fmt.Errorf("attachment %q: %w", a.Filename, err)
		}
		atts = append(atts, proto.Attachment{
			Filename: proto.SanitizeFilename(a.Filename),
			MIME:     mimeType,
			AltText:  strings.TrimSpace(a.AltText),
			SHA256:   sha256.Sum256(clean),
			Size:     uint32(len(clean)),
			Data:     clean,
		})
	}

	cleanTags := make([]string, 0, len(in.Tags))
	for _, t := range in.Tags {
		t = strings.ToLower(strings.TrimSpace(strings.TrimPrefix(t, "#")))
		if t != "" {
			cleanTags = append(cleanTags, t)
		}
	}

	post := proto.PostRecord{
		Version:     proto.ProtocolVersion,
		CreatedAt:   proto.CoarseUTC(c.opts.Clock()),
		Title:       strings.TrimSpace(in.Title),
		BodyGemtext: in.BodyGemtext,
		ReplyTo:     strings.TrimSpace(in.ReplyTo),
		Tags:        cleanTags,
		Attachments: atts,
	}
	post.PostID = proto.ComputePostID(&post)
	if err := post.Validate(); err != nil {
		return nil, err
	}

	if err := c.trickleSleep(ctx); err != nil {
		return nil, err
	}

	nextIdx, err := c.writeRecord(ctx, wc, idx, proto.EnvelopePost, &post)
	if err != nil {
		return nil, fmt.Errorf("zine: publish post: %w", err)
	}
	nextIdxBytes, err := nextIdx.MarshalBinary()
	if err != nil {
		return nil, err
	}

	seq := id.NextSeq
	id.NextBoxIndex = nextIdxBytes
	id.NextSeq++
	if err := c.store.SaveIdentity(id); err != nil {
		return nil, err
	}

	sp := &StoredPost{
		FeedID:     id.FeedID,
		AuthorName: id.Profile.DisplayName,
		Seq:        seq,
		ReceivedAt: c.opts.Clock().UTC().Unix(),
		Post:       post,
	}
	if err := c.store.SavePost(sp); err != nil {
		return nil, err
	}
	return sp, nil
}

// Follow registers a remote zine ReadCap URI for async syncing.
func (c *Client) Follow(alias, uri string) (*FollowRecord, error) {
	rc, err := proto.ParseReadCapURI(uri)
	if err != nil {
		return nil, err
	}
	feedID, err := proto.FeedIDFromReadCap(rc)
	if err != nil {
		return nil, err
	}
	if existing, err := c.store.GetFollow(feedID); err == nil {
		if strings.TrimSpace(alias) != "" {
			existing.Alias = strings.TrimSpace(alias)
			_ = c.store.SaveFollow(existing)
		}
		return existing, nil
	}
	rcBytes, err := rc.MarshalBinary()
	if err != nil {
		return nil, err
	}
	idxBytes, err := rc.GetMessageBoxIndex().MarshalBinary()
	if err != nil {
		return nil, err
	}
	f := &FollowRecord{
		FeedID:       feedID,
		Alias:        strings.TrimSpace(alias),
		ReadCap:      rcBytes,
		NextBoxIndex: idxBytes,
		NextSeq:      0,
	}
	if err := c.store.SaveFollow(f); err != nil {
		return nil, err
	}
	return f, nil
}

// Unfollow removes a subscribed feed from the follow list (cached posts remain local).
func (c *Client) Unfollow(feedID string) error {
	return c.store.DeleteFollow(strings.TrimSpace(feedID))
}

// Sync polls all followed feeds in sequence, fetching new inline and
// stream-offloaded posts and saving them to the local bbolt archive.
func (c *Client) Sync(ctx context.Context) (*SyncResult, error) {
	if c.ph == nil {
		return nil, errors.New("zine: nil Pigeonhole transport")
	}
	follows, err := c.store.ListFollows()
	if err != nil {
		return nil, err
	}
	res := &SyncResult{Errors: make(map[string]error)}
	for i := range follows {
		f := follows[i]
		res.FeedsChecked++
		if err := c.syncFeed(ctx, &f, res); err != nil {
			res.Errors[f.FeedID] = err
		}
	}
	return res, nil
}

func (c *Client) syncFeed(ctx context.Context, f *FollowRecord, res *SyncResult) error {
	rc, err := bacap.ReadCapFromBytes(f.ReadCap)
	if err != nil {
		return fmt.Errorf("decode ReadCap: %w", err)
	}
	idx, err := bacap.NewEmptyMessageBoxIndexFromBytes(f.NextBoxIndex)
	if err != nil {
		return fmt.Errorf("decode NextBoxIndex: %w", err)
	}

	advanced := false
	for steps := 0; steps < c.opts.MaxBoxesPerSync; steps++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		box, nextIdx, err := c.ph.Read(ctx, rc, idx)
		if errors.Is(err, common.ErrBoxNotFound) {
			break
		}
		if errors.Is(err, common.ErrTombstone) {
			res.Tombstones++
			idx = nextIdx
			f.NextSeq++
			advanced = true
			continue
		}
		if err != nil {
			return err
		}

		if err := c.ingestBox(ctx, f, f.NextSeq, box, res); err != nil {
			return fmt.Errorf("seq %d: %w", f.NextSeq, err)
		}
		idx = nextIdx
		f.NextSeq++
		advanced = true
	}

	if advanced {
		idxBytes, err := idx.MarshalBinary()
		if err != nil {
			return err
		}
		f.NextBoxIndex = idxBytes
	}
	f.LastSyncedAt = c.opts.Clock().UTC().Unix()
	return c.store.SaveFollow(f)
}

func (c *Client) ingestBox(ctx context.Context, f *FollowRecord, seq uint64, box []byte, res *SyncResult) error {
	var env proto.BoxEnvelope
	if err := proto.UnmarshalCBOR(box, &env); err != nil {
		return fmt.Errorf("unmarshal envelope: %w", err)
	}
	if env.Version != proto.ProtocolVersion {
		return fmt.Errorf("%w: envelope v%d", proto.ErrUnsupportedVer, env.Version)
	}

	payloadType := env.Type
	payload := env.Inline

	if env.Type == proto.EnvelopeStreamRef {
		if env.PayloadSize == 0 || int(env.PayloadSize) > proto.MaxEntryBytes {
			return fmt.Errorf("%w: advertised size %d", proto.ErrPayloadTooLarge, env.PayloadSize)
		}
		streamRC, err := bacap.ReadCapFromBytes(env.StreamReadCap)
		if err != nil {
			return fmt.Errorf("decode stream ReadCap: %w", err)
		}
		var buf bytes.Buffer
		if err := stream.Fetch(ctx, c.ph, streamRC, &buf, int64(proto.MaxEntryBytes), c.opts.StreamTuning); err != nil {
			return fmt.Errorf("fetch offloaded stream: %w", err)
		}
		if uint32(buf.Len()) != env.PayloadSize {
			return fmt.Errorf("%w: fetched %d bytes, expected %d", proto.ErrInvalidEnvelope, buf.Len(), env.PayloadSize)
		}
		sum := sha256.Sum256(buf.Bytes())
		if sum != env.PayloadSHA256 {
			return proto.ErrHashMismatch
		}
		payloadType = env.PayloadType
		payload = buf.Bytes()
	}

	switch payloadType {
	case proto.EnvelopeProfile:
		var prof proto.ProfileRecord
		if err := proto.UnmarshalCBOR(payload, &prof); err != nil {
			return fmt.Errorf("unmarshal profile: %w", err)
		}
		if err := prof.Validate(); err != nil {
			return err
		}
		f.Profile = &prof
		res.ProfilesSeen++
		return nil

	case proto.EnvelopePost:
		var post proto.PostRecord
		if err := proto.UnmarshalCBOR(payload, &post); err != nil {
			return fmt.Errorf("unmarshal post: %w", err)
		}
		if err := post.Validate(); err != nil {
			return err
		}
		author := f.Alias
		if f.Profile != nil && f.Profile.DisplayName != "" {
			author = f.Profile.DisplayName
		}
		if author == "" {
			author = f.FeedID[:12]
		}
		sp := &StoredPost{
			FeedID:     f.FeedID,
			AuthorName: author,
			Seq:        seq,
			ReceivedAt: c.opts.Clock().UTC().Unix(),
			Post:       post,
		}
		if err := c.store.SavePost(sp); err != nil {
			return err
		}
		res.NewPosts++
		return nil

	default:
		return fmt.Errorf("%w: unknown payload type %q", proto.ErrInvalidEnvelope, payloadType)
	}
}

func (c *Client) writeRecord(ctx context.Context, wc *bacap.WriteCap, idx *bacap.MessageBoxIndex, recType string, rec any) (*bacap.MessageBoxIndex, error) {
	raw, err := proto.MarshalCBOR(rec)
	if err != nil {
		return nil, err
	}
	if len(raw) > proto.MaxEntryBytes {
		return nil, fmt.Errorf("%w: %d > %d", proto.ErrPayloadTooLarge, len(raw), proto.MaxEntryBytes)
	}

	inlineEnv := proto.BoxEnvelope{
		Version: proto.ProtocolVersion,
		Type:    recType,
		Inline:  raw,
	}
	envBytes, err := proto.MarshalCBOR(&inlineEnv)
	if err != nil {
		return nil, err
	}

	if len(envBytes) <= c.ph.MaxPlaintext() {
		return common.WriteRetry(ctx, c.ph, wc, idx, envBytes)
	}

	// Offload to a dedicated go/protocols/stream (e.g. multimedia post with AVIF/WebP/Opus).
	tuning := c.opts.StreamTuning
	if tuning == nil {
		// Conservative default window for trickle-friendly mixnet publishing.
		tuning = &stream.Tuning{Window: 2, Poll: common.DefaultPollInterval}
	}
	streamRC, err := stream.Publish(ctx, c.ph, bytes.NewReader(raw), tuning)
	if err != nil {
		return nil, fmt.Errorf("publish stream payload: %w", err)
	}
	streamRCBytes, err := streamRC.MarshalBinary()
	if err != nil {
		return nil, err
	}
	refEnv := proto.BoxEnvelope{
		Version:       proto.ProtocolVersion,
		Type:          proto.EnvelopeStreamRef,
		PayloadType:   recType,
		StreamReadCap: streamRCBytes,
		PayloadSHA256: sha256.Sum256(raw),
		PayloadSize:   uint32(len(raw)),
	}
	refBytes, err := proto.MarshalCBOR(&refEnv)
	if err != nil {
		return nil, err
	}
	if len(refBytes) > c.ph.MaxPlaintext() {
		return nil, fmt.Errorf("%w: stream_ref envelope (%d bytes) exceeds MaxPlaintext (%d)", proto.ErrInvalidEnvelope, len(refBytes), c.ph.MaxPlaintext())
	}
	return common.WriteRetry(ctx, c.ph, wc, idx, refBytes)
}

func (c *Client) trickleSleep(ctx context.Context) error {
	base := c.opts.TrickleDelay
	if base <= 0 {
		return nil
	}
	// Apply +/- 50% jitter using crypto/rand.
	half := int64(base / 2)
	if half <= 0 {
		return common.Sleep(ctx, base)
	}
	n, err := rand.Int(rand.Reader, big.NewInt(half*2+1))
	if err != nil {
		return common.Sleep(ctx, base)
	}
	delay := time.Duration(half + n.Int64())
	return common.Sleep(ctx, delay)
}
