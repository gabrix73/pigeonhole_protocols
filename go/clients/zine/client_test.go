// SPDX-License-Identifier: AGPL-3.0-only

package zine_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"testing"
	"time"

	"github.com/katzenpost/hpqc/bacap"
	"github.com/katzenpost/katzenpost/pigeonservice/common/phtest"
	"github.com/stretchr/testify/require"

	czine "github.com/katzenpost/pigeonhole_protocols/go/clients/zine"
	"github.com/katzenpost/pigeonhole_protocols/go/protocols/stream"
	pzine "github.com/katzenpost/pigeonhole_protocols/go/protocols/zine"
)

func makeDirtyWebP(sizePad int) []byte {
	writeChunk := func(w *bytes.Buffer, fourCC string, payload []byte) {
		w.WriteString(fourCC)
		var sz [4]byte
		binary.LittleEndian.PutUint32(sz[:], uint32(len(payload)))
		w.Write(sz[:])
		w.Write(payload)
		if len(payload)&1 == 1 {
			w.WriteByte(0)
		}
	}
	var body bytes.Buffer
	body.WriteString("WEBP")
	vp8x := make([]byte, 10)
	vp8x[0] = 0x08 | 0x04
	writeChunk(&body, "VP8X", vp8x)
	writeChunk(&body, "EXIF", []byte("Exif\x00\x00GPS=LEAKED"))
	img := make([]byte, 16+sizePad)
	img[0] = 0x2f
	writeChunk(&body, "VP8L", img)
	out := make([]byte, 8+body.Len())
	copy(out[0:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], uint32(body.Len()))
	copy(out[8:], body.Bytes())
	return out
}

func makeMOD() []byte {
	b := make([]byte, 2048)
	copy(b[0:12], "mixnet-tune!")
	copy(b[1080:1084], "M.K.")
	return b
}

func TestEndToEndBBSFlowAndStreamOffload(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	ph := phtest.NewNetwork()
	fast := &stream.Tuning{Window: 4, Poll: time.Millisecond}

	aliceStore, err := czine.OpenStore(filepath.Join(t.TempDir(), "alice.db"))
	require.NoError(t, err)
	defer aliceStore.Close()
	bobStore, err := czine.OpenStore(filepath.Join(t.TempDir(), "bob.db"))
	require.NoError(t, err)
	defer bobStore.Close()

	now := time.Date(2026, 12, 6, 19, 45, 0, 0, time.UTC)
	alice := czine.NewClient(ph, aliceStore, czine.Options{StreamTuning: fast, Clock: func() time.Time { return now }})
	bob := czine.NewClient(ph, bobStore, czine.Options{StreamTuning: fast, Clock: func() time.Time { return now.Add(time.Minute) }})

	aliceID, aliceURI, err := alice.InitIdentity(ctx, "Alice BBS", "# Radio & Zine\nAsync mixnet node.", "", nil)
	require.NoError(t, err)
	require.NotEmpty(t, aliceID.FeedID)

	// 1. Small inline Gemtext post
	p1, err := alice.PublishPost(ctx, czine.PostInput{
		Title:       "Welcome to the BBS",
		BodyGemtext: "# Issue #1\nHello over Pigeonhole!",
		Tags:        []string{"#bbs", "zine"},
	})
	require.NoError(t, err)
	require.Equal(t, []string{"bbs", "zine"}, p1.Post.Tags)

	// 2. Large multimedia post (> MaxPlaintext 1500 -> offloaded via go/protocols/stream)
	p2, err := alice.PublishPost(ctx, czine.PostInput{
		Title:       "Photo + Chiptune",
		BodyGemtext: "Compressed WebP + tracker module attached.",
		Tags:        []string{"media", "tracker"},
		Attachments: []czine.AttachmentInput{
			{Filename: "../cam.webp", AltText: "street", Data: makeDirtyWebP(3000)},
			{Filename: "tune.mod", AltText: "4-channel chiptune", Data: makeMOD()},
		},
	})
	require.NoError(t, err)
	require.Len(t, p2.Post.Attachments, 2)

	// 3. Tombstone next box, then publish post #3 to verify tombstone resilience
	idCur, err := aliceStore.LoadIdentity()
	require.NoError(t, err)
	wc, err := bacap.NewWriteCapFromBytes(idCur.WriteCap)
	require.NoError(t, err)
	curIdx, err := bacap.NewEmptyMessageBoxIndexFromBytes(idCur.NextBoxIndex)
	require.NoError(t, err)
	require.NoError(t, ph.Tombstone(ctx, wc, curIdx))
	afterTomb, err := curIdx.NextIndex()
	require.NoError(t, err)
	idCur.NextBoxIndex, err = afterTomb.MarshalBinary()
	require.NoError(t, err)
	idCur.NextSeq++
	require.NoError(t, aliceStore.SaveIdentity(idCur))

	_, err = alice.PublishPost(ctx, czine.PostInput{
		Title:       "After tombstone",
		BodyGemtext: "Still synced cleanly.",
	})
	require.NoError(t, err)

	// Bob follows Alice and syncs
	_, err = bob.Follow("alice", aliceURI)
	require.NoError(t, err)
	res, err := bob.Sync(ctx)
	require.NoError(t, err)
	require.Empty(t, res.Errors)
	require.Equal(t, 1, res.ProfilesSeen)
	require.Equal(t, 3, res.NewPosts)
	require.Equal(t, 1, res.Tombstones)

	posts, err := bobStore.ListPosts(aliceID.FeedID, "", 10)
	require.NoError(t, err)
	require.Len(t, posts, 3)

	// Verify scrubbed WebP attachment stored in Bob's bbolt cache has no EXIF leak.
	attHex := hex.EncodeToString(p2.Post.Attachments[0].SHA256[:])
	att, err := bobStore.GetAttachment(attHex)
	require.NoError(t, err)
	require.Equal(t, pzine.MIMEWebP, att.MIME)
	require.False(t, bytes.Contains(att.Data, []byte("GPS=LEAKED")))

	// Bob initializes his own zine and publishes a cross-feed reply to Alice's post #1.
	bobID, bobURI, err := bob.InitIdentity(ctx, "Bob", "Tracker fan", "", nil)
	require.NoError(t, err)
	replyRef := aliceID.FeedID + "/" + p1.Post.PostID
	_, err = bob.PublishPost(ctx, czine.PostInput{
		BodyGemtext: "> Welcome to the BBS\nGreat to be here!",
		ReplyTo:     replyRef,
	})
	require.NoError(t, err)

	// Alice follows Bob, syncs, and reconstructs the thread locally.
	_, err = alice.Follow("bob", bobURI)
	require.NoError(t, err)
	resA, err := alice.Sync(ctx)
	require.NoError(t, err)
	require.Empty(t, resA.Errors)
	require.Equal(t, 1, resA.NewPosts)

	replies, err := aliceStore.Replies(aliceID.FeedID, p1.Post.PostID)
	require.NoError(t, err)
	require.Len(t, replies, 1)
	require.Equal(t, bobID.FeedID, replies[0].FeedID)
	require.Contains(t, replies[0].Post.BodyGemtext, "Great to be here!")
}
