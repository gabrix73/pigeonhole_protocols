// SPDX-License-Identifier: AGPL-3.0-only

// pigeonhole-zine is a Gemini-style multimedia BBS/micro-podcast client over
// Katzenpost Pigeonhole with pure-Go media scrubbing, local bbolt caching,
// trickle pacing, and a zero-JavaScript local Web UI.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/katzenpost/hpqc/bacap"
	"github.com/katzenpost/katzenpost/client/config"
	"github.com/katzenpost/katzenpost/client/thin"
	"github.com/katzenpost/katzenpost/pigeonservice/common"
	"github.com/katzenpost/katzenpost/pigeonservice/common/phtest"

	czine "github.com/katzenpost/pigeonhole_protocols/go/clients/zine"
	"github.com/katzenpost/pigeonhole_protocols/go/protocols/stream"
	pzine "github.com/katzenpost/pigeonhole_protocols/go/protocols/zine"
)

func defaultDBPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return "pigeonhole-zine.db"
	}
	return filepath.Join(home, ".local", "share", "pigeonhole-zine", "zine.db")
}

func dialPigeonhole(thinConfig, logLevel string) (common.Pigeonhole, func(), error) {
	if strings.TrimSpace(thinConfig) == "" {
		return nil, func() {}, fmt.Errorf("missing --config path to thinclient.toml (or use 'demo' for local phtest)")
	}
	cfg, err := thin.LoadFile(thinConfig)
	if err != nil {
		return nil, func() {}, fmt.Errorf("load thinclient config: %w", err)
	}
	tc := thin.NewThinClient(cfg, &config.Logging{Level: logLevel})
	if err := tc.Dial(); err != nil {
		return nil, func() {}, fmt.Errorf("dial kpclientd: %w", err)
	}
	return common.NewThinPigeonhole(tc), func() { _ = tc.Close() }, nil
}

func main() {
	var (
		dbPath       string
		thinConfig   string
		logLevel     string
		trickleDelay time.Duration
	)

	root := &cobra.Command{
		Use:   "pigeonhole-zine",
		Short: "Gemini-style multimedia BBS and micro-podcast client over Katzenpost Pigeonhole",
	}
	root.PersistentFlags().StringVar(&dbPath, "db", defaultDBPath(), "Path to local bbolt archive database")
	root.PersistentFlags().StringVarP(&thinConfig, "config", "c", "", "Path to kpclientd thinclient.toml")
	root.PersistentFlags().StringVar(&logLevel, "log-level", "WARNING", "Thin client log level")
	root.PersistentFlags().DurationVar(&trickleDelay, "trickle-delay", 0, "Optional base delay (+/-50% jitter) before publishing to smooth traffic bursts")

	// init
	var initName, initBio, initAvatar string
	initCmd := &cobra.Command{
		Use:   "init",
		Short: "Create a new zine BACAP stream and publish initial profile",
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := czine.OpenStore(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()

			ph, cleanup, err := dialPigeonhole(thinConfig, logLevel)
			if err != nil {
				return err
			}
			defer cleanup()

			var avatarRaw []byte
			var avatarMIME string
			if initAvatar != "" {
				raw, err := os.ReadFile(initAvatar)
				if err != nil {
					return err
				}
				avatarMIME, err = pzine.DetectMIME(initAvatar, raw)
				if err != nil {
					return err
				}
				avatarRaw = raw
			}

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			client := czine.NewClient(ph, store, czine.Options{TrickleDelay: trickleDelay})
			id, uri, err := client.InitIdentity(ctx, initName, initBio, avatarMIME, avatarRaw)
			if err != nil {
				return err
			}
			fmt.Printf("Feed ID:  %s\n", id.FeedID)
			fmt.Printf("Name:     %s\n", id.Profile.DisplayName)
			fmt.Printf("ReadCap:  %s\n", uri)
			return nil
		},
	}
	initCmd.Flags().StringVar(&initName, "name", "", "Display name for your zine (required)")
	initCmd.Flags().StringVar(&initBio, "bio", "", "Gemtext bio (optional)")
	initCmd.Flags().StringVar(&initAvatar, "avatar", "", "Avatar image path (WebP/AVIF <= 16KB)")
	_ = initCmd.MarkFlagRequired("name")
	root.AddCommand(initCmd)

	// whoami
	root.AddCommand(&cobra.Command{
		Use:   "whoami",
		Short: "Show local zine Feed ID and shareable ReadCap URI",
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := czine.OpenStore(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()
			id, err := store.LoadIdentity()
			if err != nil {
				return err
			}
			rc, err := bacap.ReadCapFromBytes(id.ReadCap)
			if err != nil {
				return err
			}
			uri, err := pzine.FormatReadCapURI(rc)
			if err != nil {
				return err
			}
			fmt.Printf("Feed ID:  %s\n", id.FeedID)
			fmt.Printf("Name:     %s\n", id.Profile.DisplayName)
			fmt.Printf("Next Seq: %d\n", id.NextSeq)
			fmt.Printf("ReadCap:  %s\n", uri)
			return nil
		},
	})

	// post
	var (
		postTitle    string
		postBody     string
		postBodyFile string
		postReplyTo  string
		postTags     []string
		postAttach   []string
		postAlt      []string
		postCompress bool
		postAVIF     bool
	)
	postCmd := &cobra.Command{
		Use:   "post",
		Short: "Publish a Gemtext + multimedia post to your Pigeonhole zine",
		RunE: func(cmd *cobra.Command, args []string) error {
			if postBodyFile != "" {
				b, err := os.ReadFile(postBodyFile)
				if err != nil {
					return err
				}
				postBody = string(b)
			}
			store, err := czine.OpenStore(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()
			ph, cleanup, err := dialPigeonhole(thinConfig, logLevel)
			if err != nil {
				return err
			}
			defer cleanup()

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			var atts []czine.AttachmentInput
			for i, path := range postAttach {
				alt := ""
				if i < len(postAlt) {
					alt = postAlt[i]
				}
				if postCompress {
					data, mimeType, name, err := pzine.CompressToZine(ctx, path, postAVIF)
					if err != nil {
						return err
					}
					atts = append(atts, czine.AttachmentInput{Filename: name, MIME: mimeType, AltText: alt, Data: data})
				} else {
					raw, err := os.ReadFile(path)
					if err != nil {
						return err
					}
					atts = append(atts, czine.AttachmentInput{Filename: filepath.Base(path), AltText: alt, Data: raw})
				}
			}

			client := czine.NewClient(ph, store, czine.Options{TrickleDelay: trickleDelay})
			sp, err := client.PublishPost(ctx, czine.PostInput{
				Title:       postTitle,
				BodyGemtext: postBody,
				ReplyTo:     postReplyTo,
				Tags:        postTags,
				Attachments: atts,
			})
			if err != nil {
				return err
			}
			fmt.Printf("Published %s/%s (seq=%d, attachments=%d)\n", sp.FeedID, sp.Post.PostID, sp.Seq, len(sp.Post.Attachments))
			return nil
		},
	}
	postCmd.Flags().StringVar(&postTitle, "title", "", "Post title")
	postCmd.Flags().StringVar(&postBody, "body", "", "Gemtext body")
	postCmd.Flags().StringVar(&postBodyFile, "body-file", "", "Read Gemtext body from file")
	postCmd.Flags().StringVar(&postReplyTo, "reply-to", "", "Reply to <feed_id>/<post_id>")
	postCmd.Flags().StringSliceVar(&postTags, "tag", nil, "Tags (repeatable or comma-separated)")
	postCmd.Flags().StringArrayVar(&postAttach, "attach", nil, "Media attachment path (repeatable, max 4)")
	postCmd.Flags().StringArrayVar(&postAlt, "alt", nil, "Attachment alt text (matches --attach order)")
	postCmd.Flags().BoolVar(&postCompress, "compress", false, "Auto-compress images/audio with local cwebp/ffmpeg before scrubbing")
	postCmd.Flags().BoolVar(&postAVIF, "avif", false, "Prefer AVIF over WebP when --compress is enabled")
	root.AddCommand(postCmd)

	// follow
	var followAlias string
	followCmd := &cobra.Command{
		Use:   "follow URI",
		Short: "Subscribe to a remote zine via its pigeonhole-zine:// ReadCap URI",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := czine.OpenStore(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()
			client := czine.NewClient(nil, store, czine.Options{})
			f, err := client.Follow(followAlias, args[0])
			if err != nil {
				return err
			}
			fmt.Printf("Subscribed to %s (alias=%q)\n", f.FeedID, f.Alias)
			return nil
		},
	}
	followCmd.Flags().StringVar(&followAlias, "alias", "", "Local alias for this feed")
	root.AddCommand(followCmd)

	// unfollow
	root.AddCommand(&cobra.Command{
		Use:   "unfollow FEED_ID",
		Short: "Remove a feed from subscriptions (local cached posts are kept)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := czine.OpenStore(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()
			if err := store.DeleteFollow(args[0]); err != nil {
				return err
			}
			fmt.Printf("Unfollowed %s\n", args[0])
			return nil
		},
	})

	// sync
	root.AddCommand(&cobra.Command{
		Use:   "sync",
		Short: "Sync all followed zine feeds into the local bbolt cache",
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := czine.OpenStore(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()
			ph, cleanup, err := dialPigeonhole(thinConfig, logLevel)
			if err != nil {
				return err
			}
			defer cleanup()
			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()
			client := czine.NewClient(ph, store, czine.Options{})
			res, err := client.Sync(ctx)
			if err != nil {
				return err
			}
			fmt.Printf("Synced %d feed(s): %d new post(s), %d profile update(s), %d tombstone(s)\n",
				res.FeedsChecked, res.NewPosts, res.ProfilesSeen, res.Tombstones)
			for fid, e := range res.Errors {
				fmt.Fprintf(os.Stderr, "  feed %s error: %v\n", fid, e)
			}
			return nil
		},
	})

	// list
	var listFeed, listTag string
	var listLimit int
	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List cached timeline posts from local bbolt archive",
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := czine.OpenStore(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()
			posts, err := store.ListPosts(listFeed, listTag, listLimit)
			if err != nil {
				return err
			}
			for _, sp := range posts {
				ts := time.Unix(sp.Post.CreatedAt, 0).UTC().Format("2006-01-02 15:00Z")
				fmt.Printf("[%s] %s (%s/%s) %s\n", ts, sp.AuthorName, shortID(sp.FeedID), shortID(sp.Post.PostID), sp.Post.Title)
				if sp.Post.ReplyTo != "" {
					fmt.Printf("  reply-to: %s\n", sp.Post.ReplyTo)
				}
				for _, line := range strings.Split(strings.TrimSpace(sp.Post.BodyGemtext), "\n") {
					fmt.Printf("  %s\n", line)
				}
				for _, a := range sp.Post.Attachments {
					fmt.Printf("  [att] %s (%s, %d bytes)\n", a.Filename, a.MIME, a.Size)
				}
				fmt.Println()
			}
			return nil
		},
	}
	listCmd.Flags().StringVar(&listFeed, "feed", "", "Filter by Feed ID")
	listCmd.Flags().StringVar(&listTag, "tag", "", "Filter by tag")
	listCmd.Flags().IntVar(&listLimit, "limit", 25, "Max posts to display")
	root.AddCommand(listCmd)

	// serve
	var listenAddr string
	serveCmd := &cobra.Command{
		Use:   "serve",
		Short: "Start the 0% JS local BBS Web UI on loopback",
		RunE: func(cmd *cobra.Command, args []string) error {
			store, err := czine.OpenStore(dbPath)
			if err != nil {
				return err
			}
			defer store.Close()

			var client *czine.Client
			var cleanup func()
			if thinConfig != "" {
				ph, cfn, err := dialPigeonhole(thinConfig, logLevel)
				if err != nil {
					return err
				}
				cleanup = cfn
				client = czine.NewClient(ph, store, czine.Options{TrickleDelay: trickleDelay})
			}
			if cleanup != nil {
				defer cleanup()
			}

			return runHTTPServer(listenAddr, client, store, false)
		},
	}
	serveCmd.Flags().StringVar(&listenAddr, "listen", "127.0.0.1:8120", "Loopback address to bind the 0% JS Web UI")
	root.AddCommand(serveCmd)

	// demo
	var demoServe bool
	var demoListen string
	demoCmd := &cobra.Command{
		Use:   "demo",
		Short: "Run a self-contained local in-memory Pigeonhole BBS demo (Alice & Bob)",
		RunE: func(cmd *cobra.Command, args []string) error {
			tmpDir, err := os.MkdirTemp("", "pigeonhole-zine-demo-*")
			if err != nil {
				return err
			}
			defer os.RemoveAll(tmpDir)

			ph := phtest.NewNetwork()
			fast := &stream.Tuning{Window: 4, Poll: time.Millisecond}

			aliceStore, err := czine.OpenStore(filepath.Join(tmpDir, "alice.db"))
			if err != nil {
				return err
			}
			defer aliceStore.Close()
			bobStore, err := czine.OpenStore(filepath.Join(tmpDir, "bob.db"))
			if err != nil {
				return err
			}
			defer bobStore.Close()

			ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
			defer stop()

			alice := czine.NewClient(ph, aliceStore, czine.Options{StreamTuning: fast})
			bob := czine.NewClient(ph, bobStore, czine.Options{StreamTuning: fast})

			aliceID, aliceURI, err := alice.InitIdentity(ctx, "Alice // Zine-01", "# Mixnet BBS\nGemtext, WebP, Opus & MODs.", "", nil)
			if err != nil {
				return err
			}
			p1, err := alice.PublishPost(ctx, czine.PostInput{
				Title:       "Welcome to Pigeonhole Zine BBS",
				BodyGemtext: "# Issue #01\nZero central servers, 0% JavaScript, BACAP 1-to-many.\n\n* Gemtext text\n* Scrubbed WebP/AVIF images\n* Opus voice notes & MOD chiptunes\n=> https://katzenpost.network Katzenpost Mixnet",
				Tags:        []string{"bbs", "mixnet", "zine"},
				Attachments: []czine.AttachmentInput{
					{Filename: "pixel.webp", AltText: "1x1 sample WebP (EXIF scrubbed)", Data: demoSampleWebP()},
					{Filename: "intro.mod", AltText: "4-channel ProTracker demo header", Data: demoSampleMOD()},
				},
			})
			if err != nil {
				return err
			}

			_, bobURI, err := bob.InitIdentity(ctx, "Bob // Radio", "Field dispatches & chiptunes.", "", nil)
			if err != nil {
				return err
			}
			if _, err := bob.Follow("alice", aliceURI); err != nil {
				return err
			}
			resBob, err := bob.Sync(ctx)
			if err != nil {
				return err
			}
			_, err = bob.PublishPost(ctx, czine.PostInput{
				BodyGemtext: "> Zero central servers, 0% JavaScript\nLoud and clear over Pigeonhole! Dropping a reply on my own stream.",
				ReplyTo:     aliceID.FeedID + "/" + p1.Post.PostID,
				Tags:        []string{"bbs"},
			})
			if err != nil {
				return err
			}
			if _, err := alice.Follow("bob", bobURI); err != nil {
				return err
			}
			resAlice, err := alice.Sync(ctx)
			if err != nil {
				return err
			}

			fmt.Printf("Demo complete: Bob synced %d post(s) from Alice; Alice synced %d reply(s) from Bob.\n", resBob.NewPosts, resAlice.NewPosts)
			if demoServe {
				return runHTTPServer(demoListen, alice, aliceStore, true)
			}
			return nil
		},
	}
	demoCmd.Flags().BoolVar(&demoServe, "serve", false, "Serve Alice's synced BBS Web UI on loopback after seeding")
	demoCmd.Flags().StringVar(&demoListen, "listen", "127.0.0.1:8120", "Loopback address for --serve")
	root.AddCommand(demoCmd)

	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func runHTTPServer(listenAddr string, client *czine.Client, store *czine.Store, demoMode bool) error {
	host, _, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return fmt.Errorf("invalid --listen %q: %w", listenAddr, err)
	}
	if host != "127.0.0.1" && host != "::1" && host != "localhost" {
		return fmt.Errorf("refusing non-loopback bind %q: pigeonhole-zine Web UI is loopback-only", listenAddr)
	}
	ws, err := newWebServer(client, store, demoMode)
	if err != nil {
		return err
	}
	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           ws.routes(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(shCtx)
	}()
	fmt.Printf("pigeonhole-zine Web UI (0%% JS) listening on http://%s/\n", listenAddr)
	if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

// demoSampleWebP builds a valid 1x1 lossless green WebP image with fake EXIF to
// demonstrate pure-Go EXIF scrubbing during the local demo.
func demoSampleWebP() []byte {
	// Minimal valid 1x1 VP8L green pixel bitstream.
	vp8l := []byte{0x2f, 0x00, 0x00, 0x00, 0x10, 0x07, 0x10, 0x11, 0x11, 0x88, 0x88, 0xfe, 0x07, 0x00}
	var body bytes.Buffer
	body.WriteString("WEBP")
	writeChunk := func(fourCC string, payload []byte) {
		body.WriteString(fourCC)
		var sz [4]byte
		binary.LittleEndian.PutUint32(sz[:], uint32(len(payload)))
		body.Write(sz[:])
		body.Write(payload)
		if len(payload)&1 == 1 {
			body.WriteByte(0)
		}
	}
	vp8x := make([]byte, 10)
	vp8x[0] = 0x08 // EXIF bit set (will be cleared by SanitizeMedia)
	writeChunk("VP8X", vp8x)
	writeChunk("EXIF", []byte("Exif\x00\x00DEMO-EXIF-SCRUBBED"))
	writeChunk("VP8L", vp8l)
	out := make([]byte, 8+body.Len())
	copy(out[0:4], "RIFF")
	binary.LittleEndian.PutUint32(out[4:8], uint32(body.Len()))
	copy(out[8:], body.Bytes())
	return out
}

func demoSampleMOD() []byte {
	b := make([]byte, 1200)
	copy(b[0:15], "pigeonhole-bbs!")
	copy(b[1080:1084], "M.K.")
	return b
}
