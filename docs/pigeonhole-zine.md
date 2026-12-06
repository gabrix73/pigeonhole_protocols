# pigeonhole-zine

**pigeonhole-zine** is a modern decentralized BBS / Gemini-style multimedia social and micro-podcast protocol over Katzenpost Pigeonhole.

It runs 100% pure-Go inside `pigeonhole_protocols/go` with zero CGO dependencies and zero central servers.

## Design Overview

- **1-to-many anonymous publishing (BACAP):** each author owns a Pigeonhole BACAP stream (`WriteCap`). Subscribers follow using only the shareable ReadCap URI (`pigeonhole-zine://<base64url>`). Neither the replicas nor the author learn who reads a feed or how many readers exist.
- **BBS / Gemlog interaction model:** there are no global like counters or open spam inboxes. Replies are published on the replier's own feed with `reply_to: <feed_id>/<post_id>` and reconstructed into local threads whenever a reader follows both feeds.
- **Local archival (`bbolt`, mode `0600`):** because Pigeonhole replicas expire boxes after roughly two weeks, synced posts and content-addressed attachments are persisted locally in `bbolt` so your archive remains readable offline indefinitely.
- **Inline + `go/protocols/stream` offloading:** small Gemtext posts fit in a single Pigeonhole box; multimedia posts automatically offload their canonical CBOR payload to a dedicated `go/protocols/stream` and store a compact `stream_ref` envelope (`StreamReadCap`, `PayloadSHA256`, `PayloadSize`) on the main feed stream.

## Media Allowlist, Size Caps, and Scrubbing

All limits and scrubbers are enforced in pure Go on both publish and receive:

| Category | MIME Types | Max Size | Metadata Protection |
| --- | --- | --- | --- |
| Text body | Gemtext (`text/gemini`) | 16 KiB | Escaped to 0% JS HTML; unsafe link schemes blocked |
| Avatar | `image/webp`, `image/avif` | 16 KiB | Same image scrubber below |
| Images | `image/webp`, `image/avif` | 64 KiB | WebP strips `EXIF`/`XMP `/`ICCP` chunks & `VP8X` flags; AVIF strips trailing `uuid`/`udta` and rejects embedded EXIF/XMP |
| Voice / Podcast | `audio/ogg` (Opus) | 256 KiB | Validates `OpusHead` and wipes `OpusTags` vendor + comments with valid Ogg CRC-32 |
| Tracker music | `audio/x-mod`, `audio/x-xm`, `audio/x-it`, `audio/midi` | 64 KiB | Validates binary magic bytes |

- Max 4 attachments per post; max 512 KiB combined offloaded entry size.
- Timestamps are rounded down to 1-hour UTC buckets (`CoarseUTC`) to reduce timing correlation.
- Optional `--trickle-delay` adds a randomized (+/-50%) delay before publishing to smooth traffic bursts on `kpclientd`.
- Optional `--compress` invokes local `cwebp` or `ffmpeg` (if installed in `PATH`) to downscale images (max 640px) or encode mono 12 kbps Opus voice notes with `-map_metadata -1`.

## Quick Start

### 1. Local In-Memory Demo (No Mixnet Required)

```bash
cd go
go run ./cmd/pigeonhole-zine demo --serve
```

Open `http://127.0.0.1:8120/` in any browser (0% JavaScript, strict CSP `script-src 'none'`).

### 2. Live Usage Over `kpclientd`

```bash
# Build
cd go && go build -o pigeonhole-zine ./cmd/pigeonhole-zine

# Create your zine channel (prints your shareable pigeonhole-zine:// ReadCap URI)
./pigeonhole-zine -c /path/to/thinclient.toml init --name "My BBS Zine" --bio "# Notes from the mixnet"

# Publish a post (with optional compression + pure-Go scrubbing)
./pigeonhole-zine -c /path/to/thinclient.toml post \
  --title "Episode 1" \
  --body "# Hello\nVoice dispatch + cover art." \
  --tag podcast --tag bbs \
  --attach photo.jpg --alt "cover" \
  --attach voice.wav --alt "2 min note" \
  --compress

# Follow someone and sync
./pigeonhole-zine follow --alias alice "pigeonhole-zine://..."
./pigeonhole-zine -c /path/to/thinclient.toml sync

# Browse offline or with live sync in the 0% JS BBS Web UI
./pigeonhole-zine -c /path/to/thinclient.toml serve --listen 127.0.0.1:8120
```

## Security Notes

- The local Web UI refuses non-loopback bind addresses (`127.0.0.1`, `::1`, `localhost` only), sets `Content-Security-Policy: default-src 'self'; style-src 'unsafe-inline'; script-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'`, `X-Content-Type-Options: nosniff`, and requires a per-process random CSRF token on every `POST` action.
- Do not share your local `zine.db` file: it contains your BACAP `WriteCap` private material (created with mode `0600`).
