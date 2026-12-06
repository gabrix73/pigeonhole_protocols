// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"html/template"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/katzenpost/hpqc/bacap"

	czine "github.com/katzenpost/pigeonhole_protocols/go/clients/zine"
	pzine "github.com/katzenpost/pigeonhole_protocols/go/protocols/zine"
)

type webServer struct {
	client    *czine.Client
	store     *czine.Store
	csrfToken string
	demoMode  bool
	tmpl      *template.Template
}

type viewAttachment struct {
	Filename string
	MIME     string
	AltText  string
	SizeKB   string
	URL      string
	IsImage  bool
	IsAudio  bool
}

type viewPost struct {
	FeedID      string
	FeedShort   string
	Author      string
	PostID      string
	PostShort   string
	CreatedUTC  string
	Title       string
	BodyHTML    template.HTML
	ReplyTo     string
	Tags        []string
	Attachments []viewAttachment
	Replies     []viewPost
}

type viewPage struct {
	DemoMode    bool
	CSRFToken   string
	Flash       string
	ErrorMsg    string
	HasIdentity bool
	SelfName    string
	SelfFeedID  string
	SelfURI     string
	FilterFeed  string
	FilterTag   string
	ReplyTarget string
	Follows     []czine.FollowRecord
	Posts       []viewPost
}

func newWebServer(client *czine.Client, store *czine.Store, demoMode bool) (*webServer, error) {
	var raw [24]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return nil, err
	}
	t, err := template.New("bbs").Parse(bbsHTMLTemplate)
	if err != nil {
		return nil, err
	}
	return &webServer{
		client:    client,
		store:     store,
		csrfToken: hex.EncodeToString(raw[:]),
		demoMode:  demoMode,
		tmpl:      t,
	}, nil
}

func (s *webServer) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.handleIndex)
	mux.HandleFunc("/media/", s.handleMedia)
	mux.HandleFunc("/post", s.handlePost)
	mux.HandleFunc("/follow", s.handleFollow)
	mux.HandleFunc("/sync", s.handleSync)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'unsafe-inline'; script-src 'none'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		mux.ServeHTTP(w, r)
	})
}

func (s *webServer) handleIndex(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	q := r.URL.Query()
	filterFeed := strings.TrimSpace(q.Get("feed"))
	filterTag := strings.TrimSpace(q.Get("tag"))
	replyTarget := strings.TrimSpace(q.Get("reply_to"))

	page := viewPage{
		DemoMode:    s.demoMode,
		CSRFToken:   s.csrfToken,
		Flash:       strings.TrimSpace(q.Get("msg")),
		ErrorMsg:    strings.TrimSpace(q.Get("err")),
		FilterFeed:  filterFeed,
		FilterTag:   filterTag,
		ReplyTarget: replyTarget,
	}

	if id, err := s.store.LoadIdentity(); err == nil {
		page.HasIdentity = true
		page.SelfName = id.Profile.DisplayName
		page.SelfFeedID = id.FeedID
		if rc, err := bacap.ReadCapFromBytes(id.ReadCap); err == nil {
			if uri, err := pzine.FormatReadCapURI(rc); err == nil {
				page.SelfURI = uri
			}
		}
	}

	follows, err := s.store.ListFollows()
	if err == nil {
		page.Follows = follows
	}

	rawPosts, err := s.store.ListPosts(filterFeed, filterTag, 100)
	if err != nil {
		http.Error(w, "store read error", http.StatusInternalServerError)
		return
	}

	for _, sp := range rawPosts {
		// Replies are rendered nested under their parent when browsing the main timeline.
		if filterFeed == "" && filterTag == "" && sp.Post.ReplyTo != "" {
			continue
		}
		vp := s.toViewPost(sp)
		if replies, err := s.store.Replies(sp.FeedID, sp.Post.PostID); err == nil {
			for _, rep := range replies {
				vp.Replies = append(vp.Replies, s.toViewPost(rep))
			}
		}
		page.Posts = append(page.Posts, vp)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_ = s.tmpl.Execute(w, page)
}

func (s *webServer) toViewPost(sp czine.StoredPost) viewPost {
	author := sp.AuthorName
	if author == "" {
		author = shortID(sp.FeedID)
	}
	vp := viewPost{
		FeedID:     sp.FeedID,
		FeedShort:  shortID(sp.FeedID),
		Author:     author,
		PostID:     sp.Post.PostID,
		PostShort:  shortID(sp.Post.PostID),
		CreatedUTC: time.Unix(sp.Post.CreatedAt, 0).UTC().Format("2006-01-02 15:00 UTC"),
		Title:      sp.Post.Title,
		BodyHTML:   template.HTML(pzine.RenderGemtextHTML(sp.Post.BodyGemtext)),
		ReplyTo:    sp.Post.ReplyTo,
		Tags:       sp.Post.Tags,
	}
	for _, a := range sp.Post.Attachments {
		h := hex.EncodeToString(a.SHA256[:])
		va := viewAttachment{
			Filename: a.Filename,
			MIME:     a.MIME,
			AltText:  a.AltText,
			SizeKB:   fmt.Sprintf("%.1f KB", float64(a.Size)/1024.0),
			URL:      "/media/" + h,
			IsImage:  a.MIME == pzine.MIMEWebP || a.MIME == pzine.MIMEAVIF,
			IsAudio:  a.MIME == pzine.MIMEOggOpus,
		}
		vp.Attachments = append(vp.Attachments, va)
	}
	return vp
}

func (s *webServer) handleMedia(w http.ResponseWriter, r *http.Request) {
	shaHex := strings.TrimPrefix(r.URL.Path, "/media/")
	if len(shaHex) != 64 {
		http.NotFound(w, r)
		return
	}
	if _, err := hex.DecodeString(shaHex); err != nil {
		http.NotFound(w, r)
		return
	}
	att, err := s.store.GetAttachment(shaHex)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", att.MIME)
	if att.MIME != pzine.MIMEWebP && att.MIME != pzine.MIMEAVIF && att.MIME != pzine.MIMEOggOpus {
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, pzine.SanitizeFilename(att.Filename)))
	}
	w.Header().Set("Cache-Control", "private, max-age=3600")
	_, _ = w.Write(att.Data)
}

func (s *webServer) handlePost(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, pzine.MaxEntryBytes+64*1024)
	if err := r.ParseMultipartForm(pzine.MaxEntryBytes); err != nil {
		http.Redirect(w, r, "/?err=Upload+too+large+or+invalid+form", http.StatusSeeOther)
		return
	}
	if r.FormValue("csrf") != s.csrfToken {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	if s.client == nil {
		http.Redirect(w, r, "/?err=Offline+mode+has+no+kpclientd+transport", http.StatusSeeOther)
		return
	}

	var atts []czine.AttachmentInput
	if file, hdr, err := r.FormFile("attachment"); err == nil {
		defer file.Close()
		data, readErr := io.ReadAll(io.LimitReader(file, pzine.MaxAudioBytes+1))
		if readErr != nil {
			http.Redirect(w, r, "/?err=Failed+reading+attachment", http.StatusSeeOther)
			return
		}
		if len(data) > 0 {
			atts = append(atts, czine.AttachmentInput{
				Filename: hdr.Filename,
				AltText:  strings.TrimSpace(r.FormValue("alt_text")),
				Data:     data,
			})
		}
	}

	var tags []string
	for _, part := range strings.Split(r.FormValue("tags"), ",") {
		if t := strings.TrimSpace(part); t != "" {
			tags = append(tags, t)
		}
	}

	_, err := s.client.PublishPost(r.Context(), czine.PostInput{
		Title:       r.FormValue("title"),
		BodyGemtext: r.FormValue("body"),
		ReplyTo:     r.FormValue("reply_to"),
		Tags:        tags,
		Attachments: atts,
	})
	if err != nil {
		http.Redirect(w, r, "/?err="+urlQueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/?msg=Post+published+to+Pigeonhole", http.StatusSeeOther)
}

func (s *webServer) handleFollow(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Redirect(w, r, "/?err=Invalid+form", http.StatusSeeOther)
		return
	}
	if r.FormValue("csrf") != s.csrfToken {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	c := s.client
	if c == nil {
		c = czine.NewClient(nil, s.store, czine.Options{})
	}
	if _, err := c.Follow(r.FormValue("alias"), r.FormValue("uri")); err != nil {
		http.Redirect(w, r, "/?err="+urlQueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/?msg=Subscribed+to+zine+feed", http.StatusSeeOther)
}

func (s *webServer) handleSync(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if err := r.ParseForm(); err != nil || r.FormValue("csrf") != s.csrfToken {
		http.Error(w, "invalid csrf token", http.StatusForbidden)
		return
	}
	if s.client == nil {
		http.Redirect(w, r, "/?err=Offline+mode+cannot+sync+without+kpclientd", http.StatusSeeOther)
		return
	}
	res, err := s.client.Sync(r.Context())
	if err != nil {
		http.Redirect(w, r, "/?err="+urlQueryEscape(err.Error()), http.StatusSeeOther)
		return
	}
	msg := fmt.Sprintf("Synced+%d+feeds,+%d+new+posts", res.FeedsChecked, res.NewPosts)
	http.Redirect(w, r, "/?msg="+msg, http.StatusSeeOther)
}

func urlQueryEscape(s string) string {
	r := strings.NewReplacer(" ", "+", "\n", " ", "&", "%26", "?", "%3F", "#", "%23")
	return r.Replace(s)
}

func shortID(id string) string {
	if len(id) > 10 {
		return id[:10]
	}
	return id
}

const bbsHTMLTemplate = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>pigeonhole-zine // Mixnet BBS</title>
<style>
:root { --bg:#101418; --panel:#171d24; --border:#2a3542; --fg:#dce6f0; --muted:#8ea0b5; --accent:#68d391; --link:#7cc4fa; --warn:#f6ad55; --err:#fc8181; }
* { box-sizing:border-box; }
body { margin:0; padding:1rem; background:var(--bg); color:var(--fg); font:15px/1.6 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.wrap { max-width:960px; margin:0 auto; display:grid; grid-template-columns:260px 1fr; gap:1rem; }
@media (max-width:760px) { .wrap { grid-template-columns:1fr; } }
.box { background:var(--panel); border:1px solid var(--border); padding:0.9rem; margin-bottom:1rem; }
h1,h2,h3,h4 { margin:0.2rem 0 0.6rem; color:var(--accent); font-weight:600; }
h1 { font-size:1.15rem; border-bottom:1px dashed var(--border); padding-bottom:0.4rem; }
a { color:var(--link); text-decoration:none; }
a:hover { text-decoration:underline; }
.meta { color:var(--muted); font-size:0.84rem; margin-bottom:0.5rem; }
.tag { display:inline-block; padding:0.05rem 0.45rem; border:1px solid var(--border); color:var(--accent); font-size:0.8rem; margin-right:0.35rem; }
.flash { border-left:3px solid var(--accent); padding:0.5rem 0.8rem; background:#14241c; margin-bottom:0.8rem; }
.err { border-left:3px solid var(--err); padding:0.5rem 0.8rem; background:#2a1618; color:var(--err); margin-bottom:0.8rem; }
.uri { word-break:break-all; font-size:0.76rem; background:#0c1014; padding:0.45rem; border:1px solid var(--border); color:var(--muted); }
input[type=text], textarea, input[type=file] { width:100%; background:#0c1014; color:var(--fg); border:1px solid var(--border); padding:0.45rem; font:inherit; margin:0.25rem 0 0.5rem; }
button { background:#1f2d27; color:var(--accent); border:1px solid var(--accent); padding:0.4rem 0.8rem; font:inherit; cursor:pointer; }
button:hover { background:#273b32; }
.att { margin:0.7rem 0; padding:0.6rem; border:1px dashed var(--border); background:#0c1014; }
.att img { max-width:100%; height:auto; display:block; margin-bottom:0.3rem; }
.att audio { width:100%; margin-bottom:0.3rem; }
blockquote { margin:0.4rem 0; padding-left:0.7rem; border-left:2px solid var(--muted); color:var(--muted); }
pre { background:#0c1014; padding:0.6rem; overflow-x:auto; border:1px solid var(--border); }
.reply { margin-left:1.2rem; border-left:2px solid var(--accent); padding-left:0.8rem; margin-top:0.7rem; }
</style>
</head>
<body>
<div class="wrap">
  <aside>
    <div class="box">
      <h1>pigeonhole-zine</h1>
      <div class="meta">0% JS // Gemtext + AVIF/WebP + Opus + Tracker{{if .DemoMode}} // DEMO{{end}}</div>
      {{if .HasIdentity}}
        <div><strong>{{.SelfName}}</strong> <span class="meta">[{{.SelfFeedID}}]</span></div>
        <div class="meta">Share ReadCap URI:</div>
        <div class="uri">{{.SelfURI}}</div>
      {{else}}
        <div class="meta">No local identity yet. Run <code>pigeonhole-zine init</code>.</div>
      {{end}}
      <form method="post" action="/sync" style="margin-top:0.7rem;">
        <input type="hidden" name="csrf" value="{{.CSRFToken}}">
        <button type="submit">Sync Feeds</button>
        <a href="/" style="margin-left:0.6rem;">All Posts</a>
      </form>
    </div>

    <div class="box">
      <h2>Subscriptions ({{len .Follows}})</h2>
      {{if .Follows}}
        {{range .Follows}}
          <div style="margin-bottom:0.4rem;">
            <a href="/?feed={{.FeedID}}">{{if .Profile}}{{.Profile.DisplayName}}{{else if .Alias}}{{.Alias}}{{else}}{{.FeedID}}{{end}}</a>
            <div class="meta">seq={{.NextSeq}}</div>
          </div>
        {{end}}
      {{else}}
        <div class="meta">No feeds followed yet.</div>
      {{end}}
      <form method="post" action="/follow" style="margin-top:0.7rem;">
        <input type="hidden" name="csrf" value="{{.CSRFToken}}">
        <input type="text" name="alias" placeholder="Alias (optional)">
        <input type="text" name="uri" placeholder="pigeonhole-zine://..." required>
        <button type="submit">Follow ReadCap</button>
      </form>
    </div>
  </aside>

  <main>
    {{if .Flash}}<div class="flash">{{.Flash}}</div>{{end}}
    {{if .ErrorMsg}}<div class="err">{{.ErrorMsg}}</div>{{end}}

    {{if .HasIdentity}}
    <div class="box" id="compose">
      <h2>Publish to your Zine</h2>
      <form method="post" action="/post" enctype="multipart/form-data">
        <input type="hidden" name="csrf" value="{{.CSRFToken}}">
        <input type="text" name="title" placeholder="Title (optional)">
        <textarea name="body" rows="4" placeholder="Gemtext body (# heading, => url label, * bullet, > quote)..."></textarea>
        <input type="text" name="tags" placeholder="Tags comma-separated (e.g. bbs, podcast, chiptune)">
        <input type="text" name="reply_to" value="{{.ReplyTarget}}" placeholder="Reply to <feed_id>/<post_id> (optional)">
        <div class="meta">Attachment (WebP/AVIF &le;64KB, Ogg Opus &le;256KB, MOD/XM/IT/MID &le;64KB; metadata auto-scrubbed):</div>
        <input type="file" name="attachment">
        <input type="text" name="alt_text" placeholder="Attachment alt text / description (optional)">
        <button type="submit">Publish Post</button>
      </form>
    </div>
    {{end}}

    {{if or .FilterFeed .FilterTag}}
      <div class="box meta">
        Filter active: {{if .FilterFeed}}feed={{.FilterFeed}} {{end}}{{if .FilterTag}}tag=#{{.FilterTag}} {{end}}
        (<a href="/">clear</a>)
      </div>
    {{end}}

    {{if .Posts}}
      {{range .Posts}}
        <article class="box" id="post-{{.PostID}}">
          {{if .Title}}<h2>{{.Title}}</h2>{{end}}
          <div class="meta">
            <strong><a href="/?feed={{.FeedID}}">{{.Author}}</a></strong>
            [{{.FeedShort}}/{{.PostShort}}] &middot; {{.CreatedUTC}}
            &middot; <a href="/?reply_to={{.FeedID}}/{{.PostID}}#compose">reply</a>
          </div>
          {{if .ReplyTo}}<div class="meta">In reply to: <code>{{.ReplyTo}}</code></div>{{end}}
          <div class="body">{{.BodyHTML}}</div>
          {{range .Attachments}}
            <div class="att">
              {{if .IsImage}}
                <img src="{{.URL}}" alt="{{.AltText}}">
              {{else if .IsAudio}}
                <audio controls preload="none" src="{{.URL}}"></audio>
              {{end}}
              <div class="meta">
                <a href="{{.URL}}">{{.Filename}}</a> ({{.MIME}}, {{.SizeKB}}){{if .AltText}} &mdash; {{.AltText}}{{end}}
              </div>
            </div>
          {{end}}
          {{if .Tags}}
            <div style="margin-top:0.5rem;">
              {{range .Tags}}<a class="tag" href="/?tag={{.}}">#{{.}}</a>{{end}}
            </div>
          {{end}}
          {{if .Replies}}
            <div style="margin-top:0.8rem;">
              <div class="meta">Replies ({{len .Replies}}):</div>
              {{range .Replies}}
                <div class="reply">
                  <div class="meta"><strong><a href="/?feed={{.FeedID}}">{{.Author}}</a></strong> [{{.PostShort}}] &middot; {{.CreatedUTC}}</div>
                  <div>{{.BodyHTML}}</div>
                </div>
              {{end}}
            </div>
          {{end}}
        </article>
      {{end}}
    {{else}}
      <div class="box meta">No posts cached yet. Publish a post or subscribe to a feed and click Sync.</div>
    {{end}}
  </main>
</div>
</body>
</html>
`
