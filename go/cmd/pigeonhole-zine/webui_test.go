// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"context"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/katzenpost/katzenpost/pigeonservice/common/phtest"
	"github.com/stretchr/testify/require"

	czine "github.com/katzenpost/pigeonhole_protocols/go/clients/zine"
	"github.com/katzenpost/pigeonhole_protocols/go/protocols/stream"
)

func TestWebUIZeroJSAndMediaServing(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	ph := phtest.NewNetwork()
	fast := &stream.Tuning{Window: 4, Poll: time.Millisecond}
	st, err := czine.OpenStore(filepath.Join(t.TempDir(), "ui.db"))
	require.NoError(t, err)
	defer st.Close()

	client := czine.NewClient(ph, st, czine.Options{StreamTuning: fast})
	_, _, err = client.InitIdentity(ctx, "BBS Admin", "# Bio", "", nil)
	require.NoError(t, err)

	sp, err := client.PublishPost(ctx, czine.PostInput{
		Title:       "First Dispatch",
		BodyGemtext: "# Hello\n=> javascript:alert(1) bad\n* Bullet",
		Tags:        []string{"bbs"},
		Attachments: []czine.AttachmentInput{
			{Filename: "art.webp", AltText: "pixel", Data: demoSampleWebP()},
		},
	})
	require.NoError(t, err)

	ws, err := newWebServer(client, st, true)
	require.NoError(t, err)
	handler := ws.routes()

	// GET / renders 0% JS HTML with strict CSP and escaped content.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	handler.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.Contains(t, rec.Header().Get("Content-Security-Policy"), "script-src 'none'")
	require.Equal(t, "nosniff", rec.Header().Get("X-Content-Type-Options"))
	body := rec.Body.String()
	require.Contains(t, body, "First Dispatch")
	require.Contains(t, body, "[blocked link scheme]")
	require.NotContains(t, body, "<script")

	// GET /media/<sha256> serves scrubbed WebP with image/webp.
	attHex := hex.EncodeToString(sp.Post.Attachments[0].SHA256[:])
	recM := httptest.NewRecorder()
	reqM := httptest.NewRequest(http.MethodGet, "/media/"+attHex, nil)
	handler.ServeHTTP(recM, reqM)
	require.Equal(t, http.StatusOK, recM.Code)
	require.Equal(t, "image/webp", recM.Header().Get("Content-Type"))
	require.NotContains(t, recM.Body.String(), "DEMO-EXIF-SCRUBBED")

	// POST /sync without valid CSRF must be rejected with 403.
	form := url.Values{"csrf": {"wrong"}}
	recCSRF := httptest.NewRecorder()
	reqCSRF := httptest.NewRequest(http.MethodPost, "/sync", strings.NewReader(form.Encode()))
	reqCSRF.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	handler.ServeHTTP(recCSRF, reqCSRF)
	require.Equal(t, http.StatusForbidden, recCSRF.Code)
}
