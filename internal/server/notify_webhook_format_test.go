// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #294: notification webhooks in Discord and Slack format.

var gh294Time = time.Date(2026, 12, 15, 18, 0, 0, 0, time.UTC)

func TestWebhookFormatAutoDetection(t *testing.T) {
	cases := []struct {
		url, want string
	}{
		{"https://discord.com/api/webhooks/123/tok", webhookFormatDiscord},
		{"https://discordapp.com/api/webhooks/123/tok", webhookFormatDiscord},
		{"https://ptb.discord.com/api/webhooks/123/tok", webhookFormatDiscord},
		{"https://canary.discord.com/api/webhooks/123/tok", webhookFormatDiscord},
		{"https://DISCORD.com/api/webhooks/123/tok?wait=true", webhookFormatDiscord},
		{"https://discord.com./api/webhooks/123/tok", webhookFormatDiscord},
		{"https://discord.com/api/v10/webhooks/123/tok", webhookFormatDiscord},
		{"https://discord.com/api/webhooks/123/tok/slack", webhookFormatSlack},
		{"https://hooks.slack.com/services/T0/B0/xyz", webhookFormatSlack},
		{"https://HOOKS.SLACK.COM/services/T0/B0/xyz", webhookFormatSlack},
		// Not webhooks, wrong scheme, look-alike hosts and workflow triggers
		// stay on CaddyUI's own JSON.
		{"https://hooks.slack.com/triggers/T0/1/abc", webhookFormatGeneric},
		{"https://hooks.slack.com/workflows/T0/A0/1/abc", webhookFormatGeneric},
		{"http://discord.com/api/webhooks/123/tok", webhookFormatGeneric},
		{"http://hooks.slack.com/services/T0/B0/xyz", webhookFormatGeneric},
		{"https://discord.com/channels/1/2", webhookFormatGeneric},
		{"https://discord.com/api/vX/webhooks/1/2", webhookFormatGeneric},
		{"https://discord.com.evil.test/api/webhooks/1/2", webhookFormatGeneric},
		{"https://evil.test/discord.com/api/webhooks/1/2", webhookFormatGeneric},
		{"https://evil.test/?u=https://discord.com/api/webhooks/1/2", webhookFormatGeneric},
		{"https://notdiscord.com/api/webhooks/1/2", webhookFormatGeneric},
		{"https://slack.com/services/T0/B0/xyz", webhookFormatGeneric},
		{"https://hooks.example.com/notify", webhookFormatGeneric},
		{"http://n8n:5678/webhook/caddyui", webhookFormatGeneric},
		{"", webhookFormatGeneric},
		{"::not a url", webhookFormatGeneric},
	}
	for _, c := range cases {
		if got := detectWebhookFormat(c.url); got != c.want {
			t.Errorf("detect(%q) = %q, want %q", c.url, got, c.want)
		}
		// Auto (stored as "auto" or never set) is detection.
		for _, setting := range []string{"", "auto", "AUTO", "bogus"} {
			if got := resolveWebhookFormat(setting, c.url); got != c.want {
				t.Errorf("resolve(%q, %q) = %q, want %q", setting, c.url, got, c.want)
			}
		}
		// An explicit choice wins over the URL.
		for _, f := range []string{webhookFormatGeneric, webhookFormatDiscord, webhookFormatSlack} {
			if got := resolveWebhookFormat(" "+strings.ToUpper(f)+" ", c.url); got != f {
				t.Errorf("resolve(%q, %q) = %q", f, c.url, got)
			}
		}
	}
}

// Every builder's generic JSON is byte-identical to the map literal its call
// site marshalled before #294, so existing receivers see no change.
func TestWebhookGenericPayloadIsByteIdenticalToTheOldBuilders(t *testing.T) {
	legacy := func(m map[string]any) string {
		b, err := json.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	cases := []struct {
		ev   notifyEvent
		want string
	}{
		{upstreamNotifyEvent("down", "10.0.0.5:8080", "primary", gh294Time), legacy(map[string]any{
			"event": "upstream_down", "message": fmt.Sprintf("%s upstream %s on server %s", "down", "10.0.0.5:8080", "primary"),
			"server": "primary", "upstream": "10.0.0.5:8080"})},
		{upstreamNotifyEvent("recovered", "10.0.0.5:8080", "primary", gh294Time), legacy(map[string]any{
			"event": "upstream_recovered", "message": "recovered upstream 10.0.0.5:8080 on server primary",
			"server": "primary", "upstream": "10.0.0.5:8080"})},
		{certExpiringNotifyEvent("a.example.com", 9, gh294Time), legacy(map[string]any{
			"event": "cert_expiring", "message": fmt.Sprintf("Certificate %s expires in %d days", "a.example.com", 9),
			"domain": "a.example.com", "days_left": 9})},
		{liveCertExpiringNotifyEvent("b.example.com", 2, "R11 <&>", gh294Time), legacy(map[string]any{
			"event": "proxy_cert_expiring", "message": fmt.Sprintf("Live cert for %s expires in %d days (issuer: %s)", "b.example.com", 2, "R11 <&>"),
			"domain": "b.example.com", "days_left": 2, "issuer": "R11 <&>"})},
		{proxyHostNotifyEvent("created", "a.example.com, b.example.com", gh294Time), legacy(map[string]any{
			"event": "proxy_host_created", "message": "Proxy host created: a.example.com, b.example.com", "domains": "a.example.com, b.example.com"})},
		{proxyHostNotifyEvent("updated", "a.example.com", gh294Time), legacy(map[string]any{
			"event": "proxy_host_updated", "message": "Proxy host updated: a.example.com", "domains": "a.example.com"})},
		{proxyHostNotifyEvent("deleted", "a.example.com", gh294Time), legacy(map[string]any{
			"event": "proxy_host_deleted", "message": "Proxy host deleted: a.example.com", "domains": "a.example.com"})},
		{testNotifyEvent(gh294Time), legacy(map[string]any{
			"event": "test", "message": "CaddyUI webhook test", "timestamp": gh294Time.Format(time.RFC3339)})},
	}
	for _, c := range cases {
		if got := string(buildWebhookBody(webhookFormatGeneric, c.ev)); got != c.want {
			t.Errorf("%s generic:\n got %s\nwant %s", c.ev.Event, got, c.want)
		}
	}
	// Pin one literally too, so a change to the shared encoder is caught.
	const golden = `{"event":"upstream_down","message":"down upstream 10.0.0.5:8080 on server primary","server":"primary","upstream":"10.0.0.5:8080"}`
	if got := string(buildWebhookBody(webhookFormatGeneric, cases[0].ev)); got != golden {
		t.Errorf("generic golden:\n got %s\nwant %s", got, golden)
	}
}

func TestWebhookDiscordAndSlackGoldenPayloads(t *testing.T) {
	cases := []struct {
		name           string
		ev             notifyEvent
		discord, slack string
	}{
		{"upstream down", upstreamNotifyEvent("down", "10.0.0.5:8080", "primary", gh294Time),
			`{"embeds":[{"title":"CaddyUI · Upstream down","description":"down upstream 10.0.0.5:8080 on server primary","color":15158332,"timestamp":"2026-12-15T18:00:00Z","footer":{"text":"upstream_down"}}],"allowed_mentions":{"parse":[]}}`,
			`{"text":":red_circle: *CaddyUI · Upstream down*\ndown upstream 10.0.0.5:8080 on server primary"}`},
		{"upstream recovered", upstreamNotifyEvent("recovered", "10.0.0.5:8080", "primary", gh294Time),
			`{"embeds":[{"title":"CaddyUI · Upstream recovered","description":"recovered upstream 10.0.0.5:8080 on server primary","color":3066993,"timestamp":"2026-12-15T18:00:00Z","footer":{"text":"upstream_recovered"}}],"allowed_mentions":{"parse":[]}}`,
			`{"text":":white_check_mark: *CaddyUI · Upstream recovered*\nrecovered upstream 10.0.0.5:8080 on server primary"}`},
		{"cert expiring", certExpiringNotifyEvent("a.example.com", 9, gh294Time),
			`{"embeds":[{"title":"CaddyUI · Certificate expiring","description":"Certificate a.example.com expires in 9 days","color":15965202,"timestamp":"2026-12-15T18:00:00Z","footer":{"text":"cert_expiring"}}],"allowed_mentions":{"parse":[]}}`,
			`{"text":":warning: *CaddyUI · Certificate expiring*\nCertificate a.example.com expires in 9 days"}`},
		{"live cert, last days, hostile issuer", liveCertExpiringNotifyEvent("b.example.com", 2, "@everyone [x](https://evil.test) <!channel>", gh294Time),
			`{"embeds":[{"title":"CaddyUI · Live certificate expiring","description":"Live cert for b.example.com expires in 2 days \\(issuer: \\@everyone \\[x\\]\\(https://evil.test\\) \\\u003c!channel\\\u003e\\)","color":15158332,"timestamp":"2026-12-15T18:00:00Z","footer":{"text":"proxy_cert_expiring"}}],"allowed_mentions":{"parse":[]}}`,
			`{"text":":red_circle: *CaddyUI · Live certificate expiring*\nLive cert for b.example.com expires in 2 days (issuer: @everyone [x](https://evil.test) \u0026lt;!channel\u0026gt;)"}`},
		{"proxy host", proxyHostNotifyEvent("created", "a.example.com", gh294Time),
			`{"embeds":[{"title":"CaddyUI · Proxy host created","description":"Proxy host created: a.example.com","color":3447003,"timestamp":"2026-12-15T18:00:00Z","footer":{"text":"proxy_host_created"}}],"allowed_mentions":{"parse":[]}}`,
			`{"text":":information_source: *CaddyUI · Proxy host created*\nProxy host created: a.example.com"}`},
		{"test", testNotifyEvent(gh294Time),
			`{"embeds":[{"title":"CaddyUI · Webhook test","description":"CaddyUI webhook test","color":3447003,"timestamp":"2026-12-15T18:00:00Z","footer":{"text":"test"}}],"allowed_mentions":{"parse":[]}}`,
			`{"text":":information_source: *CaddyUI · Webhook test*\nCaddyUI webhook test"}`},
	}
	for _, c := range cases {
		if got := string(buildWebhookBody(webhookFormatDiscord, c.ev)); got != c.discord {
			t.Errorf("%s discord:\n got %s\nwant %s", c.name, got, c.discord)
		}
		if got := string(buildWebhookBody(webhookFormatSlack, c.ev)); got != c.slack {
			t.Errorf("%s slack:\n got %s\nwant %s", c.name, got, c.slack)
		}
	}
}

func TestWebhookDiscordLimitsAndContentFallback(t *testing.T) {
	ev := notifyEvent{Event: "x", Title: strings.Repeat("T", 400), Message: strings.Repeat("é", 5000), Time: gh294Time}
	var msg discordMessage
	if err := json.Unmarshal(buildWebhookBody(webhookFormatDiscord, ev), &msg); err != nil {
		t.Fatal(err)
	}
	if len(msg.Embeds) != 1 || msg.Content != "" {
		t.Fatalf("want one embed, got %+v", msg)
	}
	e := msg.Embeds[0]
	if n := utf8.RuneCountInString(e.Title); n != discordTitleMax || !strings.HasSuffix(e.Title, "…") {
		t.Errorf("title is %d characters", n)
	}
	if n := utf8.RuneCountInString(e.Description); n != discordDescriptionMax || !strings.HasSuffix(e.Description, "…") {
		t.Errorf("description is %d characters", n)
	}

	var s map[string]string
	_ = json.Unmarshal(buildWebhookBody(webhookFormatSlack, ev), &s)
	if n := utf8.RuneCountInString(s["text"]); n != slackTextMax {
		t.Errorf("slack text is %d characters", n)
	}

	// An embed that would be empty is replaced by plain content, which
	// Discord accepts where an empty embed gets a 400.
	empty := discordPayload(notifyEvent{})
	var m discordMessage
	_ = json.Unmarshal(empty, &m)
	if len(m.Embeds) != 1 || m.Embeds[0].Title == "" {
		t.Errorf("an untitled event still gets the default title: %s", empty)
	}
	if got := truncateRunes("abc", 0); got != "" {
		t.Errorf("truncate 0 = %q", got)
	}
}

// rewriteTransport sends every request to target while recording the host
// the caller asked for, so Auto detection can be exercised end to end
// against an httptest server without any real Discord or Slack call.
type rewriteTransport struct {
	target *url.URL
	mu     sync.Mutex
	hosts  []string
}

func (rt *rewriteTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rt.mu.Lock()
	rt.hosts = append(rt.hosts, r.URL.Host)
	rt.mu.Unlock()
	r2 := r.Clone(r.Context())
	r2.URL.Scheme, r2.URL.Host = rt.target.Scheme, rt.target.Host
	r2.Host = rt.target.Host
	return http.DefaultTransport.RoundTrip(r2)
}

type capturedWebhook struct {
	body []byte
	sig  string
	ct   string
}

// webhookSink is a fake receiver that records requests and answers with the
// configured status and body.
func webhookSink(t *testing.T, status int, answer string) (*httptest.Server, func() []capturedWebhook) {
	t.Helper()
	var mu sync.Mutex
	var got []capturedWebhook
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		got = append(got, capturedWebhook{body: b, sig: r.Header.Get("X-Signature-256"), ct: r.Header.Get("Content-Type")})
		mu.Unlock()
		w.WriteHeader(status)
		_, _ = io.WriteString(w, answer)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []capturedWebhook {
		mu.Lock()
		defer mu.Unlock()
		return append([]capturedWebhook(nil), got...)
	}
}

func useWebhookClient(t *testing.T, c *http.Client) {
	t.Helper()
	old := webhookHTTPClient
	webhookHTTPClient = c
	t.Cleanup(func() { webhookHTTPClient = old })
}

func setSettings(t *testing.T, s *Server, kv map[string]string) {
	t.Helper()
	for k, v := range kv {
		if err := models.SetSetting(s.DB, k, v); err != nil {
			t.Fatal(err)
		}
	}
}

func TestWebhookHMACIsSentForGenericOnly(t *testing.T) {
	s, _ := newPreflightTestServer(t)
	srv, got := webhookSink(t, http.StatusNoContent, "")
	const secret = "fixture-hmac-secret"
	ev := certExpiringNotifyEvent("a.example.com", 9, gh294Time)
	for i, f := range []string{webhookFormatGeneric, webhookFormatDiscord, webhookFormatSlack} {
		setSettings(t, s, map[string]string{settingNotifyWebhookSecret: secret, settingNotifyWebhookFormat: f})
		d, err := deliverWebhook(s.DB, srv.URL+"/hook", ev)
		if err != nil || !d.ok() || d.Format != f {
			t.Fatalf("%s: %+v %v", f, d, err)
		}
		c := got()[i]
		if c.ct != "application/json" {
			t.Errorf("%s content type %q", f, c.ct)
		}
		if !bytes.Equal(c.body, buildWebhookBody(f, ev)) {
			t.Errorf("%s body %s", f, c.body)
		}
		if f == webhookFormatGeneric {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write(c.body)
			if want := "sha256=" + hex.EncodeToString(mac.Sum(nil)); c.sig != want {
				t.Errorf("generic signature %q, want %q", c.sig, want)
			}
		} else if c.sig != "" {
			t.Errorf("%s must not carry the HMAC header, got %q", f, c.sig)
		}
	}
	// No secret: no header, even for generic.
	setSettings(t, s, map[string]string{settingNotifyWebhookSecret: "", settingNotifyWebhookFormat: webhookFormatGeneric})
	if _, err := deliverWebhook(s.DB, srv.URL+"/hook", ev); err != nil {
		t.Fatal(err)
	}
	if c := got()[3]; c.sig != "" {
		t.Errorf("unsigned generic got %q", c.sig)
	}
}

// Auto, end to end: a Discord URL gets an embed, a Slack URL gets {text},
// and any other URL gets the old JSON with its signature.
func TestWebhookAutoFormatDelivery(t *testing.T) {
	s, _ := newPreflightTestServer(t)
	srv, got := webhookSink(t, http.StatusOK, "ok")
	target, _ := url.Parse(srv.URL)
	rt := &rewriteTransport{target: target}
	useWebhookClient(t, &http.Client{Transport: rt, Timeout: 5 * time.Second})
	setSettings(t, s, map[string]string{settingNotifyWebhookSecret: "fixture-hmac-secret"})

	ev := upstreamNotifyEvent("down", "10.0.0.5:8080", "primary", gh294Time)
	urls := []string{
		"https://discord.com/api/webhooks/123/fixture-token",
		"https://hooks.slack.com/services/T0/B0/fixture-token",
		"https://hooks.example.com/notify",
	}
	for _, u := range urls {
		if d, err := deliverWebhook(s.DB, u, ev); err != nil || !d.ok() {
			t.Fatalf("%s: %+v %v", u, d, err)
		}
	}
	c := got()
	if len(c) != 3 {
		t.Fatalf("got %d requests", len(c))
	}
	if !bytes.HasPrefix(c[0].body, []byte(`{"embeds":[`)) || c[0].sig != "" {
		t.Errorf("discord: %s sig=%q", c[0].body, c[0].sig)
	}
	if !bytes.HasPrefix(c[1].body, []byte(`{"text":`)) || c[1].sig != "" {
		t.Errorf("slack: %s sig=%q", c[1].body, c[1].sig)
	}
	if !bytes.Equal(c[2].body, ev.genericJSON()) || c[2].sig == "" {
		t.Errorf("generic: %s sig=%q", c[2].body, c[2].sig)
	}
	if strings.Join(rt.hosts, ",") != "discord.com,hooks.slack.com,hooks.example.com" {
		t.Errorf("hosts %v", rt.hosts)
	}
}

// sendNotification (what every alert calls) goes through the formatter too.
func TestSendNotificationUsesTheConfiguredFormat(t *testing.T) {
	s, _ := newPreflightTestServer(t)
	srv, got := webhookSink(t, http.StatusNoContent, "")
	setSettings(t, s, map[string]string{settingNotifyWebhookURL: srv.URL + "/x", settingNotifyWebhookFormat: webhookFormatDiscord, settingNotifyNtfyURL: ""})
	sendNotification(s.DB, proxyHostNotifyEvent("deleted", "a.example.com", gh294Time))
	deadline := time.Now().Add(5 * time.Second)
	for len(got()) == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	c := got()
	if len(c) != 1 || !strings.Contains(string(c[0].body), `"title":"CaddyUI · Proxy host deleted"`) {
		t.Fatalf("got %+v", c)
	}
}

func captureWebhookLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	old, oldFlags := log.Writer(), log.Flags()
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(old); log.SetFlags(oldFlags) })
	return &buf
}

// A failed delivery is logged with the receiver's answer, never the token.
func TestWebhookFailureLogsWithoutTheToken(t *testing.T) {
	s, _ := newPreflightTestServer(t)
	const token = "fixture-webhook-token-XYZ"
	srv, _ := webhookSink(t, http.StatusBadRequest, `{"message": "Invalid Webhook Token", "url": "/api/webhooks/1/`+token+`", "code": 50027}`)
	setSettings(t, s, map[string]string{settingNotifyWebhookFormat: webhookFormatDiscord})
	buf := captureWebhookLog(t)

	sendWebhookEvent(s.DB, srv.URL+"/api/webhooks/1/"+token+"?wait=true", testNotifyEvent(gh294Time))
	out := buf.String()
	if !strings.Contains(out, "returned 400") || !strings.Contains(out, "Invalid Webhook Token") || !strings.Contains(out, "(discord)") {
		t.Errorf("log lacks the failure: %s", out)
	}
	if strings.Contains(out, token) {
		t.Errorf("log leaks the token: %s", out)
	}

	// Transport error: url.Error carries the full URL, it must be dropped.
	buf.Reset()
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL + "/api/webhooks/1/" + token
	dead.Close()
	sendWebhookEvent(s.DB, deadURL, testNotifyEvent(gh294Time))
	if out := buf.String(); !strings.Contains(out, "sendWebhook: POST") || strings.Contains(out, token) {
		t.Errorf("dial-error log: %s", out)
	}
}

func TestSanitizeWebhookErrorBody(t *testing.T) {
	const hook = "https://discord.com/api/webhooks/1/secret-tok?wait=true"
	got := sanitizeWebhookErrorBody("bad\x00 \x1b[31mthing\n\tfor "+hook+" and /api/webhooks/1/secret-tok wait=true "+strings.Repeat("x", 500), hook)
	if strings.Contains(got, "secret-tok") || strings.ContainsAny(got, "\x00\x1b\n\t") {
		t.Errorf("not sanitised: %q", got)
	}
	if n := utf8.RuneCountInString(got); n != webhookErrorBodyMax {
		t.Errorf("length %d", n)
	}
	// A short path is not redacted out of unrelated text.
	if got := sanitizeWebhookErrorBody("see /a for help", "https://example.test/a"); got != "see /a for help" {
		t.Errorf("short path over-redacted: %q", got)
	}
}

func postTestWebhookAs(t *testing.T, e *secEnv, who string) (int, map[string]any) {
	t.Helper()
	rec := e.do(t, who, http.MethodPost, "/settings/test-webhook", url.Values{})
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

// The test button uses the selected format and surfaces the receiver's
// error body instead of reporting "sent" for a 400.
func TestTestWebhookButtonUsesFormatAndSurfacesErrors(t *testing.T) {
	e := newSecEnv(t)
	const token = "fixture-webhook-token-XYZ"
	var mu sync.Mutex
	var bodies []string
	status, answer := http.StatusBadRequest, `{"message": "Cannot send an empty message", "code": 50006}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, string(b))
		st, an := status, answer
		mu.Unlock()
		w.WriteHeader(st)
		_, _ = io.WriteString(w, an)
	}))
	t.Cleanup(srv.Close)
	hook := srv.URL + "/api/webhooks/1/" + token
	if err := models.SetSetting(e.db, settingNotifyWebhookURL, hook); err != nil {
		t.Fatal(err)
	}

	// Generic (Auto on a non-Discord URL): the receiver's 400 is an error now.
	code, out := postTestWebhookAs(t, e, "admin")
	if code != http.StatusOK || out["ok"] != false || out["format"] != "generic" || out["status_code"] != float64(400) {
		t.Fatalf("generic 400 → %d %v", code, out)
	}
	// Generic shows the status line only: the button must not let an admin
	// read an arbitrary internal service's response.
	if msg, _ := out["error"].(string); !strings.Contains(msg, "HTTP 400: Bad Request") || strings.Contains(msg, "Cannot send an empty message") || !strings.Contains(msg, "Generic JSON") {
		t.Errorf("error = %q", msg)
	}

	// Discord: the request is an embed; Discord's error body is shown.
	if err := models.SetSetting(e.db, settingNotifyWebhookFormat, webhookFormatDiscord); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	answer = `{"embeds": ["0"], "message": "Invalid Form Body"}`
	mu.Unlock()
	_, out = postTestWebhookAs(t, e, "admin")
	if msg, _ := out["error"].(string); out["ok"] != false || out["format"] != "discord" || !strings.Contains(msg, "Discord webhook answered HTTP 400") || !strings.Contains(msg, "Invalid Form Body") {
		t.Errorf("discord 400 → %v", out)
	}
	mu.Lock()
	last := bodies[len(bodies)-1]
	mu.Unlock()
	if !strings.HasPrefix(last, `{"embeds":[{"title":"CaddyUI · Webhook test"`) {
		t.Errorf("discord test body %s", last)
	}

	// Success.
	mu.Lock()
	status, answer = http.StatusNoContent, ""
	mu.Unlock()
	_, out = postTestWebhookAs(t, e, "admin")
	if msg, _ := out["message"].(string); out["ok"] != true || out["status_code"] != float64(204) || !strings.Contains(msg, "Sent as Discord (HTTP 204)") {
		t.Errorf("discord 204 → %v", out)
	}

	// Slack: {text}.
	_ = models.SetSetting(e.db, settingNotifyWebhookFormat, webhookFormatSlack)
	mu.Lock()
	status, answer = http.StatusOK, "ok"
	mu.Unlock()
	_, out = postTestWebhookAs(t, e, "admin")
	mu.Lock()
	last = bodies[len(bodies)-1]
	mu.Unlock()
	if out["ok"] != true || out["format"] != "slack" || !strings.HasPrefix(last, `{"text":":information_source: *CaddyUI · Webhook test*`) {
		t.Errorf("slack → %v %s", out, last)
	}

	// A dead receiver: the error is shown without the URL token.
	srv.Close()
	_, out = postTestWebhookAs(t, e, "admin")
	raw, _ := json.Marshal(out)
	if out["ok"] != false || !strings.Contains(string(raw), "webhook POST failed") || strings.Contains(string(raw), token) {
		t.Errorf("dead receiver → %s", raw)
	}

	// Still admin-only.
	if rec := e.do(t, "alice", http.MethodPost, "/settings/test-webhook", url.Values{}); rec.Code == http.StatusOK {
		t.Errorf("user-role account reached the test button: %d", rec.Code)
	}
}

func TestWebhookFormatSettingSavesAndRenders(t *testing.T) {
	e := newSecEnv(t)
	save := func(v string) string {
		t.Helper()
		rec := e.do(t, "admin", http.MethodPost, "/settings", url.Values{"settings_section": {"notifications"}, "webhook_url": {"https://discord.com/api/webhooks/1/fixture-token"}, "webhook_format": {v}})
		if rec.Code != http.StatusSeeOther {
			t.Fatalf("save %q → %d %s", v, rec.Code, rec.Body.String())
		}
		got, _ := models.GetSetting(e.db, settingNotifyWebhookFormat)
		return got
	}
	for in, want := range map[string]string{"slack": "slack", "Discord": "discord", "generic": "generic", "auto": "auto", "": "auto", "telegram": "auto"} {
		if got := save(in); got != want {
			t.Errorf("posted %q stored %q, want %q", in, got, want)
		}
	}

	// Another page's save leaves it alone.
	_ = save("slack")
	if rec := e.do(t, "admin", http.MethodPost, "/settings", url.Values{"settings_section": {"general"}, "site_title": {"x"}}); rec.Code != http.StatusSeeOther {
		t.Fatalf("general save → %d", rec.Code)
	}
	if got, _ := models.GetSetting(e.db, settingNotifyWebhookFormat); got != "slack" {
		t.Errorf("General save changed the format to %q", got)
	}

	body := e.do(t, "admin", http.MethodGet, "/settings/notifications", nil).Body.String()
	for _, want := range []string{`name="webhook_format"`, `<option value="slack" selected>`, html.EscapeString(translations().T("en", "settings.notify.webhook_format.help")), html.EscapeString(translations().T("en", "settings.notify.webhook_secret_generic_only"))} {
		if !strings.Contains(body, want) {
			t.Errorf("settings page lacks %q", want)
		}
	}
	if strings.Contains(body, "data-webhook-format-detected") {
		t.Error("the Auto hint shows for an explicit format")
	}

	_ = save("auto")
	body = e.do(t, "admin", http.MethodGet, "/settings/notifications", nil).Body.String()
	if !strings.Contains(body, `<option value="auto" selected>`) || !strings.Contains(body, `data-webhook-format-detected="discord"`) || !strings.Contains(body, "Auto will send this URL: Discord.") {
		t.Error("Auto hint missing for a Discord URL")
	}
	if strings.Contains(body, ">settings.notify.") {
		t.Error("raw i18n key rendered")
	}

	// A never-saved install renders Auto.
	e2 := newSecEnv(t)
	if body := e2.do(t, "admin", http.MethodGet, "/settings/notifications", nil).Body.String(); !strings.Contains(body, `<option value="auto" selected>`) {
		t.Error("fresh install is not on Auto")
	}
}
