// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Issue #294: the notification webhook can speak Discord's and Slack's
// incoming-webhook formats as well as CaddyUI's own JSON. Every notification
// is built as one notifyEvent and rendered by one formatter, so certificate,
// upstream, proxy-host and test notifications all follow the chosen format.

const (
	webhookFormatAuto    = "auto"
	webhookFormatGeneric = "generic"
	webhookFormatDiscord = "discord"
	webhookFormatSlack   = "slack"
)

// Discord embed limits (https://discord.com/developers/docs/resources/message#embed-object-embed-limits).
const (
	discordTitleMax       = 256
	discordDescriptionMax = 4096
	// slackTextMax keeps the text well under Slack's 40k hard cap; Slack
	// itself recommends 4,000 characters for a readable message.
	slackTextMax = 4000
	// webhookErrorBodyMax bounds how much of a failed response is shown to
	// the admin on the test button and written to the log.
	webhookErrorBodyMax = 300
)

type notifySeverity int

const (
	severityInfo notifySeverity = iota
	severitySuccess
	severityWarning
	severityCritical
)

// Embed colours. 15158332 (#E74C3C) is the red the issue suggested.
func (s notifySeverity) discordColor() int {
	switch s {
	case severityCritical:
		return 0xE74C3C
	case severityWarning:
		return 0xF39C12
	case severitySuccess:
		return 0x2ECC71
	default:
		return 0x3498DB
	}
}

func (s notifySeverity) slackEmoji() string {
	switch s {
	case severityCritical:
		return ":red_circle:"
	case severityWarning:
		return ":warning:"
	case severitySuccess:
		return ":white_check_mark:"
	default:
		return ":information_source:"
	}
}

// notifyEvent is one notification, independent of the channel it goes to.
//
// Event and Message plus Fields are exactly what the generic webhook has
// always POSTed, so genericJSON stays byte-identical for existing installs.
// Title, Severity and Time are only used by the chat formats.
type notifyEvent struct {
	Event    string
	Title    string
	Message  string
	Severity notifySeverity
	Time     time.Time
	Fields   map[string]any
}

// genericJSON is CaddyUI's own payload: {"event", "message", ...Fields}.
// encoding/json sorts map keys, which is what the old map literals produced.
func (e notifyEvent) genericJSON() []byte {
	m := make(map[string]any, len(e.Fields)+2)
	for k, v := range e.Fields {
		m[k] = v
	}
	m["event"] = e.Event
	m["message"] = e.Message
	b, _ := json.Marshal(m)
	return b
}

func (e notifyEvent) displayTitle() string {
	t := strings.TrimSpace(e.Title)
	if t == "" {
		t = "Alert"
	}
	return "CaddyUI · " + t
}

func (e notifyEvent) timestamp() string {
	t := e.Time
	if t.IsZero() {
		t = time.Now()
	}
	return t.UTC().Format(time.RFC3339)
}

// normalizeWebhookFormat clamps a stored or posted value to a known format.
// Anything unknown (including "") means Auto.
func normalizeWebhookFormat(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case webhookFormatGeneric:
		return webhookFormatGeneric
	case webhookFormatDiscord:
		return webhookFormatDiscord
	case webhookFormatSlack:
		return webhookFormatSlack
	default:
		return webhookFormatAuto
	}
}

// detectWebhookFormat is what Auto picks for a URL. Only https URLs on the
// real Discord / Slack webhook hosts and paths are recognised; everything
// else stays on the generic JSON so existing receivers see no change.
func detectWebhookFormat(rawURL string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return webhookFormatGeneric
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	path := u.EscapedPath()
	switch host {
	case "discord.com", "discordapp.com", "ptb.discord.com", "canary.discord.com":
		if !isDiscordWebhookPath(path) {
			return webhookFormatGeneric
		}
		// Discord also offers a Slack-compatible endpoint at …/slack.
		if strings.HasSuffix(strings.TrimSuffix(path, "/"), "/slack") {
			return webhookFormatSlack
		}
		return webhookFormatDiscord
	case "hooks.slack.com":
		// Incoming webhooks live under /services/. Workflow triggers
		// (/triggers/, /workflows/) take their own variables, not {text}.
		if strings.HasPrefix(path, "/services/") {
			return webhookFormatSlack
		}
	}
	return webhookFormatGeneric
}

// isDiscordWebhookPath matches /api/webhooks/… and the versioned
// /api/v10/webhooks/… form.
func isDiscordWebhookPath(path string) bool {
	if strings.HasPrefix(path, "/api/webhooks/") {
		return true
	}
	rest, ok := strings.CutPrefix(path, "/api/v")
	if !ok {
		return false
	}
	ver, tail, ok := strings.Cut(rest, "/")
	if !ok || ver == "" || strings.Trim(ver, "0123456789") != "" {
		return false
	}
	return strings.HasPrefix(tail, "webhooks/")
}

// resolveWebhookFormat turns the setting into the concrete format for a URL.
func resolveWebhookFormat(setting, rawURL string) string {
	if f := normalizeWebhookFormat(setting); f != webhookFormatAuto {
		return f
	}
	return detectWebhookFormat(rawURL)
}

// buildWebhookBody renders ev for a concrete (already resolved) format.
func buildWebhookBody(format string, ev notifyEvent) []byte {
	switch format {
	case webhookFormatDiscord:
		return discordPayload(ev)
	case webhookFormatSlack:
		return slackPayload(ev)
	default:
		return ev.genericJSON()
	}
}

type discordEmbed struct {
	Title       string            `json:"title,omitempty"`
	Description string            `json:"description,omitempty"`
	Color       int               `json:"color"`
	Timestamp   string            `json:"timestamp,omitempty"`
	Footer      *discordEmbedFoot `json:"footer,omitempty"`
}

type discordEmbedFoot struct {
	Text string `json:"text"`
}

type discordMessage struct {
	Content string         `json:"content,omitempty"`
	Embeds  []discordEmbed `json:"embeds,omitempty"`
	// An empty parse list stops anything in the text (an issuer name read
	// from a remote certificate, say) from pinging @everyone or a role.
	AllowedMentions struct {
		Parse []string `json:"parse"`
	} `json:"allowed_mentions"`
}

func discordPayload(ev notifyEvent) []byte {
	msg := discordMessage{}
	msg.AllowedMentions.Parse = []string{}
	title := truncateRunes(ev.displayTitle(), discordTitleMax)
	desc := truncateRunes(escapeDiscordMarkdown(strings.TrimSpace(ev.Message)), discordDescriptionMax)
	embed := discordEmbed{
		Title:       title,
		Description: desc,
		Color:       ev.Severity.discordColor(),
		Timestamp:   ev.timestamp(),
	}
	if ev.Event != "" {
		embed.Footer = &discordEmbedFoot{Text: truncateRunes(ev.Event, 2048)}
	}
	msg.Embeds = []discordEmbed{embed}
	// Discord rejects a message with neither content nor a non-empty embed.
	// The title is never empty today, but keep a plain-text fallback so a
	// future event without one still arrives.
	if embed.Title == "" && embed.Description == "" {
		msg.Embeds = nil
		msg.Content = "CaddyUI notification"
	}
	b, _ := json.Marshal(msg)
	return b
}

func slackPayload(ev notifyEvent) []byte {
	text := ev.Severity.slackEmoji() + " *" + escapeSlackText(ev.displayTitle()) + "*"
	if m := strings.TrimSpace(ev.Message); m != "" {
		text += "\n" + escapeSlackText(m)
	}
	b, _ := json.Marshal(map[string]string{"text": truncateRunes(text, slackTextMax)})
	return b
}

// escapeSlackText applies Slack's three required escapes, which also stops
// <!channel>-style mentions and <url|label> links coming from event text.
func escapeSlackText(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

// escapeDiscordMarkdown neutralises markdown in event text, so a crafted
// value can't render as a masked link, a heading or a spoiler.
func escapeDiscordMarkdown(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\', '*', '_', '~', '`', '|', '[', ']', '(', ')', '<', '>', '#', '@':
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// truncateRunes cuts s to at most max characters, ending with "…" when cut.
func truncateRunes(s string, max int) string {
	if max <= 0 {
		return ""
	}
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max-1]) + "…"
}

// webhookHTTPClient bounds every delivery, so a hung receiver can't pin a
// goroutine (or the test button) forever. Tests may swap it.
var webhookHTTPClient = &http.Client{Timeout: 15 * time.Second}

// webhookDelivery is the outcome of one POST.
type webhookDelivery struct {
	Format     string // the concrete format that was sent
	StatusCode int    // 0 when the request never got a response
	ErrorBody  string // a short, sanitised excerpt of a non-2xx response
}

func (d webhookDelivery) ok() bool { return d.StatusCode >= 200 && d.StatusCode < 300 }

// deliverWebhook renders ev in the configured format and POSTs it. The
// X-Signature-256 HMAC header is added for the generic format only; Discord
// and Slack don't check it, and the secret belongs to the receiver the admin
// wrote for CaddyUI's own JSON. The returned error never contains the URL.
func deliverWebhook(db *sql.DB, webhookURL string, ev notifyEvent) (webhookDelivery, error) {
	formatSetting, _ := models.GetSetting(db, settingNotifyWebhookFormat)
	d := webhookDelivery{Format: resolveWebhookFormat(formatSetting, webhookURL)}
	payload := buildWebhookBody(d.Format, ev)

	req, err := http.NewRequest(http.MethodPost, webhookURL, bytes.NewReader(payload))
	if err != nil {
		return d, fmt.Errorf("invalid webhook URL")
	}
	req.Header.Set("Content-Type", "application/json")
	if d.Format == webhookFormatGeneric {
		if secret, _ := models.GetSetting(db, settingNotifyWebhookSecret); secret != "" {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write(payload)
			req.Header.Set("X-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
	}
	resp, err := webhookHTTPClient.Do(req)
	if err != nil {
		return d, unwrapURLError(err)
	}
	defer resp.Body.Close()
	d.StatusCode = resp.StatusCode
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if !d.ok() {
		d.ErrorBody = sanitizeWebhookErrorBody(string(raw), webhookURL)
	}
	return d, nil
}

// sanitizeWebhookErrorBody keeps a failed response readable and harmless:
// one line, no control characters, bounded, and with the webhook URL (whose
// path is the token) blanked out should a receiver echo it back.
func sanitizeWebhookErrorBody(body, webhookURL string) string {
	if u, err := url.Parse(strings.TrimSpace(webhookURL)); err == nil {
		if full := strings.TrimSpace(webhookURL); full != "" {
			body = strings.ReplaceAll(body, full, logSafeURL(full))
		}
		// Only a path long enough to hold a token, so a short one like
		// "/a" doesn't blank out unrelated text.
		if p := u.Path; len(p) >= 8 {
			body = strings.ReplaceAll(body, p, "/…")
		}
		if q := u.RawQuery; q != "" {
			body = strings.ReplaceAll(body, q, "…")
		}
	}
	body = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, body)
	return truncateRunes(strings.Join(strings.Fields(body), " "), webhookErrorBodyMax)
}

// sendWebhookEvent is the fire-and-forget delivery used by notifications.
func sendWebhookEvent(db *sql.DB, webhookURL string, ev notifyEvent) {
	d, err := deliverWebhook(db, webhookURL, ev)
	if err != nil {
		log.Printf("sendWebhook: POST %s (%s): %v", logSafeURL(webhookURL), d.Format, err)
		return
	}
	if !d.ok() {
		log.Printf("sendWebhook: %s (%s) returned %d: %s", logSafeURL(webhookURL), d.Format, d.StatusCode, d.ErrorBody)
	}
}

// --- Event constructors: one per notification type. The Event, Message and
// Fields values are exactly what each call site used to marshal by hand.

func upstreamNotifyEvent(event, addr, serverName string, at time.Time) notifyEvent {
	ev := notifyEvent{
		Event:    "upstream_" + event,
		Message:  fmt.Sprintf("%s upstream %s on server %s", event, addr, serverName),
		Time:     at,
		Fields:   map[string]any{"server": serverName, "upstream": addr},
		Title:    "Upstream recovered",
		Severity: severitySuccess,
	}
	if event == "down" {
		ev.Title, ev.Severity = "Upstream down", severityCritical
	}
	return ev
}

// certSeverity escalates to critical in the last three days.
func certSeverity(daysLeft int) notifySeverity {
	if daysLeft <= 3 {
		return severityCritical
	}
	return severityWarning
}

func certExpiringNotifyEvent(domain string, daysLeft int, at time.Time) notifyEvent {
	return notifyEvent{
		Event:    "cert_expiring",
		Title:    "Certificate expiring",
		Message:  fmt.Sprintf("Certificate %s expires in %d days", domain, daysLeft),
		Severity: certSeverity(daysLeft),
		Time:     at,
		Fields:   map[string]any{"domain": domain, "days_left": daysLeft},
	}
}

func liveCertExpiringNotifyEvent(domain string, daysLeft int, issuer string, at time.Time) notifyEvent {
	return notifyEvent{
		Event:    "proxy_cert_expiring",
		Title:    "Live certificate expiring",
		Message:  fmt.Sprintf("Live cert for %s expires in %d days (issuer: %s)", domain, daysLeft, issuer),
		Severity: certSeverity(daysLeft),
		Time:     at,
		Fields:   map[string]any{"domain": domain, "days_left": daysLeft, "issuer": issuer},
	}
}

// proxyHostNotifyEvent covers created / updated / deleted.
func proxyHostNotifyEvent(action, domains string, at time.Time) notifyEvent {
	return notifyEvent{
		Event:    "proxy_host_" + action,
		Title:    "Proxy host " + action,
		Message:  "Proxy host " + action + ": " + domains,
		Severity: severityInfo,
		Time:     at,
		Fields:   map[string]any{"domains": domains},
	}
}

// testNotifyEvent is what Settings → Send test webhook sends. Its generic
// JSON keeps the old {"event":"test","message":…,"timestamp":…} shape.
func testNotifyEvent(at time.Time) notifyEvent {
	return notifyEvent{
		Event:    "test",
		Title:    "Webhook test",
		Message:  "CaddyUI webhook test",
		Severity: severityInfo,
		Time:     at,
		Fields:   map[string]any{"timestamp": at.UTC().Format(time.RFC3339)},
	}
}
