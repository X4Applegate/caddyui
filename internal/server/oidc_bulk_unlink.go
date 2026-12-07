// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/X4Applegate/caddyui/internal/models"
)

// Bulk SSO unlink (T-1163, follow-up to issue #158).
//
// After the configured issuer changes (a new tenant, a migrated identity
// provider), every account linked at the old issuer is refused at sign-in
// until an administrator unlinks it. Doing that one account at a time does
// not scale, so the Users page offers two narrow bulk filters:
//
//   - other_issuer: linked accounts whose link issuer differs from the
//     issuer configured now. Refused when no issuer is configured, because
//     every linked account would match and that is an "unlink all".
//   - unverified: accounts linked from an unverified email
//     (sso_link_how = existing_trust).
//
// There is deliberately no "unlink all". The GET shows the count and the
// list; the POST carries the previewed accounts with the link each had, and
// unlinks an account only if it still matches the filter and is still linked
// to that same identity. One Activity Log entry per account unlinked.
// Administrator-only (requireAdmin group) and CSRF-protected like every
// other POST.

const (
	ssoBulkFilterOtherIssuer = "other_issuer"
	ssoBulkFilterUnverified  = "unverified"
)

// ssoBulkMatches reports whether u is selected by filter, given the issuer
// configured now. ok is false for an unknown filter, or for other_issuer
// with no issuer configured.
func ssoBulkMatches(filter, configuredIssuer string, u models.User) (match, ok bool) {
	switch filter {
	case ssoBulkFilterOtherIssuer:
		if configuredIssuer == "" {
			return false, false
		}
		return u.SSOLinked() && u.SSOLinkIssuer != configuredIssuer, true
	case ssoBulkFilterUnverified:
		return u.SSOLinked() && u.SSOLinkFromUnverifiedEmail(), true
	}
	return false, false
}

func (s *Server) ssoBulkSelect(filter string) ([]models.User, string, bool, error) {
	issuer := s.oidcConfig().Issuer
	if _, ok := ssoBulkMatches(filter, issuer, models.User{}); !ok {
		return nil, issuer, false, nil
	}
	users, err := models.ListUsers(s.DB)
	if err != nil {
		return nil, issuer, true, err
	}
	var out []models.User
	for _, u := range users {
		if m, _ := ssoBulkMatches(filter, issuer, u); m {
			out = append(out, u)
		}
	}
	return out, issuer, true, nil
}

// getSSOBulkUnlink shows which accounts the filter selects, with a confirm
// button. Nothing changes on GET.
func (s *Server) getSSOBulkUnlink(w http.ResponseWriter, r *http.Request) {
	filter := r.URL.Query().Get("filter")
	users, issuer, ok, err := s.ssoBulkSelect(filter)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if !ok {
		http.Error(w, "unknown filter, or no issuer is configured", http.StatusBadRequest)
		return
	}
	s.render(w, r, "users_sso_bulk_unlink.html", map[string]any{
		"User":             s.currentUser(r),
		"Section":          "users",
		"Filter":           filter,
		"ConfiguredIssuer": issuer,
		"Matches":          users,
	})
}

// postSSOBulkUnlink unlinks the previewed accounts that still match.
// Form: filter, and one "link" value per previewed account, "<id>:<key>".
func (s *Server) postSSOBulkUnlink(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad form", http.StatusBadRequest)
		return
	}
	filter := r.PostForm.Get("filter")
	issuer := s.oidcConfig().Issuer
	if _, ok := ssoBulkMatches(filter, issuer, models.User{}); !ok {
		http.Error(w, "unknown filter, or no issuer is configured", http.StatusBadRequest)
		return
	}
	actor := s.currentUserEmail(r)
	done := 0
	seen := map[int64]bool{}
	for _, v := range r.PostForm["link"] {
		id, key, found := cutLink(v)
		if !found || seen[id] {
			continue
		}
		seen[id] = true
		u, err := models.GetUserByID(s.DB, id)
		if err != nil || u.SSOLinkKey != key {
			continue
		}
		if m, _ := ssoBulkMatches(filter, issuer, *u); !m {
			continue
		}
		changed, err := models.UnlinkUserSSOIfLinkedTo(s.DB, u.ID, key)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		if !changed {
			continue
		}
		done++
		_ = models.LogActivity(s.DB, 0, actor, "user_sso_unlink", u.Email,
			fmt.Sprintf("bulk unlink (%s): was linked to subject %q at %q", filter, u.SSOLinkSubject, u.SSOLinkIssuer), true)
	}
	http.Redirect(w, r, "/users?sso_bulk_unlinked="+strconv.Itoa(done), http.StatusSeeOther)
}

func cutLink(v string) (int64, string, bool) {
	for i := 0; i < len(v); i++ {
		if v[i] == ':' {
			id, err := strconv.ParseInt(v[:i], 10, 64)
			if err != nil || i+1 >= len(v) {
				return 0, "", false
			}
			return id, v[i+1:], true
		}
	}
	return 0, "", false
}
