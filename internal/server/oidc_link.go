// SPDX-License-Identifier: Apache-2.0

package server

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/X4Applegate/caddyui/internal/models"
)

// postUnlinkUserSSO removes an account's link to its identity-provider
// identity (issue #158). Administrator-only: the route sits in the
// requireAdmin group. A non-admin cannot unlink even their own account,
// because unlinking re-opens matching by email, which is the path the link
// closes and which the administrator's verification policy governs.
//
// After unlinking, the account's next SSO sign-in is matched by email under
// the policy in effect and linked to whichever identity that is. This is how
// an administrator lets someone in whose identity really changed (a new app
// registration, a migrated identity provider).
func (s *Server) postUnlinkUserSSO(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil {
		http.Error(w, "invalid user id", http.StatusBadRequest)
		return
	}
	u, err := models.GetUserByID(s.DB, id)
	if err != nil {
		http.Error(w, "user not found", http.StatusNotFound)
		return
	}
	if u.SSOLinked() {
		if err := models.UnlinkUserSSO(s.DB, u.ID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		_ = models.LogActivity(s.DB, 0, s.currentUserEmail(r), "user_sso_unlink", u.Email,
			fmt.Sprintf("was linked to subject %q at %s", u.SSOLinkSubject, u.SSOLinkIssuer), true)
	}
	http.Redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10)+"/edit?sso_unlinked=1", http.StatusSeeOther)
}
