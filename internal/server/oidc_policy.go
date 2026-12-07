// SPDX-License-Identifier: Apache-2.0

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// Issue #158: a configurable email-verification policy for SSO.
//
// CaddyUI matches an SSO identity to an account by email, so the email in
// the ID token has to be one the person signing in really owns. By default
// that is established exactly as every earlier release did: the token must
// carry email_verified as the JSON boolean true. Some providers never send
// email_verified (Microsoft Entra ID, for one), so an administrator may name
// a different signal for a provider they trust. The choice is explicit, is
// never made by default, and is written to the Activity Log.
//
// Independently of the policy, the first successful sign-in links the account
// to the provider's stable identity (issuer + subject), and from then on the
// account signs in only as that identity: see resolveOIDCAccount.
const (
	// oidcPolicyStrict requires email_verified to be the JSON boolean true.
	// The default, and what an empty or unrecognised setting means.
	oidcPolicyStrict = "strict"
	// oidcPolicyClaim treats one administrator-named claim, with one
	// required value, as proof that the email is verified. It replaces
	// email_verified for every sign-in and for auto-create.
	oidcPolicyClaim = "claim"
	// oidcPolicyExisting trusts the provider's email to match an account
	// that already exists and is not yet linked, without email_verified.
	// That first sign-in links the account to the token's subject. Creating
	// an account still requires email_verified=true.
	oidcPolicyExisting = "existing"
)

// oidcVerificationPolicy is the policy in effect for one sign-in.
type oidcVerificationPolicy struct {
	Mode  string
	Claim string // oidcPolicyClaim only
	Value string // oidcPolicyClaim only
}

// parseOIDCVerificationPolicy reads the stored settings. Anything it does not
// recognise is the strict default, so a missing, blank, hand-edited or
// newer-release value can never relax verification.
func parseOIDCVerificationPolicy(mode, claim, value string) oidcVerificationPolicy {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case oidcPolicyClaim:
		return oidcVerificationPolicy{Mode: oidcPolicyClaim, Claim: strings.TrimSpace(claim), Value: strings.TrimSpace(value)}
	case oidcPolicyExisting:
		return oidcVerificationPolicy{Mode: oidcPolicyExisting}
	}
	return oidcVerificationPolicy{Mode: oidcPolicyStrict}
}

// oidcReservedClaims can never be the verification claim, whatever their
// value. Compared case-insensitively. Issue #158 (round 2 of review):
//
//   - every standard claim of OpenID Connect Core §5.1 except email_verified
//     (handled separately below), and the ID-token claims of §2: none says
//     that this person owns this mailbox, and several (email, name,
//     preferred_username, nickname, …) are often user-editable;
//   - Microsoft Entra ID's upn, unique_name, oid and tid, and the usual
//     groups and roles claims: identity and membership, not mailbox
//     ownership;
//   - xms_edov: Entra's email-domain-owner-verified flag. It says the
//     tenant verified the email's domain, not that the mailbox belongs to
//     the person signing in, which is the distinction the maintainer drew
//     publicly on #158. Entra's route is the existing-accounts policy.
var oidcReservedClaims = []string{
	// OpenID Connect Core 1.0 §5.1, without email_verified.
	"sub", "name", "given_name", "family_name", "middle_name", "nickname",
	"preferred_username", "profile", "picture", "website", "email", "gender",
	"birthdate", "zoneinfo", "locale", "phone_number", "phone_number_verified",
	"address", "updated_at",
	// ID token (§2) and JWT (RFC 7519) claims.
	"iss", "aud", "exp", "iat", "nbf", "jti", "auth_time", "nonce", "acr",
	"amr", "azp", "at_hash", "c_hash", "sid",
	// Identity and membership claims.
	"upn", "unique_name", "oid", "tid", "groups", "roles",
	"xms_edov",
}

const (
	oidcClaimNameMaxLen  = 128
	oidcClaimValueMaxLen = 256
)

// validateOIDCVerificationClaim checks the claim policy's name and value.
// Names are printable ASCII without spaces (URIs are fine: some providers
// namespace custom claims that way). The value is matched exactly, so it
// may not be empty or contain control characters.
func validateOIDCVerificationClaim(name, value string) error {
	switch {
	case name == "":
		return errors.New("enter the name of the claim that establishes verification")
	case len(name) > oidcClaimNameMaxLen:
		return fmt.Errorf("the claim name is longer than %d characters", oidcClaimNameMaxLen)
	case strings.EqualFold(name, "xms_edov"):
		return errors.New("xms_edov only says the tenant verified the email's domain, not that the person signing in owns the mailbox, so it cannot establish verification; for Microsoft Entra ID use \"Trust this provider's email for existing accounts only\"")
	case oidcReservedClaim(name):
		return fmt.Errorf("the claim %q says nothing about who owns the email address and cannot establish verification", name)
	case strings.EqualFold(name, "email_verified") && name != "email_verified":
		// email_verified itself is allowed (with the value true, it accepts
		// the string "true" an IdP may send), but a differently-cased name
		// would read a different claim from the one every decoder reads.
		return fmt.Errorf("write the claim name as email_verified, not %q", name)
	case value == "":
		return errors.New("enter the value the claim must have, for example true")
	case strings.EqualFold(value, "false"):
		// Requiring false proves nothing: false is what a claim says when
		// it has nothing to vouch for.
		return errors.New("the required value cannot be false; name a claim that is true (or a specific value) only for a verified mailbox")
	case len(value) > oidcClaimValueMaxLen:
		return fmt.Errorf("the claim value is longer than %d characters", oidcClaimValueMaxLen)
	}
	for _, r := range name {
		if r <= ' ' || r > '~' {
			return errors.New("the claim name may only contain printable ASCII characters, without spaces")
		}
	}
	for _, r := range value {
		if r < ' ' || r == 0x7f {
			return errors.New("the claim value may not contain control characters")
		}
	}
	return nil
}

// oidcReservedClaim reports whether name is a reserved claim, ignoring case.
func oidcReservedClaim(name string) bool {
	for _, r := range oidcReservedClaims {
		if strings.EqualFold(name, r) {
			return true
		}
	}
	return false
}

// oidcVerificationPolicyFromForm reads the policy from the settings form.
// A missing field is the strict default (an older form, or a page that does
// not carry the field); an unrecognised one is an error rather than a guess.
func oidcVerificationPolicyFromForm(r *http.Request) (oidcVerificationPolicy, error) {
	claim := strings.TrimSpace(r.FormValue("oidc_verification_claim"))
	value := strings.TrimSpace(r.FormValue("oidc_verification_value"))
	switch mode := strings.TrimSpace(r.FormValue("oidc_verification_policy")); mode {
	case "", oidcPolicyStrict:
		return oidcVerificationPolicy{Mode: oidcPolicyStrict, Claim: claim, Value: value}, nil
	case oidcPolicyExisting:
		return oidcVerificationPolicy{Mode: oidcPolicyExisting, Claim: claim, Value: value}, nil
	case oidcPolicyClaim:
		if err := validateOIDCVerificationClaim(claim, value); err != nil {
			return oidcVerificationPolicy{}, fmt.Errorf("SSO email verification policy: %v", err)
		}
		return oidcVerificationPolicy{Mode: oidcPolicyClaim, Claim: claim, Value: value}, nil
	default:
		return oidcVerificationPolicy{}, fmt.Errorf("SSO email verification policy: unknown policy %q", mode)
	}
}

// storedMode is the value saved in settingOIDCVerificationPolicy. The default
// is stored as "" so "never configured" and "chose the default" read the same.
func (p oidcVerificationPolicy) storedMode() string {
	if p.Mode == oidcPolicyStrict {
		return ""
	}
	return p.Mode
}

// logLabel names the policy at the end of every OIDC callback log line, so a
// refusal can be read without cross-checking the settings. Quoted with %q:
// the claim name and value are administrator input.
func (p oidcVerificationPolicy) logLabel() string {
	switch p.Mode {
	case oidcPolicyClaim:
		return fmt.Sprintf("verification policy: claim %q = %q", p.Claim, p.Value)
	case oidcPolicyExisting:
		return "verification policy: provider email trusted for existing accounts"
	}
	return "verification policy: email_verified"
}

// auditLabel describes the policy in the Activity Log.
func (p oidcVerificationPolicy) auditLabel() string {
	switch p.Mode {
	case oidcPolicyClaim:
		return fmt.Sprintf("claim %q must be %q", p.Claim, p.Value)
	case oidcPolicyExisting:
		return "trust the provider's email for existing accounts (new accounts still need email_verified=true)"
	}
	return "require email_verified=true (default)"
}

// equal reports whether two policies behave identically. The claim fields
// only matter under the claim policy.
func (p oidcVerificationPolicy) equal(o oidcVerificationPolicy) bool {
	if p.Mode != o.Mode {
		return false
	}
	return p.Mode != oidcPolicyClaim || (p.Claim == o.Claim && p.Value == o.Value)
}

// claimVerified applies the claim policy to the token's claims, looked up by
// exact name (claim names are case-sensitive, RFC 7519 §4). It returns
// whether the email counts as verified and, if not, why.
func (p oidcVerificationPolicy) claimVerified(claims map[string]json.RawMessage) (bool, string) {
	if err := validateOIDCVerificationClaim(p.Claim, p.Value); err != nil {
		// Unreachable through the settings page, which refuses to save
		// this. A hand-edited database fails closed: nobody is verified.
		return false, "the claim policy is misconfigured (" + err.Error() + ")"
	}
	raw, ok := claims[p.Claim]
	if !ok {
		return false, fmt.Sprintf("the ID token has no %q claim", p.Claim)
	}
	return oidcClaimMatches(p.Claim, raw, p.Value)
}

// oidcClaimMatches decides whether one claim value equals the configured
// value. The rules, chosen so there is exactly one reading of every case:
//
//   - a JSON string matches when it equals the value exactly (case-sensitive);
//   - a JSON boolean matches only the value "true" or "false" respectively,
//     so a value of "true" accepts both true and "true", and nothing else;
//   - a number, array, object or null never matches, whatever the value:
//     1 is not true, ["true"] is not "true".
//
// The explanation names the claim's JSON type. A short string's value is
// quoted, because "True" against "true" is the mistake an administrator most
// needs to see; a long one is described by length only.
func oidcClaimMatches(name string, raw json.RawMessage, want string) (bool, string) {
	b := bytes.TrimSpace(raw)
	switch typ := oidcJSONType(b); typ {
	case "boolean":
		var v bool
		if err := json.Unmarshal(b, &v); err != nil {
			return false, fmt.Sprintf("claim %q is not valid JSON", name)
		}
		if (v && want == "true") || (!v && want == "false") {
			return true, ""
		}
		return false, fmt.Sprintf("claim %q is the JSON boolean %t, not %q", name, v, want)
	case "string":
		var v string
		if err := json.Unmarshal(b, &v); err != nil {
			return false, fmt.Sprintf("claim %q is not valid JSON", name)
		}
		if v == want {
			return true, ""
		}
		if len(v) <= 64 {
			return false, fmt.Sprintf("claim %q is the JSON string %q, not %q", name, v, want)
		}
		return false, fmt.Sprintf("claim %q is a JSON string of %d bytes, not %q", name, len(v), want)
	default:
		return false, fmt.Sprintf("claim %q is a JSON %s; only a string or a boolean can match", name, typ)
	}
}

// oidcEmailVerifiedReason explains why email_verified did not establish
// verification, from the value the decoder saw for it (case-insensitive key,
// last duplicate winning — the same value the decision used). Used by the
// policies that read email_verified leniently; the strict policy keeps
// oidcEmailRejectionReason and its typed decode.
func oidcEmailVerifiedReason(raw json.RawMessage) string {
	b := bytes.TrimSpace(raw)
	switch {
	case raw == nil:
		return "the ID token has no email_verified claim"
	case string(b) == "null":
		return "email_verified is null"
	case string(b) == "false":
		return "email_verified is false"
	case string(b) == "true":
		return "email_verified is true"
	}
	return fmt.Sprintf("email_verified is a JSON %s, not the boolean true", oidcJSONType(b))
}

// oidcStringClaim returns a short printable string claim, or "". Used for
// the informational Entra oid/tid recorded with a link: they are shown on
// the Users page, never matched on.
func oidcStringClaim(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) != nil || len(s) > 128 {
		return ""
	}
	for _, r := range s {
		if r < ' ' || r == 0x7f {
			return ""
		}
	}
	return s
}
