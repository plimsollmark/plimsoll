// Package redact takes out of a text what is formed like a credential plimsoll's hosted
// providers send, for text a service wrote or Go's HTTP client wrote about its answer. It is
// a second line: a caller that knows the credential removes it by value.
package redact

import "regexp"

// forms are a bearer header value, a JWT (Docker's exchanged bearer is one), a Docker access
// token of any kind (dckr_pat_ is a person's and dckr_oat_ an organization's, the two Docker
// documents), a plimsoll guard credential and an E2B key.
var forms = regexp.MustCompile(`(?i)bearer\s+[A-Za-z0-9._~+/=-]+|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*|dckr_[a-z]+_[A-Za-z0-9_-]+|crg_[0-9a-f]{16,}|e2b_[A-Za-z0-9]{8,}`)

// Forms returns s with each text of those forms written as <redacted>.
func Forms(s string) string { return forms.ReplaceAllString(s, "<redacted>") }
