package api

import (
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"go.acuvity.ai/elemental"
	"go.acuvity.ai/tg/tglib"
)

// ValidateDuration valides the given string is a parseable Go duration.
func ValidateDuration(attribute string, duration string) error {

	if duration == "" {
		return nil
	}

	if _, err := time.ParseDuration(duration); err != nil {
		return makeErr("attr", fmt.Sprintf("Attribute '%s' must be a validation duration", attribute))
	}

	return nil
}

// ValidatePositiveDuration validates the given string is a parseable positive Go duration.
func ValidatePositiveDuration(attribute string, duration string) error {

	if duration == "" {
		return nil
	}

	d, err := time.ParseDuration(duration)
	if err != nil || d <= 0 {
		return makeErr(attribute, fmt.Sprintf("Attribute '%s' must be a positive duration", attribute))
	}

	return nil
}

// ValidateCIDR validates a CIDR.
func ValidateCIDR(attribute string, network string) error {

	if _, _, err := net.ParseCIDR(network); err == nil {
		return nil
	}

	return makeErr(attribute, fmt.Sprintf("Attribute '%s' must be a CIDR", attribute))
}

// ValidateCIDROptional validates an optional CIDR. It can be empty.
func ValidateCIDROptional(attribute string, network string) error {
	if len(network) == 0 {
		return nil
	}

	return ValidateCIDR(attribute, network)
}

// ValidateCIDRList validates a list of CIDRS.
// The list cannot be empty
func ValidateCIDRList(attribute string, networks []string) error {

	if len(networks) == 0 {
		return makeErr(attribute, fmt.Sprintf("Attribute '%s' must not be empty", attribute))
	}

	return ValidateCIDRListOptional(attribute, networks)
}

// ValidateCIDRListOptional validates a list of CIDRs.
// It can be empty.
func ValidateCIDRListOptional(attribute string, networks []string) error {

	for _, network := range networks {
		if err := ValidateCIDR(attribute, network); err != nil {
			return err
		}
	}

	return nil
}

// ValidateTagsExpression validates an [][]string is a valid tag expression.
func ValidateTagsExpression(attribute string, expression [][]string) error {

	for _, tags := range expression {

		for _, tag := range tags {

			if err := ValidateTag(attribute, tag); err != nil {
				return err
			}
		}
	}

	return nil
}

var tagRegex = regexp.MustCompile(`^[^= ]+=.+`)

// ValidateTag validates a single tag.
func ValidateTag(attribute string, tag string) error {

	if strings.TrimSpace(tag) != tag {
		return makeErr(attribute, fmt.Sprintf("'%s' must not contain any leading or trailing spaces", tag))
	}

	if len([]byte(tag)) >= 1024 {
		return makeErr(attribute, fmt.Sprintf("'%s' must be less than 1024 bytes", tag))
	}

	if !tagRegex.MatchString(tag) {
		return makeErr(attribute, fmt.Sprintf("'%s' must contain at least one '=' symbol separating two valid words", tag))
	}

	return nil
}

// ValidatePEM validates a string contains a PEM.
func ValidatePEM(attribute string, pemdata string) error {

	if pemdata == "" {
		return nil
	}

	var i int
	var block *pem.Block
	rest := []byte(pemdata)

	for {
		block, rest = pem.Decode(rest)

		if block == nil {
			return makeErr(attribute, fmt.Sprintf("Unable to decode PEM number %d", i))
		}

		if len(rest) == 0 {
			return nil
		}
		i++
	}
}

// ValidateCert validates the given PEM bytes contain a valid X.509 certificate.
func ValidateCert(attribute string, pemdata string) error {

	if pemdata == "" {
		return nil
	}

	if _, err := tglib.ParseCertificates([]byte(pemdata)); err != nil {
		return makeErr(attribute, "The given pem does not contain a valid X.509 certificate.")
	}

	return nil
}

// ValidateIssue validates a whole issue object.
func ValidateIssue(iss *Issue) error {

	switch iss.SourceType {
	case IssueSourceTypeA3S:
		if iss.InputA3S == nil {
			return makeErr("inputA3S", "You must set inputA3S for the requested sourceType")
		}
		if iss.TokenType == IssueTokenTypeRefresh {
			return makeErr("tokenType", "You cannot ask for a resfresh token for the request source type")
		}
	case IssueSourceTypeRemoteA3S:
		if iss.InputRemoteA3S == nil {
			return makeErr("inputRemoteA3S", "You must set inputRemoteA3S for the requested sourceType")
		}
	case IssueSourceTypeAWS:
		if iss.InputAWS == nil {
			return makeErr("inputAWS", "You must set inputAWS for the requested sourceType")
		}
	case IssueSourceTypeLDAP:
		if iss.InputLDAP == nil {
			return makeErr("inputLDAP", "You must set inputLDAP for the requested sourceType")
		}
	case IssueSourceTypeGCP:
		if iss.InputGCP == nil {
			return makeErr("inputGCP", "You must set inputCGP for the requested sourceType")
		}
	case IssueSourceTypeAzure:
		if iss.InputAzure == nil {
			return makeErr("inputAzure", "You must set inputAzure for the requested sourceType")
		}
	case IssueSourceTypeEntra:
		if iss.InputEntra == nil {
			return makeErr("inputEntra", "You must set inputEntra for the requested sourceType")
		}
	case IssueSourceTypeOIDC:
		if iss.InputOIDC == nil {
			return makeErr("inputOIDC", "You must set inputOIDC for the requested sourceType")
		}
	case IssueSourceTypeHTTP:
		if iss.InputHTTP == nil {
			return makeErr("inputHTTP", "You must set inputHTTP for the requested sourceType")
		}
	case IssueSourceTypeSAML:
		if iss.InputSAML == nil {
			return makeErr("inputSAML", "You must set inputSAML for the requested sourceType")
		}
	case IssueSourceTypeOAuth2:
		if iss.InputOAuth2 == nil {
			return makeErr("inputOAuth2", "You must set inputOAuth2 for the requested sourceType")
		}
	}

	return nil
}

// ValidateURL validates the given value is a correct url with any scheme.
func ValidateURL(attribute string, u string) error {

	if u == "" {
		return nil
	}

	uu, err := url.Parse(u)
	if err != nil {
		return makeErr(attribute, fmt.Sprintf("invalid url: %s", err))
	}

	if uu.Scheme == "" {
		return makeErr(attribute, "invalid url: missing scheme")
	}

	if uu.Hostname() == "" {
		return makeErr(attribute, "invalid url: missing hostname")
	}

	return nil
}

// ValidateHostname validates the given value is a bare hostname, optionally
// followed by a port, without any scheme, path, query or user info.
func ValidateHostname(attribute string, h string) error {

	if h == "" {
		return nil
	}

	invalid := makeErr(attribute, fmt.Sprintf("invalid hostname '%s': must be a hostname such as api.example.com, without scheme or path", h))

	if strings.ContainsAny(h, " /?#@\\") {
		return invalid
	}

	uu, err := url.Parse("https://" + h)
	if err != nil || uu.Host != h || uu.Hostname() == "" {
		return invalid
	}

	return nil
}

// ValidateURLs validates the given value is a list of correct urls with any scheme.
func ValidateURLs(attribute string, u []string) error {

	for i := range len(u) {
		if err := ValidateURL(attribute, u[i]); err != nil {
			return err
		}
	}
	return nil
}

// ValidateWebSchemeURL validates that the given url uses a web scheme (http, https, ws, wss).
// Intended to be paired with $url: $url validates structure, $webscheme validates the scheme.
func ValidateWebSchemeURL(attribute string, u string) error {

	if u == "" {
		return nil
	}

	uu, err := url.Parse(u)
	if err != nil {
		return makeErr(attribute, fmt.Sprintf("invalid url: %s", err))
	}

	switch uu.Scheme {
	case "http", "https", "ws", "wss":
	default:
		return makeErr(attribute, fmt.Sprintf("invalid url: invalid scheme '%s'. Must be 'http', 'https', 'ws' or 'wss'", uu.Scheme))
	}

	return nil
}

// ValidateWebSchemeURLs validates that the given urls use a web scheme (http, https, ws, wss).
// Intended to be paired with $urls.
func ValidateWebSchemeURLs(attribute string, u []string) error {

	for i := range len(u) {
		if err := ValidateWebSchemeURL(attribute, u[i]); err != nil {
			return err
		}
	}
	return nil
}

// ValidateFilters validates that every value in the list is a valid Elemental filter.
func ValidateFilters(attribute string, values []string) error {
	for i, value := range values {
		if _, err := elemental.NewFilterFromString(value); err != nil {
			return makeErr(
				fmt.Sprintf("%s[%d]", attribute, i),
				fmt.Sprintf("invalid filter: %s", err),
			)
		}
	}

	return nil
}

// ValidateMTLSSource validates the given MTLSSource.
func ValidateMTLSSource(source *MTLSSource) error {

	switch source.ClaimsRetrievalMode {
	case MTLSSourceClaimsRetrievalModeCiscoDuo:
		if source.CiscoDuoApplicationCredentials == nil {
			return makeErr("ciscoDuoApplicationCredentials", "ciscoDuoApplicationCredentials must be set when retrieval mode is 'CiscoDuo'")
		}
		if source.EntraApplicationCredentials != nil {
			return makeErr("entraApplicationCredentials", "entraApplicationCredentials must not be set when retrieval mode is 'CiscoDuo'")
		}
		if source.GoogleWorkspaceApplicationCredentials != nil {
			return makeErr("googleWorkspaceApplicationCredentials", "googleWorkspaceApplicationCredentials must not be set when retrieval mode is 'CiscoDuo'")
		}
		if source.OktaApplicationCredentials != nil {
			return makeErr("oktaApplicationCredentials", "oktaApplicationCredentials must not be set when retrieval mode is 'CiscoDuo'")
		}
	case MTLSSourceClaimsRetrievalModeEntra:
		if source.EntraApplicationCredentials == nil {
			return makeErr("entraApplicationCredentials", "entraApplicationCredentials must be set when retrieval mode is 'Entra'")
		}
		if source.OktaApplicationCredentials != nil {
			return makeErr("oktaApplicationCredentials", "oktaApplicationCredentials must not be set when retrieval mode is 'Entra'")
		}
		if source.GoogleWorkspaceApplicationCredentials != nil {
			return makeErr("googleWorkspaceApplicationCredentials", "googleWorkspaceApplicationCredentials must not be set when retrieval mode is 'Entra'")
		}
		if source.CiscoDuoApplicationCredentials != nil {
			return makeErr("ciscoDuoApplicationCredentials", "ciscoDuoApplicationCredentials must not be set when retrieval mode is 'Entra'")
		}
	case MTLSSourceClaimsRetrievalModeGoogleWorkspace:
		if source.GoogleWorkspaceApplicationCredentials == nil {
			return makeErr("googleWorkspaceApplicationCredentials", "googleWorkspaceApplicationCredentials must be set when retrieval mode is 'GoogleWorkspace'")
		}
		if source.EntraApplicationCredentials != nil {
			return makeErr("entraApplicationCredentials", "entraApplicationCredentials must not be set when retrieval mode is 'GoogleWorkspace'")
		}
		if source.OktaApplicationCredentials != nil {
			return makeErr("oktaApplicationCredentials", "oktaApplicationCredentials must not be set when retrieval mode is 'GoogleWorkspace'")
		}
		if source.CiscoDuoApplicationCredentials != nil {
			return makeErr("ciscoDuoApplicationCredentials", "ciscoDuoApplicationCredentials must not be set when retrieval mode is 'GoogleWorkspace'")
		}
	case MTLSSourceClaimsRetrievalModeOkta:
		if source.OktaApplicationCredentials == nil {
			return makeErr("oktaApplicationCredentials", "oktaApplicationCredentials must be set when retrieval mode is 'Okta'")
		}
		if source.EntraApplicationCredentials != nil {
			return makeErr("entraApplicationCredentials", "entraApplicationCredentials must not be set when retrieval mode is 'Okta'")
		}
		if source.GoogleWorkspaceApplicationCredentials != nil {
			return makeErr("googleWorkspaceApplicationCredentials", "googleWorkspaceApplicationCredentials must not be set when retrieval mode is 'Okta'")
		}
		if source.CiscoDuoApplicationCredentials != nil {
			return makeErr("ciscoDuoApplicationCredentials", "ciscoDuoApplicationCredentials must not be set when retrieval mode is 'Okta'")
		}
	default:
		if source.EntraApplicationCredentials != nil {
			return makeErr("entraApplicationCredentials", "entraApplicationCredentials must not be set when retrieval mode is 'X509'")
		}
		if source.OktaApplicationCredentials != nil {
			return makeErr("oktaApplicationCredentials", "oktaApplicationCredentials must not be set when retrieval mode is 'X509'")
		}
		if source.GoogleWorkspaceApplicationCredentials != nil {
			return makeErr("googleWorkspaceApplicationCredentials", "googleWorkspaceApplicationCredentials must not be set when retrieval mode is 'X509'")
		}
		if source.CiscoDuoApplicationCredentials != nil {
			return makeErr("ciscoDuoApplicationCredentials", "ciscoDuoApplicationCredentials must not be set when retrieval mode is 'X509'")
		}
	}

	return nil
}

// ValidateSAMLSource validates the given SAMLSource.
func ValidateSAMLSource(source *SAMLSource) error {

	if source.IDPMetadata != "" && source.IDPMetadataURL != "" {
		return makeErr("IDPMedata", "If IDPMetadataURL is set, you cannot set IDPMetadata")
	}

	if source.IDPMetadata != "" || source.IDPMetadataURL != "" {
		source.IDPURL = ""
		source.IDPCertificate = ""
		source.IDPIssuer = ""

		if source.IDPMetadata != "" {
			source.IDPMetadataURL = ""
		}

		if source.IDPMetadataURL != "" {
			source.IDPMetadata = ""
		}

		return nil
	}

	if source.IDPURL == "" {
		return makeErr("IDPURL", "IDPURL is required if IDPMetadata is not set")
	}

	if source.IDPIssuer == "" {
		return makeErr("IDPIssuer", "IDPIssuer is required if IDPMetadata is not set")
	}

	if source.IDPCertificate == "" {
		return makeErr("IDPCertificate", "IDPCertificate is required if IDPMetadata is not set")
	}

	return nil
}

// ValidateKeys validate the given included keys.
func ValidateKeys(attribute string, keys []string) error {

	for _, k := range keys {
		kk := strings.TrimSpace(k)
		if kk != k {
			return makeErr(attribute, fmt.Sprintf("key '%s' must not contains any leading or trailing spaces", k))
		}
	}

	return nil
}

// ValidateRevocation validates the goven given revocation.
func ValidateRevocation(rev *Revocation) error {

	if !rev.Expiration.IsZero() && rev.ExpirationRel != "" {
		return makeErr("expiration", "expirationRel cannot be set if expiration is also set.")
	}

	if !rev.IssuedBefore.IsZero() && rev.IssuedBeforeRel != "" {
		return makeErr("issuedBefore", "issuedBeforeRel cannot be set if issuedBefore is also set.")
	}

	if !rev.ActiveAfter.IsZero() && rev.ActiveAfterRel != "" {
		return makeErr("activeAfter", "activeAfterRel cannot be set if activeAfter is also set.")
	}

	if len(rev.Subject) == 0 && rev.TokenID == "" {
		return makeErr("tokenID", "If subject is empty, tokenID must be set")
	}

	if len(rev.Subject) != 0 && rev.TokenID != "" {
		return makeErr("tokenID", "If tokenID is empty, subject must be empty")
	}
	return nil
}

func makeErr(attribute string, message string) elemental.Error {

	err := elemental.NewError(
		"Validation Error",
		message,
		"a3s",
		http.StatusUnprocessableEntity,
	)

	if attribute != "" {
		err.Data = map[string]any{"attribute": attribute}
	}

	return err
}
