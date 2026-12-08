package token

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/gofrs/uuid"
	"github.com/golang-jwt/jwt/v5"
	"go.acuvity.ai/a3s/pkgs/api"
	"go.acuvity.ai/a3s/pkgs/oauth"
	"go.acuvity.ai/a3s/pkgs/permissions"
)

// An Issuer is an object that can issue IdentityToken.
type Issuer interface {
	Issue() *IdentityToken
}

// A Source represents the authentication source info
// used to derive an IdentityToken.
type Source struct {
	Type      string `json:"type"`
	Namespace string `json:"namespace,omitempty"`
	Name      string `json:"name,omitempty"`
}

// An OAuthApplication represents the oauth application info
// used to derive an IdentityToken.
type OAuthApplication = oauth.Application

// An OAuthClient represents the oauth client info
// used to derive an IdentityToken.
type OAuthClient struct {
	ClientID  string `json:"clientID"`
	Namespace string `json:"namespace,omitempty"`
}

// An IdentityToken represents a normalized identity token.
type IdentityToken struct {

	// The identity claims of the token.
	Identity []string `json:"identity"`

	// If true, the token can be used to get a new token.
	// with a longer expiration time.
	Refresh bool `json:"refresh,omitempty"`

	// The space delimited OAuth scopes granted to the bearer. It is only
	// set on refresh tokens issued by the OAuth surface, which must remember
	// the grant they can renew.
	Scope string `json:"scope,omitempty"`

	// Opaque user information transmitted in the token.
	Opaque map[string]string `json:"opaque,omitempty"`

	// Restrictions applied on dynamically computed permissions.
	Restrictions *permissions.Restrictions `json:"restrictions,omitempty"`

	// Information relative to the autentication source used to
	// validate bearer's Identity.
	Source Source `json:"source"`

	// Information relative to the oauth application used to
	// mint bearer's token.
	OAuthApplication OAuthApplication `json:"oauthApplication,omitempty,omitzero"`

	// Information relative to the oauth client used to
	// mint bearer's token.
	OAuthClient OAuthClient `json:"oauthClient,omitempty,omitzero"`

	jwt.RegisteredClaims
}

// NewIdentityToken returns a new IdentityToken with the
// given Source.
func NewIdentityToken(source Source) *IdentityToken {
	return &IdentityToken{
		Source: source,
	}
}

// Map returns the identity claims as map
func (t *IdentityToken) Map() map[string][]string {

	if len(t.Identity) == 0 {
		return map[string][]string{}
	}

	claimsMap := make(map[string][]string, len(t.Identity))

	for _, claim := range t.Identity {
		parts := strings.SplitN(claim, "=", 2)
		if len(parts) == 2 {
			claimsMap[parts[0]] = append(claimsMap[parts[0]], parts[1])
		}
	}

	return claimsMap
}

// Parse returns a validated IdentityToken from the given token string using the given JWKS, mandatory trusted issuer
// and requiredAudience. The token must contain the "kid" header, and that ID must match an existing key in JWKS.
// The function will populate the identity token's source using the @source* claims.
// The claim @source:type is mandatory and the function will return an error if it is missing.
func Parse(
	tokenString string,
	keychain *JWKS,
	trustedIssuer string,
	requiredAudience string,
	opts ...jwt.ParserOption,
) (*IdentityToken, error) {

	if requiredAudience != "" {
		opts = append(opts, jwt.WithAudience(requiredAudience))
	}

	if trustedIssuer != "" {
		opts = append(opts, jwt.WithIssuer(trustedIssuer))
	}

	idt := &IdentityToken{}
	if _, err := jwt.ParseWithClaims(tokenString, idt, makeKeyFunc(keychain), opts...); err != nil {
		return nil, fmt.Errorf("unable to parse jwt: %w", err)
	}

	if err := finalizeTokenParsing(idt); err != nil {
		return nil, err
	}

	return idt, nil
}

// ParseUnverified returns a non validated IdentityToken from the given tokenString,
// This method does not do any additional check on signature, issuer or audience and should
// only used to peek some data from the token before actually verifying it.
func ParseUnverified(tokenString string) (*IdentityToken, error) {

	idt := &IdentityToken{}
	if _, _, err := jwt.NewParser().ParseUnverified(tokenString, idt); err != nil {
		return nil, fmt.Errorf("unable to parse unverified jwt: %w", err)
	}

	if err := finalizeTokenParsing(idt); err != nil {
		return nil, err
	}

	return idt, nil
}

func finalizeTokenParsing(idt *IdentityToken) error {

	for _, c := range idt.Identity {
		switch {
		case strings.HasPrefix(c, "@source:name="):
			idt.Source.Name = strings.TrimPrefix(c, "@source:name=")
		case strings.HasPrefix(c, "@source:namespace="):
			idt.Source.Namespace = strings.TrimPrefix(c, "@source:namespace=")
		case strings.HasPrefix(c, "@source:type="):
			idt.Source.Type = strings.TrimPrefix(c, "@source:type=")
		case strings.HasPrefix(c, "@oauthclient:clientid="):
			idt.OAuthClient.ClientID = strings.TrimPrefix(c, "@oauthclient:clientid=")
		case strings.HasPrefix(c, "@oauthclient:namespace="):
			idt.OAuthClient.Namespace = strings.TrimPrefix(c, "@oauthclient:namespace=")
		}
	}

	idt.OAuthApplication = oauth.ApplicationFromClaims(idt.Identity)

	if idt.Source.Type == "" {
		return fmt.Errorf("invalid token: missing @source:type in identity claims")
	}

	return nil
}

// JWT returns the signed JWT string signed by the given crypto.PrivateKey.
// The given kid must match the ID of the public key.
// The JWT iss and aud will be set to the provided
// issuer and audience, whatever was any current values.
// The iat field will be set time.Now(), also  ignoring current values.
// The exp field will be set to the provided time.Time. If it is a zero value time.Time,
// then any current value will be kept (potentially ending in an already expired token if the current value is
// also zero).
// cloak, if not empty, will remove any identity claims that are not prefixed with any string from the array.
func (t *IdentityToken) JWT(key crypto.PrivateKey, kid string, issuer string, audience jwt.ClaimStrings, exp time.Time, cloak []string) (string, error) {

	t.ID = uuid.Must(uuid.NewV4()).String()
	t.IssuedAt = jwt.NewNumericDate(time.Now())
	t.Issuer = issuer
	t.Audience = audience

	if !exp.IsZero() {
		t.ExpiresAt = jwt.NewNumericDate(exp)
	}

	if len(cloak) > 0 {
		var cloakedIdentity []string
		for _, claim := range t.Identity {
			for _, c := range cloak {
				if strings.HasPrefix(claim, c) {
					cloakedIdentity = append(cloakedIdentity, claim)
				}
			}
		}
		t.Identity = cloakedIdentity
	}

	if t.Source.Type == "" {
		return "", fmt.Errorf("invalid identity token: missing source type")
	}

	t.Identity = append(t.Identity, t.derivedClaims()...)

	method, err := SigningMethod(key)
	if err != nil {
		return "", err
	}

	j := jwt.NewWithClaims(method, t)

	if kid != "" {
		j.Header["kid"] = kid
	}

	sort.Strings(t.Identity)

	return j.SignedString(key)
}

// SigningMethod returns the ECDSA signing method matching the curve of
// the given key, so a token is signed with the algorithm its key curve
// dictates: P-256 signs ES256, P-384 signs ES384 and P-521 signs ES512. It
// returns an error when the key is not an ECDSA private key on one of those
// curves.
func SigningMethod(key crypto.PrivateKey) (jwt.SigningMethod, error) {

	ecKey, ok := key.(*ecdsa.PrivateKey)
	if !ok || ecKey == nil {
		return nil, fmt.Errorf("unable to derive signing method: %T is not an ECDSA private key", key)
	}

	switch ecKey.Curve.Params().BitSize {
	case 256:
		return jwt.SigningMethodES256, nil
	case 384:
		return jwt.SigningMethodES384, nil
	case 521:
		return jwt.SigningMethodES512, nil
	default:
		return nil, fmt.Errorf("unable to derive signing method: unsupported curve %s", ecKey.Curve.Params().Name)
	}
}

// derivedClaims returns the @ claims JWT derives from the token fields. It
// is the only place they are built, so that StripDerivedClaims removes
// exactly what JWT adds.
func (t *IdentityToken) derivedClaims() []string {

	claims := []string{fmt.Sprintf("@source:type=%s", t.Source.Type)}

	if t.Source.Namespace != "" {
		claims = append(claims, fmt.Sprintf("@source:namespace=%s", t.Source.Namespace))
	}

	if t.Source.Name != "" {
		claims = append(claims, fmt.Sprintf("@source:name=%s", t.Source.Name))
	}

	if t.OAuthApplication.ID != "" {
		claims = append(claims, fmt.Sprintf("@oauthapp:id=%s", t.OAuthApplication.ID))
	}

	if t.OAuthApplication.Namespace != "" {
		claims = append(claims, fmt.Sprintf("@oauthapp:namespace=%s", t.OAuthApplication.Namespace))
	}

	if t.OAuthApplication.Name != "" {
		claims = append(claims, fmt.Sprintf("@oauthapp:name=%s", t.OAuthApplication.Name))
	}

	if t.OAuthClient.ClientID != "" {
		claims = append(claims, fmt.Sprintf("@oauthclient:clientid=%s", t.OAuthClient.ClientID))
	}

	if t.OAuthClient.Namespace != "" {
		claims = append(claims, fmt.Sprintf("@oauthclient:namespace=%s", t.OAuthClient.Namespace))
	}

	claims = append(claims, fmt.Sprintf("@issuer=%s", t.Issuer))

	return claims
}

// StripDerivedClaims removes the @ claims JWT derives from the token fields,
// so a parsed token can be signed again without doubling them. Other @ claims,
// such as those a plugin adds, are kept, as nothing would add them back.
func (t *IdentityToken) StripDerivedClaims() {
	derived := t.derivedClaims()
	t.Identity = slices.DeleteFunc(slices.Clone(t.Identity), func(claim string) bool {
		return slices.Contains(derived, claim)
	})
}

// Restrict applies the given permissions to the token. If the token is not already restricted
// the restrictions will be applied as is. If it is already restricted, the new restrictions will
// be applied over the existing ones, and the function will return an error if the requested
// restrictions break the limits of the current ones.
func (t *IdentityToken) Restrict(restrictions permissions.Restrictions) (err error) {

	if t.Restrictions == nil {
		t.Restrictions = &permissions.Restrictions{}
	}

	if t.Restrictions.Namespace, err = t.Restrictions.RestrictNamespace(restrictions.Namespace); err != nil {
		return err
	}

	if t.Restrictions.Networks, err = t.Restrictions.RestrictNetworks(restrictions.Networks); err != nil {
		return err
	}

	if t.Restrictions.Permissions, err = t.Restrictions.RestrictPermissions(restrictions.Permissions); err != nil {
		return err
	}

	if t.Restrictions.Zero() {
		t.Restrictions = nil
	}

	return nil
}

// A SubClaimer nominates the identity claim naming the subject it
// authenticates. Every authentication source implements it.
type SubClaimer interface {
	GetSubClaim() string
}

// DeriveSubjectClaim sets sub to the OpenID Connect subject identifier naming
// the bearer, taken from the given claim, or leaves it empty when the identity
// names no subject. An empty subClaim falls back to the default for the source
// type.
func (t *IdentityToken) DeriveSubjectClaim(subClaim string) {

	if subClaim == "" {
		switch {
		case strings.EqualFold(t.Source.Type, string(api.IssueSourceTypeOIDC)):
			subClaim = "sub"
		case strings.EqualFold(t.Source.Type, string(api.IssueSourceTypeSAML)):
			subClaim = "nameid"
		case strings.EqualFold(t.Source.Type, string(api.IssueSourceTypeEntra)):
			subClaim = "oid"
		}
	}

	if subClaim == "" || t.Source.Type == "" || t.Source.Namespace == "" || t.Source.Name == "" {
		return
	}

	var values []string
	for _, value := range t.Map()[subClaim] {
		if value != "" {
			values = append(values, value)
		}
	}

	if len(values) == 0 {
		return
	}

	// A repeated claim reaches here in a different order depending on the
	// path, since JWT sorts the identity as it signs it. Sort so one identity
	// names one subject however its token was obtained.
	slices.Sort(values)
	t.Subject = hashSubject(t.Source, values...)
}

const subjectHashVer = "a3s/oidc-sub/v1"

// hashSubject returns the subject identifier naming the given claim values
// inside the subject space of the given source.
func hashSubject(source Source, values ...string) string {

	h := sha256.New()
	h.Write([]byte(subjectHashVer))

	fields := append([]string{
		strings.ToLower(source.Type),
		source.Namespace,
		source.Name,
	}, values...)

	for _, field := range fields {
		// Length prefix each field, or a source named "a" holding the value
		// "b/c" would hash the same as one named "a/b" holding "c".
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], uint32(len(field)))
		h.Write(length[:])
		h.Write([]byte(field))
	}

	// 43 characters, inside the 255 ASCII OIDC Core section 2 allows for sub.
	return base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}
