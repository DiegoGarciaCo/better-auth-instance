// Package identity checks sign-in tokens from the Along the Fox identity service (Better Auth,
// realEstateAutomations/identity) and calls its internal API. Stdlib only; each app copies this
// folder (and identitytest) from realEstateAutomations/identity/go.
package identity

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalidToken    = errors.New("invalid token")
	ErrExpiredToken    = errors.New("token expired")
	ErrKeysUnavailable = errors.New("identity signing keys unavailable")
)

const (
	clockSkew      = 30 * time.Second
	minRefetch     = time.Minute
	fetchTimeout   = 5 * time.Second
	maxKeySetBytes = 1 << 20
)

// Team is one team membership carried in the token.
type Team struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Role string `json:"role"` // owner | admin | agent
}

// Claims is what an identity token says about the person.
type Claims struct {
	Subject       string   `json:"sub"` // the identity user id
	Issuer        string   `json:"iss"`
	Audience      audience `json:"aud"`
	ExpiresAt     int64    `json:"exp"`
	NotBefore     int64    `json:"nbf"`
	IssuedAt      int64    `json:"iat"`
	Name          string   `json:"name"`
	Phone         string   `json:"phone"`
	PhoneVerified bool     `json:"phone_verified"`
	Email         *string  `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	Teams         []Team   `json:"teams"`
}

// Team returns the membership in a team (by id or slug), if any.
func (c *Claims) Team(idOrSlug string) (Team, bool) {
	for _, t := range c.Teams {
		if t.ID == idOrSlug || t.Slug == idOrSlug {
			return t, true
		}
	}
	return Team{}, false
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var one string
	if err := json.Unmarshal(b, &one); err == nil {
		*a = audience{one}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*a = many
	return nil
}

// LooksLikeJWT tells an identity token apart from an app's own opaque session token.
func LooksLikeJWT(token string) bool {
	return strings.HasPrefix(token, "eyJ") && strings.Count(token, ".") == 2
}

// Verifier checks EdDSA tokens against the service's published keys (JWKS), refetching when a
// token names a key it hasn't seen (rotation), at most once a minute. Tokens keep verifying with
// cached keys while the service is down.
type Verifier struct {
	JWKSURL  string
	Issuer   string
	Audience string
	HTTP     *http.Client
	Now      func() time.Time

	mu        sync.Mutex
	keys      map[string]ed25519.PublicKey
	fetchedAt time.Time
}

// NewVerifier: jwksURL is where to fetch keys (inside Docker: http://identity:3010/api/auth/jwks);
// issuer is the service's public address (https://id.example.com), which is also the audience.
func NewVerifier(jwksURL, issuer string) *Verifier {
	issuer = strings.TrimRight(issuer, "/")
	return &Verifier{JWKSURL: jwksURL, Issuer: issuer, Audience: issuer, HTTP: &http.Client{Timeout: fetchTimeout}, keys: map[string]ed25519.PublicKey{}}
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// Verify checks the signature, issuer, audience and lifetime, and returns the claims.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ErrInvalidToken
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSegment(parts[0], &header); err != nil || header.Alg != "EdDSA" {
		return nil, ErrInvalidToken
	}
	key, err := v.key(ctx, header.Kid)
	if err != nil {
		return nil, err
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != ed25519.SignatureSize || !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return nil, ErrInvalidToken
	}
	var c Claims
	if err := decodeSegment(parts[1], &c); err != nil {
		return nil, ErrInvalidToken
	}
	now := v.now()
	switch {
	case c.Subject == "", c.Issuer != v.Issuer, !slices.Contains(c.Audience, v.Audience), c.ExpiresAt == 0:
		return nil, ErrInvalidToken
	case now.After(time.Unix(c.ExpiresAt, 0).Add(clockSkew)):
		return nil, ErrExpiredToken
	case c.NotBefore != 0 && now.Add(clockSkew).Before(time.Unix(c.NotBefore, 0)):
		return nil, ErrInvalidToken
	}
	return &c, nil
}

func (v *Verifier) key(ctx context.Context, kid string) (ed25519.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.keys[kid]; ok {
		return k, nil
	}
	if !v.fetchedAt.IsZero() && v.now().Sub(v.fetchedAt) < minRefetch {
		return nil, ErrInvalidToken // unknown key and we just looked
	}
	keys, err := v.fetch(ctx)
	if err != nil {
		if len(v.keys) == 0 {
			return nil, ErrKeysUnavailable
		}
		return nil, ErrInvalidToken
	}
	v.keys, v.fetchedAt = keys, v.now()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, ErrInvalidToken
}

func (v *Verifier) fetch(ctx context.Context) (map[string]ed25519.PublicKey, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.JWKSURL, nil)
	if err != nil {
		return nil, err
	}
	hc := v.HTTP
	if hc == nil {
		hc = http.DefaultClient
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: %s", resp.Status)
	}
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			Crv string `json:"crv"`
			X   string `json:"x"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxKeySetBytes)).Decode(&set); err != nil {
		return nil, err
	}
	out := map[string]ed25519.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "OKP" || k.Crv != "Ed25519" {
			continue
		}
		x, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(x) != ed25519.PublicKeySize {
			continue
		}
		out[k.Kid] = ed25519.PublicKey(x)
	}
	return out, nil
}

func decodeSegment(seg string, v any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
