// Package identitytest is an in-memory stand-in for the identity service: the internal API the
// apps call and the public keys their tokens are checked with. Token mints what the real service
// would hand a signed-in person, so app tests never need Node.
package identitytest

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"
)

// Key is the internal API key the fake accepts for every app.
const Key = "identitytest-key-000000000000"

type user struct {
	ID            string
	Name          string
	Phone         string
	PhoneVerified bool
	Email         string
	EmailVerified bool
	CreatedAt     time.Time
	Apps          map[string]bool
	Brand         string // the newest brand an app set (sign-in emails and texts use it)
}

type member struct{ team, user, role string }

// Server is the fake service.
type Server struct {
	*httptest.Server
	priv ed25519.PrivateKey
	kid  string

	mu      sync.Mutex
	users   map[string]*user     // id → user
	teams   map[string][2]string // id → slug, name
	members []member
	revoked map[string]int
	codes   map[string]string // phone or email → the last code sent
	n       int
	Now     func() time.Time
}

// New starts the fake. Close it with t.Cleanup(s.Close).
func New() *Server {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s := &Server{priv: priv, kid: "test-key-1", users: map[string]*user{}, teams: map[string][2]string{}, revoked: map[string]int{}, codes: map[string]string{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// Issuer is the fake's address: the issuer and audience of its tokens.
func (s *Server) Issuer() string { return s.URL }

// JWKSURL is where its public keys are.
func (s *Server) JWKSURL() string { return s.URL + "/api/auth/jwks" }

func (s *Server) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// AddUser creates a person directly (as if another app had invited them) and returns the id.
func (s *Server) AddUser(phone, name string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.addLocked(phone, name, "", "test").ID
}

func (s *Server) addLocked(phone, name, email, app string) *user {
	for _, u := range s.users {
		if u.Phone == phone {
			u.Apps[app] = true
			return u
		}
	}
	s.n++
	u := &user{ID: fmt.Sprintf("idu_%04d", s.n), Name: name, Phone: phone, Email: email, CreatedAt: s.now(), Apps: map[string]bool{app: true}}
	if u.Name == "" {
		u.Name = phone
	}
	s.users[u.ID] = u
	return u
}

// UserID returns the id for a phone ("" when nobody has it).
func (s *Server) UserID(phone string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.Phone == phone {
			return u.ID
		}
	}
	return ""
}

// CodeFor is the last code sent to a phone or email through the internal API ("" = none sent).
func (s *Server) CodeFor(target string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.codes[strings.ToLower(target)]
}

// Brand is the brand an app set for a phone's person ("" = none, or nobody has the phone).
func (s *Server) Brand(phone string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, u := range s.users {
		if u.Phone == phone {
			return u.Brand
		}
	}
	return ""
}

// UserIDByEmail returns the id for an email ("" when nobody has it).
func (s *Server) UserIDByEmail(email string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if u := s.byEmailLocked(email); u != nil {
		return u.ID
	}
	return ""
}

func (s *Server) byEmailLocked(email string) *user {
	for _, u := range s.users {
		if u.Email != "" && strings.EqualFold(u.Email, email) {
			return u
		}
	}
	return nil
}

// SignInEmail is SignIn for someone who used an emailed code.
func (s *Server) SignInEmail(email string) string {
	id := s.UserIDByEmail(email)
	if id == "" {
		panic("identitytest: no account for " + email)
	}
	s.mu.Lock()
	s.users[id].EmailVerified = true
	s.mu.Unlock()
	return s.Token(id, 15*time.Minute)
}

// Revoked counts the times a person was signed out everywhere.
func (s *Server) Revoked(id string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.revoked[id]
}

// Exists reports whether the identity still exists (not deleted by unlinking).
func (s *Server) Exists(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.users[id]
	return ok
}

// SignIn is what the app gets after a person enters a right code: a 15-minute token for the
// person with this phone (creating nobody: an unknown phone panics, like a refused sign-in).
func (s *Server) SignIn(phone string) string {
	id := s.UserID(phone)
	if id == "" {
		panic("identitytest: no account for " + phone)
	}
	s.mu.Lock()
	s.users[id].PhoneVerified = true
	s.mu.Unlock()
	return s.Token(id, 15*time.Minute)
}

// Token mints a token for a person with any lifetime (negative = already expired).
func (s *Server) Token(id string, ttl time.Duration) string {
	s.mu.Lock()
	u := s.users[id]
	var teams []map[string]string
	for _, m := range s.members {
		if m.user == id {
			teams = append(teams, map[string]string{"id": m.team, "slug": s.teams[m.team][0], "role": m.role})
		}
	}
	s.mu.Unlock()
	if teams == nil {
		teams = []map[string]string{}
	}
	now := s.now()
	claims := map[string]any{
		"sub": id, "iss": s.URL, "aud": s.URL, "iat": now.Unix(), "exp": now.Add(ttl).Unix(),
		"name": u.Name, "phone": u.Phone, "phone_verified": u.PhoneVerified, "teams": teams, "email": nil,
		"email_verified": u.EmailVerified,
	}
	if u.Email != "" {
		claims["email"] = u.Email
	}
	return s.sign(claims)
}

// ForgedToken is signed by a different key (must be refused).
func (s *Server) ForgedToken(id string) string {
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	saved := s.priv
	s.priv = other
	defer func() { s.priv = saved }()
	return s.Token(id, time.Hour)
}

func (s *Server) sign(claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": s.kid, "typ": "JWT"})
	p, _ := json.Marshal(claims)
	head := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	return head + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(s.priv, []byte(head)))
}

func (s *Server) userJSON(u *user) map[string]any {
	out := map[string]any{"id": u.ID, "name": u.Name, "phone": u.Phone, "phone_verified": u.PhoneVerified, "email": nil,
		"email_verified": u.EmailVerified, "created_at": u.CreatedAt}
	if u.Email != "" {
		out["email"] = u.Email
	}
	return out
}

func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/api/auth/jwks" {
		pub := s.priv.Public().(ed25519.PublicKey)
		write(w, 200, map[string]any{"keys": []map[string]string{{"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "kid": s.kid,
			"x": base64.RawURLEncoding.EncodeToString(pub)}}})
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/internal/") {
		http.NotFound(w, r)
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+Key {
		write(w, 401, map[string]string{"error": "unauthorized"})
		return
	}
	app := r.Header.Get("X-Test-App")
	if app == "" {
		app = "app"
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/internal/"), "/")
	var body map[string]any
	_ = json.NewDecoder(r.Body).Decode(&body)
	str := func(k string) string { v, _ := body[k].(string); return v }
	s.mu.Lock()
	defer s.mu.Unlock()
	target := func() (*user, string) {
		if p := normalize(str("phone")); p != "" {
			for _, u := range s.users {
				if u.Phone == p {
					return u, p
				}
			}
			return nil, p
		}
		e := strings.ToLower(strings.TrimSpace(str("email")))
		return s.byEmailLocked(e), e
	}
	switch {
	case parts[0] == "codes" && len(parts) == 1 && r.Method == http.MethodPost:
		u, t := target()
		if t == "" {
			write(w, 400, map[string]string{"error": "a mobile number or an email is required"})
			return
		}
		if u != nil {
			s.n++
			s.codes[t] = fmt.Sprintf("%06d", 100000+s.n*7919%900000)
		}
		write(w, 202, map[string]bool{"sent": true})
	case parts[0] == "codes" && len(parts) == 2 && parts[1] == "verify":
		u, t := target()
		if u == nil || t == "" || s.codes[t] == "" || s.codes[t] != str("code") {
			write(w, 400, map[string]string{"error": "that code didn't work"})
			return
		}
		delete(s.codes, t)
		if strings.HasPrefix(t, "+") {
			u.PhoneVerified = true
		} else {
			u.EmailVerified = true
		}
		u.Apps[app] = true
		write(w, 200, map[string]any{"user": s.userJSON(u)})
	case parts[0] == "users" && len(parts) == 1 && r.Method == http.MethodPost:
		phone := normalize(str("phone"))
		if phone == "" {
			write(w, 400, map[string]string{"error": "a mobile number is required"})
			return
		}
		before := len(s.users)
		u := s.addLocked(phone, strings.TrimSpace(str("name")), str("email"), app)
		status := 200
		if len(s.users) > before {
			status = 201
		}
		write(w, status, map[string]any{"user": s.userJSON(u), "created": status == 201})
	case parts[0] == "users" && len(parts) == 1 && r.Method == http.MethodGet:
		phone := normalize(r.URL.Query().Get("phone"))
		for _, u := range s.users {
			if u.Phone == phone {
				write(w, 200, map[string]any{"user": s.userJSON(u)})
				return
			}
		}
		write(w, 404, map[string]string{"error": "not found"})
	case parts[0] == "users" && len(parts) >= 2:
		u := s.users[parts[1]]
		if u == nil {
			write(w, 404, map[string]string{"error": "not found"})
			return
		}
		switch {
		case len(parts) == 2 && r.Method == http.MethodGet:
			write(w, 200, map[string]any{"user": s.userJSON(u)})
		case len(parts) == 2 && r.Method == http.MethodPatch:
			if n := str("name"); n != "" {
				u.Name = n
			}
			if p, ok := body["phone"].(string); ok {
				p = normalize(p)
				for _, o := range s.users {
					if o.Phone == p && o.ID != u.ID {
						write(w, 409, map[string]string{"error": "that phone number belongs to someone else"})
						return
					}
				}
				if p != u.Phone {
					u.Phone, u.PhoneVerified = p, false
				}
			}
			if e, ok := body["email"].(string); ok {
				u.Email = e
			}
			if b, ok := body["brand"].(string); ok {
				u.Brand = b
			}
			write(w, 200, map[string]any{"user": s.userJSON(u)})
		case len(parts) == 3 && parts[2] == "revoke":
			s.revoked[u.ID]++
			write(w, 200, map[string]int{"sessions": 1})
		case len(parts) == 3 && parts[2] == "link" && r.Method == http.MethodDelete:
			delete(u.Apps, app)
			deleted := len(u.Apps) == 0
			if deleted {
				delete(s.users, u.ID)
			}
			write(w, 200, map[string]bool{"deleted": deleted})
		default:
			http.NotFound(w, r)
		}
	case parts[0] == "teams" && len(parts) == 1 && r.Method == http.MethodPost:
		for id, t := range s.teams {
			if t[0] == str("slug") {
				write(w, 200, map[string]any{"team": map[string]string{"id": id, "slug": t[0], "name": t[1]}, "created": false})
				return
			}
		}
		id := fmt.Sprintf("team_%d", len(s.teams)+1)
		s.teams[id] = [2]string{str("slug"), str("name")}
		write(w, 201, map[string]any{"team": map[string]string{"id": id, "slug": str("slug"), "name": str("name")}, "created": true})
	case parts[0] == "teams" && len(parts) >= 2:
		id := parts[1]
		for tid, t := range s.teams {
			if t[0] == id {
				id = tid
			}
		}
		t, ok := s.teams[id]
		if !ok {
			write(w, 404, map[string]string{"error": "not found"})
			return
		}
		if len(parts) == 2 {
			ms := []map[string]any{}
			for _, m := range s.members {
				if m.team == id {
					u := s.users[m.user]
					ms = append(ms, map[string]any{"id": u.ID, "name": u.Name, "phone": u.Phone, "role": m.role})
				}
			}
			write(w, 200, map[string]any{"team": map[string]string{"id": id, "slug": t[0], "name": t[1]}, "members": ms})
			return
		}
		uid := parts[3]
		if r.Method == http.MethodDelete {
			kept := s.members[:0]
			removed := false
			for _, m := range s.members {
				if m.team == id && m.user == uid {
					removed = true
					continue
				}
				kept = append(kept, m)
			}
			s.members = kept
			write(w, 200, map[string]bool{"removed": removed})
			return
		}
		role := str("role")
		if role != "owner" && role != "admin" && role != "agent" {
			write(w, 400, map[string]string{"error": "bad role"})
			return
		}
		if s.users[uid] == nil {
			write(w, 404, map[string]string{"error": "no such person"})
			return
		}
		for i, m := range s.members {
			if m.team == id && m.user == uid {
				s.members[i].role = role
				write(w, 200, map[string]string{"role": role})
				return
			}
		}
		s.members = append(s.members, member{team: id, user: uid, role: role})
		write(w, 200, map[string]string{"role": role})
	default:
		http.NotFound(w, r)
	}
}

func normalize(p string) string {
	p = strings.TrimSpace(p)
	if strings.HasPrefix(p, "+") && len(p) >= 9 {
		return p
	}
	d := strings.Map(func(r rune) rune {
		if r >= '0' && r <= '9' {
			return r
		}
		return -1
	}, p)
	switch {
	case len(d) == 10:
		return "+1" + d
	case len(d) == 11 && d[0] == '1':
		return "+" + d
	}
	return ""
}
