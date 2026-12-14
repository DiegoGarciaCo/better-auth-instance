package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ErrNotFound: no such person or team. ErrConflict: phone or email belongs to someone else.
var (
	ErrNotFound = errors.New("identity: not found")
	ErrConflict = errors.New("identity: conflict")
)

// User is a person in the identity service.
type User struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Phone         *string   `json:"phone"`
	PhoneVerified bool      `json:"phone_verified"`
	Email         *string   `json:"email"`
	EmailVerified bool      `json:"email_verified"`
	CreatedAt     time.Time `json:"created_at"`
}

// Member is one person on a team.
type Member struct {
	ID    string  `json:"id"`
	Name  string  `json:"name"`
	Phone *string `json:"phone"`
	Role  string  `json:"role"`
}

// TeamInfo is a team.
type TeamInfo struct {
	ID   string `json:"id"`
	Slug string `json:"slug"`
	Name string `json:"name"`
}

// Client calls the service's internal API with this app's key (SERVICE_KEYS on the service).
type Client struct {
	BaseURL string // inside Docker: http://identity:3010
	Key     string
	HTTP    *http.Client
}

// APIError is an answer the service refused, with its message.
type APIError struct {
	Status int
	Msg    string
}

func (e *APIError) Error() string { return fmt.Sprintf("identity: %d %s", e.Status, e.Msg) }

func (c *Client) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(c.BaseURL, "/")+"/internal"+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Key)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	hc := c.HTTP
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		switch resp.StatusCode {
		case http.StatusNotFound:
			return ErrNotFound
		case http.StatusConflict:
			return fmt.Errorf("%w: %s", ErrConflict, e.Error)
		}
		return &APIError{Status: resp.StatusCode, Msg: e.Error}
	}
	if out != nil {
		return json.Unmarshal(raw, out)
	}
	return nil
}

// EnsureUser creates (or finds) the person with this phone and links them to this app.
func (c *Client) EnsureUser(ctx context.Context, phone, name, email string) (User, bool, error) {
	var out struct {
		User    User `json:"user"`
		Created bool `json:"created"`
	}
	err := c.do(ctx, http.MethodPost, "/users", map[string]string{"phone": phone, "name": name, "email": email}, &out)
	return out.User, out.Created, err
}

// UserByPhone finds a person by phone (ErrNotFound when nobody has it).
func (c *Client) UserByPhone(ctx context.Context, phone string) (User, error) {
	var out struct {
		User User `json:"user"`
	}
	err := c.do(ctx, http.MethodGet, "/users?phone="+url.QueryEscape(phone), nil, &out)
	return out.User, err
}

// UserPatch changes what's set; Email "" clears it. Brand is the name this app shows the person
// (an agent's business): their sign-in emails and texts use it; "" clears it.
type UserPatch struct {
	Name  *string `json:"name,omitempty"`
	Phone *string `json:"phone,omitempty"`
	Email *string `json:"email,omitempty"`
	Brand *string `json:"brand,omitempty"`
}

// UpdateUser keeps name, phone or email current (a new phone must be verified again).
func (c *Client) UpdateUser(ctx context.Context, id string, p UserPatch) (User, error) {
	var out struct {
		User User `json:"user"`
	}
	err := c.do(ctx, http.MethodPatch, "/users/"+url.PathEscape(id), p, &out)
	return out.User, err
}

// Revoke signs the person out everywhere.
func (c *Client) Revoke(ctx context.Context, id string) error {
	return c.do(ctx, http.MethodPost, "/users/"+url.PathEscape(id)+"/revoke", nil, nil)
}

// Unlink: this app no longer uses the person; the identity is deleted when no app is left.
func (c *Client) Unlink(ctx context.Context, id string) (deleted bool, err error) {
	var out struct {
		Deleted bool `json:"deleted"`
	}
	err = c.do(ctx, http.MethodDelete, "/users/"+url.PathEscape(id)+"/link", nil, &out)
	if errors.Is(err, ErrNotFound) {
		return true, nil
	}
	return out.Deleted, err
}

// EnsureTeam creates (or finds) a team by slug.
func (c *Client) EnsureTeam(ctx context.Context, slug, name string) (TeamInfo, error) {
	var out struct {
		Team TeamInfo `json:"team"`
	}
	err := c.do(ctx, http.MethodPost, "/teams", map[string]string{"slug": slug, "name": name}, &out)
	return out.Team, err
}

// TeamMembers lists a team (by id or slug).
func (c *Client) TeamMembers(ctx context.Context, team string) (TeamInfo, []Member, error) {
	var out struct {
		Team    TeamInfo `json:"team"`
		Members []Member `json:"members"`
	}
	err := c.do(ctx, http.MethodGet, "/teams/"+url.PathEscape(team), nil, &out)
	return out.Team, out.Members, err
}

// SetMember adds the person to the team or changes their role (owner | admin | agent).
func (c *Client) SetMember(ctx context.Context, teamID, userID, role string) error {
	return c.do(ctx, http.MethodPut, "/teams/"+url.PathEscape(teamID)+"/members/"+url.PathEscape(userID), map[string]string{"role": role}, nil)
}

// RemoveMember takes the person off the team.
func (c *Client) RemoveMember(ctx context.Context, teamID, userID string) error {
	return c.do(ctx, http.MethodDelete, "/teams/"+url.PathEscape(teamID)+"/members/"+url.PathEscape(userID), nil, nil)
}

// ErrBadCode: the code was wrong, expired or used up (or nobody has that phone/email).
var ErrBadCode = errors.New("identity: that code didn't work")

// CodeTo is where a code goes: a phone (texted) or an email.
type CodeTo struct {
	Phone string `json:"phone,omitempty"`
	Email string `json:"email,omitempty"`
}

// SendCode asks the service to text or email a sign-in code to a person it knows (for an app's own
// web pages; phones use the public sign-in). Unknown people get nothing, same answer.
func (c *Client) SendCode(ctx context.Context, to CodeTo) error {
	return c.do(ctx, http.MethodPost, "/codes", to, nil)
}

// VerifyCode checks a code and returns the person (their phone or email now counts as verified).
// No identity session is made: the app's page keeps its own.
func (c *Client) VerifyCode(ctx context.Context, to CodeTo, code string) (User, error) {
	var out struct {
		User User `json:"user"`
	}
	body := struct {
		CodeTo
		Code string `json:"code"`
	}{to, code}
	err := c.do(ctx, http.MethodPost, "/codes/verify", body, &out)
	var ae *APIError
	if errors.As(err, &ae) && ae.Status == http.StatusBadRequest {
		return User{}, ErrBadCode
	}
	return out.User, err
}
