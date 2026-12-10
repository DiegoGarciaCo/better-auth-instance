package identity_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/DiegoGarciaCo/identitygo/identity"
	"github.com/DiegoGarciaCo/identitygo/identitytest"
)

func TestVerifyAndClient(t *testing.T) {
	ctx := context.Background()
	f := identitytest.New()
	defer f.Close()
	c := &identity.Client{BaseURL: f.URL, Key: identitytest.Key}
	u, created, err := c.EnsureUser(ctx, "(630) 555-0101", "Jane", "")
	if err != nil || !created || *u.Phone != "+16305550101" {
		t.Fatalf("ensure: %+v %v %v", u, created, err)
	}
	if _, created, _ = c.EnsureUser(ctx, "6305550101", "J", ""); created {
		t.Fatal("same phone created twice")
	}
	team, err := c.EnsureTeam(ctx, "atf", "Along the Fox")
	if err != nil {
		t.Fatal(err)
	}
	if err := c.SetMember(ctx, team.ID, u.ID, "owner"); err != nil {
		t.Fatal(err)
	}
	v := identity.NewVerifier(f.JWKSURL(), f.Issuer())
	tok := f.SignIn("+16305550101")
	if !identity.LooksLikeJWT(tok) || identity.LooksLikeJWT("atf_abc") {
		t.Fatal("LooksLikeJWT")
	}
	cl, err := v.Verify(ctx, tok)
	if err != nil || cl.Subject != u.ID || cl.Phone != "+16305550101" || !cl.PhoneVerified {
		t.Fatalf("verify: %+v %v", cl, err)
	}
	if m, ok := cl.Team("atf"); !ok || m.Role != "owner" {
		t.Fatalf("team: %+v", cl.Teams)
	}
	if _, err := v.Verify(ctx, f.Token(u.ID, -time.Hour)); !errors.Is(err, identity.ErrExpiredToken) {
		t.Fatalf("expired: %v", err)
	}
	if _, err := v.Verify(ctx, f.ForgedToken(u.ID)); err == nil {
		t.Fatal("forged token accepted")
	}
	if _, err := v.Verify(ctx, tok[:len(tok)-4]+"AAAA"); err == nil {
		t.Fatal("tampered token accepted")
	}
	other := identity.NewVerifier(f.JWKSURL(), "https://elsewhere.example")
	if _, err := other.Verify(ctx, tok); err == nil {
		t.Fatal("wrong issuer accepted")
	}
	if _, err := c.UpdateUser(ctx, u.ID, identity.UserPatch{Phone: ptr("+16305550199")}); err != nil {
		t.Fatal(err)
	}
	f.AddUser("+16305550188", "Sam")
	if _, err := c.UpdateUser(ctx, u.ID, identity.UserPatch{Phone: ptr("+16305550188")}); !errors.Is(err, identity.ErrConflict) {
		t.Fatalf("conflict: %v", err)
	}
	if _, err := c.UserByPhone(ctx, "+16305550000"); !errors.Is(err, identity.ErrNotFound) {
		t.Fatalf("not found: %v", err)
	}
	if deleted, err := c.Unlink(ctx, u.ID); err != nil || !deleted || f.Exists(u.ID) {
		t.Fatalf("unlink: %v %v", deleted, err)
	}
	bad := &identity.Client{BaseURL: f.URL, Key: "nope"}
	if _, _, err := bad.EnsureUser(ctx, "6305550101", "x", ""); err == nil {
		t.Fatal("bad key accepted")
	}
}

func ptr(s string) *string { return &s }

func TestCodesThroughTheInternalAPI(t *testing.T) {
	s := identitytest.New()
	defer s.Close()
	ctx := context.Background()
	c := &identity.Client{BaseURL: s.URL, Key: identitytest.Key}
	if _, _, err := c.EnsureUser(ctx, "+16305550908", "Nora", "nora@example.com"); err != nil {
		t.Fatal(err)
	}
	if err := c.SendCode(ctx, identity.CodeTo{Phone: "+16305550908"}); err != nil {
		t.Fatal(err)
	}
	if _, err := c.VerifyCode(ctx, identity.CodeTo{Phone: "+16305550908"}, "000000"); !errors.Is(err, identity.ErrBadCode) {
		t.Fatalf("wrong code: %v", err)
	}
	u, err := c.VerifyCode(ctx, identity.CodeTo{Phone: "+16305550908"}, s.CodeFor("+16305550908"))
	if err != nil || !u.PhoneVerified {
		t.Fatalf("verify: %+v %v", u, err)
	}
	if err := c.SendCode(ctx, identity.CodeTo{Email: "nora@example.com"}); err != nil {
		t.Fatal(err)
	}
	if u, err := c.VerifyCode(ctx, identity.CodeTo{Email: "nora@example.com"}, s.CodeFor("nora@example.com")); err != nil || !u.EmailVerified {
		t.Fatalf("email verify: %+v %v", u, err)
	}
}
