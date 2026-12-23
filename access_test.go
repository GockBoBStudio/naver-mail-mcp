package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

type fakeAccess struct {
	srv *httptest.Server
	key *rsa.PrivateKey
	kid string
}

func newFakeAccess(t *testing.T) *fakeAccess {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAccess{key: key, kid: "k1"}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/cdn-cgi/access/certs" {
			http.NotFound(w, r)
			return
		}
		e := big.NewInt(int64(key.E)).Bytes()
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kid": f.kid, "kty": "RSA", "alg": "RS256",
			"n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(e),
		}}})
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAccess) sign(t *testing.T, key *rsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": f.kid, "typ": "JWT"})
	c, _ := json.Marshal(claims)
	in := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(c)
	sum := sha256.Sum256([]byte(in))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return in + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func (f *fakeAccess) claims(mod func(map[string]any)) map[string]any {
	c := map[string]any{
		"iss":   f.srv.URL,
		"aud":   []string{"aud-123"},
		"exp":   time.Now().Add(10 * time.Minute).Unix(),
		"nbf":   time.Now().Add(-time.Minute).Unix(),
		"email": "Me@Example.com",
		"type":  "app",
	}
	if mod != nil {
		mod(c)
	}
	return c
}

func TestAccessVerify(t *testing.T) {
	f := newFakeAccess(t)
	v := newAccessVerifier(f.srv.URL, "aud-123", []string{"me@example.com"})
	other, _ := rsa.GenerateKey(rand.Reader, 2048)

	if email, err := v.verify(f.sign(t, f.key, f.claims(nil))); err != nil || email != "me@example.com" {
		t.Fatalf("valid token rejected: %v %q", err, email)
	}
	bad := map[string]string{
		"wrong aud":    f.sign(t, f.key, f.claims(func(c map[string]any) { c["aud"] = []string{"other-app"} })),
		"wrong issuer": f.sign(t, f.key, f.claims(func(c map[string]any) { c["iss"] = "https://evil.cloudflareaccess.com" })),
		"expired":      f.sign(t, f.key, f.claims(func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() })),
		"other email":  f.sign(t, f.key, f.claims(func(c map[string]any) { c["email"] = "friend@example.com" })),
		"no email":     f.sign(t, f.key, f.claims(func(c map[string]any) { delete(c, "email") })),
		"forged":       f.sign(t, other, f.claims(nil)),
		"garbage":      "a.b.c",
	}
	for name, tok := range bad {
		if _, err := v.verify(tok); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// 서명은 그대로 두고 본문만 바꾸면 막혀야 한다.
	tok := f.sign(t, f.key, f.claims(nil))
	p := strings.Split(tok, ".")
	c, _ := json.Marshal(f.claims(func(c map[string]any) { c["email"] = "me@example.com"; c["aud"] = "aud-123" }))
	if _, err := v.verify(p[0] + "." + base64.RawURLEncoding.EncodeToString(c) + "." + p[2]); err == nil {
		t.Error("tampered payload accepted")
	}
	// aud가 문자열 하나여도 받는다.
	if _, err := v.verify(f.sign(t, f.key, f.claims(func(c map[string]any) { c["aud"] = "aud-123" }))); err != nil {
		t.Errorf("string aud rejected: %v", err)
	}
}

func TestLoadAccess(t *testing.T) {
	t.Setenv("ACCESS_TEAM_DOMAIN", "")
	t.Setenv("ACCESS_AUD", "")
	t.Setenv("ACCESS_EMAILS", "")
	if v, err := loadAccess(); v != nil || err != nil {
		t.Fatalf("unset: %v %v", v, err)
	}
	t.Setenv("ACCESS_AUD", "x")
	if _, err := loadAccess(); err == nil {
		t.Fatal("partial config accepted")
	}
	t.Setenv("ACCESS_TEAM_DOMAIN", "team.cloudflareaccess.com/")
	t.Setenv("ACCESS_EMAILS", "a@b.c")
	v, err := loadAccess()
	if err != nil || v.team != "https://team.cloudflareaccess.com" {
		t.Fatalf("got %v %v", v, err)
	}
}

// 서버에 붙였을 때: 유효한 Access JWT면 MCP 토큰 없이도 들어가고, 바깥 Bearer 헤더가 달라도 통과한다.
// JWT가 틀리면 Bearer 토큰 확인으로 넘어간다. 주소에 넣은 토큰은 받지 않는다.
func TestAccessAuthorized(t *testing.T) {
	f := newFakeAccess(t)
	v := newAccessVerifier(f.srv.URL, "aud-123", []string{"me@example.com"})
	h := &handler{access: v}
	h.cfg.Token = "test-token-0123456789"

	req := func(jwt, bearer, path string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		if jwt != "" {
			r.Header.Set(accessHeader, jwt)
		}
		if bearer != "" {
			r.Header.Set("Authorization", "Bearer "+bearer)
		}
		return r
	}
	good := f.sign(t, f.key, f.claims(nil))
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	forged := f.sign(t, other, f.claims(nil))
	cases := []struct {
		name string
		r    *http.Request
		want bool
	}{
		{"access jwt only", req(good, "", "/mcp"), true},
		{"access jwt + oauth bearer", req(good, "cf-oauth-access-token", "/mcp"), true},
		{"forged jwt", req(forged, "", "/mcp"), false},
		{"forged jwt + wrong bearer", req(forged, "nope", "/mcp"), false},
		{"mcp token header", req("", h.cfg.Token, "/mcp"), true},
		{"mcp token path (removed)", req("", "", "/mcp/"+h.cfg.Token), false},
		{"nothing", req("", "", "/mcp"), false},
	}
	for _, c := range cases {
		if got := h.authorized(c.r); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
	// Access가 꺼져 있으면 JWT 헤더는 무시된다.
	h.access = nil
	if h.authorized(req(good, "", "/mcp")) {
		t.Error("jwt accepted with access disabled")
	}
}
