package main

// Cloudflare Access 로그인 확인.
//
// 커넥터가 Cloudflare Access(관리형 OAuth)로 로그인해 들어오면, Access는 요청에
// Cf-Access-Jwt-Assertion 헤더(RS256 JWT)를 붙여 보낸다. 여기서 그 서명과
// 발급자(팀 도메인), 대상(AUD, 이 앱의 태그), 만료, 이메일을 직접 확인한다.
// 터널만 믿지 않고 서버에서도 확인하므로, 집 안에서 포트로 바로 들어와도 위조할 수 없다.
//
// 설정 (셋 다 있어야 켜진다):
//   ACCESS_TEAM_DOMAIN  예: https://5gockbob.cloudflareaccess.com
//   ACCESS_AUD          Access 앱의 Application Audience (AUD) 태그
//   ACCESS_EMAILS       들여보낼 이메일, 쉼표로 구분

import (
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const accessHeader = "Cf-Access-Jwt-Assertion"

type accessVerifier struct {
	team   string // https://<team>.cloudflareaccess.com (끝 / 없음)
	aud    string
	emails map[string]bool
	client *http.Client
	now    func() time.Time

	mu        sync.Mutex
	keys      map[string]*rsa.PublicKey
	fetchedAt time.Time
}

// loadAccess는 환경 변수로 검증기를 만든다. 설정이 없으면 nil(꺼짐)이다.
func loadAccess() (*accessVerifier, error) {
	team := strings.TrimRight(strings.TrimSpace(os.Getenv("ACCESS_TEAM_DOMAIN")), "/")
	aud := strings.TrimSpace(os.Getenv("ACCESS_AUD"))
	emails := strings.TrimSpace(os.Getenv("ACCESS_EMAILS"))
	if team == "" && aud == "" && emails == "" {
		return nil, nil
	}
	if team == "" || aud == "" || emails == "" {
		return nil, errors.New("ACCESS_TEAM_DOMAIN, ACCESS_AUD, ACCESS_EMAILS must all be set")
	}
	if !strings.HasPrefix(team, "https://") {
		team = "https://" + team
	}
	return newAccessVerifier(team, aud, strings.Split(emails, ",")), nil
}

func newAccessVerifier(team, aud string, emails []string) *accessVerifier {
	v := &accessVerifier{
		team:   team,
		aud:    aud,
		emails: map[string]bool{},
		client: &http.Client{Timeout: 10 * time.Second},
		now:    time.Now,
	}
	for _, e := range emails {
		if e = strings.ToLower(strings.TrimSpace(e)); e != "" {
			v.emails[e] = true
		}
	}
	return v
}

type accessClaims struct {
	Iss   string          `json:"iss"`
	Aud   json.RawMessage `json:"aud"`
	Exp   int64           `json:"exp"`
	Nbf   int64           `json:"nbf"`
	Email string          `json:"email"`
	Type  string          `json:"type"`
}

func (c accessClaims) audiences() []string {
	var many []string
	if json.Unmarshal(c.Aud, &many) == nil {
		return many
	}
	var one string
	if json.Unmarshal(c.Aud, &one) == nil {
		return []string{one}
	}
	return nil
}

// verify는 JWT가 이 앱에 대해 Access가 발급한 유효한 로그인이면 이메일을 돌려준다.
func (v *accessVerifier) verify(token string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errors.New("malformed jwt")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := decodeSeg(parts[0], &hdr); err != nil {
		return "", err
	}
	if hdr.Alg != "RS256" {
		return "", fmt.Errorf("unexpected alg %q", hdr.Alg)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errors.New("bad signature encoding")
	}
	key, err := v.key(hdr.Kid)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(key, crypto.SHA256, sum[:], sig); err != nil {
		return "", errors.New("bad signature")
	}

	var c accessClaims
	if err := decodeSeg(parts[1], &c); err != nil {
		return "", err
	}
	if c.Iss != v.team {
		return "", errors.New("wrong issuer")
	}
	okAud := false
	for _, a := range c.audiences() {
		if a == v.aud {
			okAud = true
		}
	}
	if !okAud {
		return "", errors.New("wrong audience")
	}
	now := v.now().Unix()
	const leeway = 60
	if c.Exp == 0 || now > c.Exp+leeway {
		return "", errors.New("expired")
	}
	if c.Nbf != 0 && now+leeway < c.Nbf {
		return "", errors.New("not yet valid")
	}
	email := strings.ToLower(c.Email)
	if email == "" || !v.emails[email] {
		return "", errors.New("email not allowed")
	}
	return email, nil
}

func decodeSeg(seg string, out any) error {
	b, err := base64.RawURLEncoding.DecodeString(seg)
	if err != nil {
		return errors.New("bad jwt encoding")
	}
	if err := json.Unmarshal(b, out); err != nil {
		return errors.New("bad jwt json")
	}
	return nil
}

// key는 kid에 맞는 공개키를 준다. 처음 보는 kid면 인증서를 다시 받는다 (키 교체 대비, 최소 30초 간격).
func (v *accessVerifier) key(kid string) (*rsa.PublicKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if k, ok := v.keys[kid]; ok && v.now().Sub(v.fetchedAt) < 24*time.Hour {
		return k, nil
	}
	if !v.fetchedAt.IsZero() && v.now().Sub(v.fetchedAt) < 30*time.Second {
		if k, ok := v.keys[kid]; ok {
			return k, nil
		}
		return nil, errors.New("unknown key id")
	}
	keys, err := v.fetchKeys()
	if err != nil {
		if k, ok := v.keys[kid]; ok {
			return k, nil
		}
		return nil, err
	}
	v.keys, v.fetchedAt = keys, v.now()
	if k, ok := keys[kid]; ok {
		return k, nil
	}
	return nil, errors.New("unknown key id")
}

func (v *accessVerifier) fetchKeys() (map[string]*rsa.PublicKey, error) {
	resp, err := v.client.Get(v.team + "/cdn-cgi/access/certs")
	if err != nil {
		return nil, fmt.Errorf("fetch access certs: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch access certs: HTTP %d", resp.StatusCode)
	}
	var set struct {
		Keys []struct {
			Kid string `json:"kid"`
			Kty string `json:"kty"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(nil, resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("parse access certs: %w", err)
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range set.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		ei := 0
		for _, b := range e {
			ei = ei<<8 | int(b)
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: ei}
	}
	if len(keys) == 0 {
		return nil, errors.New("no access keys")
	}
	return keys, nil
}
