package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/backend"
	"github.com/emersion/go-imap/backend/memory"
	imapserver "github.com/emersion/go-imap/server"
	"github.com/emersion/go-sasl"
	"github.com/emersion/go-smtp"
)

func selfSigned(t *testing.T) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"127.0.0.1", "localhost"},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// aliasBackend는 메모리 백엔드의 "username" 계정을 메일 주소로도 로그인되게 한다.
type aliasBackend struct{ *memory.Backend }

func (b aliasBackend) Login(ci *imap.ConnInfo, u, p string) (backend.User, error) {
	return b.Backend.Login(ci, strings.TrimSuffix(u, "@naver.com"), p)
}

// ---- fake SMTP ----

type smtpBackend struct {
	mu   sync.Mutex
	rcpt []string
	data []byte
}

type smtpSession struct{ be *smtpBackend }

func (b *smtpBackend) NewSession(_ *smtp.Conn) (smtp.Session, error) { return &smtpSession{b}, nil }
func (s *smtpSession) AuthMechanisms() []string                      { return []string{sasl.Plain} }
func (s *smtpSession) Auth(string) (sasl.Server, error) {
	return sasl.NewPlainServer(func(_, u, p string) error {
		if u == "username@naver.com" && p == "password" {
			return nil
		}
		return errors.New("bad auth")
	}), nil
}
func (s *smtpSession) Mail(string, *smtp.MailOptions) error { return nil }
func (s *smtpSession) Rcpt(to string, _ *smtp.RcptOptions) error {
	s.be.mu.Lock()
	s.be.rcpt = append(s.be.rcpt, to)
	s.be.mu.Unlock()
	return nil
}
func (s *smtpSession) Data(r io.Reader) error {
	b, _ := io.ReadAll(r)
	s.be.mu.Lock()
	s.be.data = b
	s.be.mu.Unlock()
	return nil
}
func (s *smtpSession) Reset()        {}
func (s *smtpSession) Logout() error { return nil }

func setup(t *testing.T) (*httptest.Server, *smtpBackend) {
	cert := selfSigned(t)
	tlsConfig = func(string) *tls.Config { return &tls.Config{InsecureSkipVerify: true} }

	// IMAP (메모리 백엔드)
	be := memory.New()
	u, _ := be.Login(nil, "username", "password")
	inbox, _ := u.GetMailbox("INBOX")
	euckr := "From: =?UTF-8?B?7ZmN6ri464+Z?= <hong@example.com>\r\nTo: username@naver.com\r\nSubject: =?EUC-KR?B?ud2wob/2v+QgyLjAxyC+yLDH?=\r\nDate: Thu, 17 Dec 2026 09:00:00 +0900\r\nMessage-ID: <abc@example.com>\r\nContent-Type: text/plain; charset=EUC-KR\r\n\r\n" + string([]byte{0xbe, 0xc8, 0xb3, 0xe7, 0xc7, 0xcf, 0xbc, 0xbc, 0xbf, 0xe4}) + "\r\n"
	if err := inbox.CreateMessage(nil, time.Now(), bytes.NewBufferString(euckr)); err != nil {
		t.Fatal(err)
	}
	htmlMsg := "From: Shop <shop@example.com>\r\nTo: username@naver.com\r\nSubject: =?UTF-8?B?7KO866y4IO2ZleyduA==?=\r\nDate: Thu, 17 Dec 2026 10:00:00 +0900\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n--XX\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n<html><style>p{}</style><p>주문&amp;배송</p><br>감사합니다</html>\r\n--XX\r\nContent-Type: application/pdf\r\nContent-Disposition: attachment; filename=\"invoice.pdf\"\r\n\r\nPDFDATA\r\n--XX--\r\n"
	if err := inbox.CreateMessage(nil, time.Now(), bytes.NewBufferString(htmlMsg)); err != nil {
		t.Fatal(err)
	}
	is := imapserver.New(aliasBackend{be})
	is.AllowInsecureAuth = true
	il, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	go is.Serve(il)
	t.Cleanup(func() { is.Close() })

	// SMTP
	sb := &smtpBackend{}
	ss := smtp.NewServer(sb)
	ss.Domain = "localhost"
	ss.AllowInsecureAuth = true
	sl, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	go ss.Serve(sl)
	t.Cleanup(func() { ss.Close() })

	cfg := config{Email: "username@naver.com", Password: "password", Name: "오곡밥", Token: "test-token-1234567890",
		IMAPAddr: il.Addr().String(), SMTPAddr: sl.Addr().String(), Timeout: 10 * time.Second}
	hs := httptest.NewServer(newMux(cfg))
	t.Cleanup(hs.Close)
	return hs, sb
}

func rpc(t *testing.T, url, auth string, body string) (int, map[string]any) {
	req, _ := http.NewRequest("POST", url, strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if auth != "" {
		req.Header.Set("Authorization", "Bearer "+auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func call(t *testing.T, url, tool, args string) (string, bool) {
	code, out := rpc(t, url, "test-token-1234567890", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"`+tool+`","arguments":`+args+`}}`)
	if code != 200 {
		t.Fatalf("%s: http %d", tool, code)
	}
	res, ok := out["result"].(map[string]any)
	if !ok {
		t.Fatalf("%s: %v", tool, out)
	}
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	return text, res["isError"].(bool)
}

func TestMCP(t *testing.T) {
	hs, sb := setup(t)
	url := hs.URL + "/mcp"

	if code, _ := rpc(t, url, "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); code != 401 {
		t.Fatalf("no auth: want 401, got %d", code)
	}
	if code, _ := rpc(t, url, "wrong-token-xxxxxxxxx", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); code != 401 {
		t.Fatalf("bad auth: want 401, got %d", code)
	}
	// 주소에 토큰을 넣는 방식은 받지 않는다.
	if code, _ := rpc(t, hs.URL+"/mcp/test-token-1234567890", "", `{"jsonrpc":"2.0","id":1,"method":"ping"}`); code == 200 {
		t.Fatalf("path token accepted")
	}

	_, out := rpc(t, url, "test-token-1234567890", `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	if v := out["result"].(map[string]any)["protocolVersion"]; v != "2025-06-18" {
		t.Fatalf("version %v", v)
	}
	if code, _ := rpc(t, url, "test-token-1234567890", `{"jsonrpc":"2.0","method":"notifications/initialized"}`); code != 202 {
		t.Fatalf("notification: %d", code)
	}
	_, out = rpc(t, url, "test-token-1234567890", `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	if n := len(out["result"].(map[string]any)["tools"].([]any)); n != 5 {
		t.Fatalf("tools %d", n)
	}

	text, isErr := call(t, url, "list_folders", `{}`)
	t.Log(text)
	if isErr || !strings.Contains(text, "INBOX") {
		t.Fatal(text)
	}

	text, isErr = call(t, url, "search_emails", `{}`)
	t.Log(text)
	if isErr || !strings.Contains(text, "홍길동") || !strings.Contains(text, "주문 확인") || !strings.Contains(text, "📎") {
		t.Fatal(text)
	}
	text, _ = call(t, url, "search_emails", `{"subject":"반가"}`)
	if !strings.Contains(text, "반가") || strings.Contains(text, "주문") {
		t.Fatal("korean subject filter: " + text)
	}
	text, _ = call(t, url, "search_emails", `{"from":"shop@"}`)
	if !strings.Contains(text, "주문") || strings.Contains(text, "홍길동") {
		t.Fatal("ascii from filter: " + text)
	}
	text, _ = call(t, url, "search_emails", `{"unread_only":true}`)
	if strings.Contains(text, "little message") {
		t.Fatal("unread filter: " + text)
	}

	// uid 찾기
	var hongUID, shopUID string
	text, _ = call(t, url, "search_emails", `{}`)
	for _, l := range strings.Split(text, "\n") {
		if strings.Contains(l, "홍길동") {
			hongUID = strings.TrimPrefix(strings.Fields(l)[0], "uid=")
		}
		if strings.Contains(l, "주문") {
			shopUID = strings.TrimPrefix(strings.Fields(l)[0], "uid=")
		}
	}

	text, isErr = call(t, url, "read_email", `{"uid":`+hongUID+`}`)
	t.Log(text)
	if isErr || !strings.Contains(text, "안녕하세요") || !strings.Contains(text, "status: 안읽음") {
		t.Fatal(text)
	}
	text, isErr = call(t, url, "read_email", `{"uid":`+shopUID+`}`)
	t.Log(text)
	if isErr || !strings.Contains(text, "주문&배송") || strings.Contains(text, "<p>") || !strings.Contains(text, "invoice.pdf") {
		t.Fatal(text)
	}

	text, isErr = call(t, url, "mark_read", `{"uids":[`+hongUID+`]}`)
	if isErr {
		t.Fatal(text)
	}
	text, _ = call(t, url, "read_email", `{"uid":`+hongUID+`}`)
	if !strings.Contains(text, "status: 읽음") {
		t.Fatal("mark_read: " + text)
	}

	text, isErr = call(t, url, "send_email", `{"to":["홍길동 <hong@example.com>"],"bcc":["me@example.com"],"subject":"","body":"네 반갑습니다\n오곡밥","reply_to_uid":`+hongUID+`}`)
	t.Log(text)
	if isErr {
		t.Fatal(text)
	}
	sb.mu.Lock()
	data := string(sb.data)
	rc := strings.Join(sb.rcpt, ",")
	sb.mu.Unlock()
	t.Log(data)
	if rc != "hong@example.com,me@example.com" || !strings.Contains(data, "In-Reply-To: <abc@example.com>") || strings.Contains(data, "Bcc") || !strings.Contains(data, "Subject: =?UTF-8?b?") {
		t.Fatalf("smtp: rcpt=%s\n%s", rc, data)
	}

	text, isErr = call(t, url, "read_email", `{"uid":99999}`)
	if !isErr {
		t.Fatal("missing uid should error: " + text)
	}
	_, out = rpc(t, url, "test-token-1234567890", `{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"nope","arguments":{}}}`)
	if out["error"] == nil {
		t.Fatal("unknown tool should be rpc error")
	}
	_ = imap.SeenFlag
}

func TestBadLogin(t *testing.T) {
	hs, _ := setup(t)
	_ = hs
	cert := selfSigned(t)
	be := memory.New()
	is := imapserver.New(be)
	is.AllowInsecureAuth = true
	il, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	go is.Serve(il)
	defer is.Close()
	cfg := config{Email: "username", Password: "nope", Token: "test-token-1234567890", IMAPAddr: il.Addr().String(), Timeout: 5 * time.Second}
	s := httptest.NewServer(newMux(cfg))
	defer s.Close()
	text, isErr := call(t, s.URL+"/mcp", "list_folders", `{}`)
	if !isErr || !strings.Contains(text, "login failed") {
		t.Fatal(text)
	}
}
