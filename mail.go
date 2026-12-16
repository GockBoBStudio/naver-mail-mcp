package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"log"
	"mime"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/emersion/go-imap"
	"github.com/emersion/go-imap/client"
	"github.com/emersion/go-message/charset"
	gmail "github.com/emersion/go-message/mail"
)

func init() {
	// EUC-KR 등 비 UTF-8 헤더·본문 디코딩 (go-message/charset가 message.CharsetReader도 설정한다).
	imap.CharsetReader = charset.Reader
}

// tlsConfig는 테스트에서 자체 서명 인증서를 쓰려고 바꿔 끼울 수 있게 변수로 둔다.
var tlsConfig = func(host string) *tls.Config { return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12} }

var quietLog = log.New(io.Discard, "", 0)

type mailer struct {
	cfg config
}

// dial은 도구 호출 하나를 위한 IMAP 연결을 연다. 호출이 끝나면 logout으로 닫는다.
func (m *mailer) dial(ctx context.Context) (*client.Client, error) {
	d := &net.Dialer{Timeout: 15 * time.Second}
	host, _, _ := net.SplitHostPort(m.cfg.IMAPAddr)
	c, err := client.DialWithDialerTLS(d, m.cfg.IMAPAddr, tlsConfig(host))
	if err != nil {
		return nil, fmt.Errorf("imap connect: %w", err)
	}
	c.Timeout = m.cfg.Timeout
	c.ErrorLog = quietLog
	// 요청이 끝나거나 시간이 넘으면 소켓도 끊는다.
	go func() {
		select {
		case <-ctx.Done():
			c.Terminate()
		case <-c.LoggedOut():
		}
	}()
	if err := c.Login(m.cfg.Email, m.cfg.Password); err != nil {
		c.Terminate()
		return nil, fmt.Errorf("imap login failed (앱 비밀번호와 IMAP 사용 설정 확인): %w", err)
	}
	return c, nil
}

func closeIMAP(c *client.Client) {
	if err := c.Logout(); err != nil {
		c.Terminate()
	}
}

func folderOr(f string) string {
	if strings.TrimSpace(f) == "" {
		return "INBOX"
	}
	return f
}

// ---- list_folders ----

func (m *mailer) listFolders(ctx context.Context) (string, error) {
	c, err := m.dial(ctx)
	if err != nil {
		return "", err
	}
	defer closeIMAP(c)

	ch := make(chan *imap.MailboxInfo, 16)
	done := make(chan error, 1)
	go func() { done <- c.List("", "*", ch) }()
	var names []string
	for mb := range ch {
		if hasAttr(mb.Attributes, imap.NoSelectAttr) {
			continue
		}
		names = append(names, mb.Name)
	}
	if err := <-done; err != nil {
		return "", err
	}

	var b strings.Builder
	for _, n := range names {
		st, err := c.Status(n, []imap.StatusItem{imap.StatusMessages, imap.StatusUnseen})
		if err != nil {
			fmt.Fprintf(&b, "%s\n", n)
			continue
		}
		fmt.Fprintf(&b, "%s\t전체 %d\t안읽음 %d\n", n, st.Messages, st.Unseen)
	}
	return b.String(), nil
}

func hasAttr(attrs []string, a string) bool {
	for _, x := range attrs {
		if strings.EqualFold(x, a) {
			return true
		}
	}
	return false
}

// ---- search_emails ----

type searchArgs struct {
	Folder     string `json:"folder"`
	From       string `json:"from"`
	To         string `json:"to"`
	Subject    string `json:"subject"`
	Text       string `json:"text"`
	Since      string `json:"since"`
	Before     string `json:"before"`
	UnreadOnly bool   `json:"unread_only"`
	Limit      int    `json:"limit"`
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

func (m *mailer) search(ctx context.Context, a searchArgs) (string, error) {
	if a.Limit <= 0 {
		a.Limit = 20
	}
	if a.Limit > 100 {
		a.Limit = 100
	}
	folder := folderOr(a.Folder)

	crit := imap.NewSearchCriteria()
	if a.Since != "" {
		t, err := time.Parse("2006-01-02", a.Since)
		if err != nil {
			return "", fmt.Errorf("since: YYYY-MM-DD 형식")
		}
		crit.Since = t
	}
	if a.Before != "" {
		t, err := time.Parse("2006-01-02", a.Before)
		if err != nil {
			return "", fmt.Errorf("before: YYYY-MM-DD 형식")
		}
		crit.Before = t
	}
	if a.UnreadOnly {
		crit.WithoutFlags = []string{imap.SeenFlag}
	}
	// ASCII 조건은 서버에서 거른다. 한글 조건은 서버 지원이 들쭉날쭉해서 아래에서 직접 거른다.
	local := map[string]string{}
	addText := func(field, v string) {
		v = strings.TrimSpace(v)
		if v == "" {
			return
		}
		if isASCII(v) {
			if field == "TEXT" {
				crit.Text = append(crit.Text, v)
			} else {
				crit.Header.Add(field, v)
			}
		} else {
			local[field] = strings.ToLower(v)
		}
	}
	addText("From", a.From)
	addText("To", a.To)
	addText("Subject", a.Subject)
	addText("TEXT", a.Text)

	c, err := m.dial(ctx)
	if err != nil {
		return "", err
	}
	defer closeIMAP(c)

	if _, err := c.Select(folder, true); err != nil {
		return "", fmt.Errorf("select %q: %w", folder, err)
	}

	// 한글 본문 검색은 서버의 UTF-8 SEARCH에 맡긴다 (본문은 직접 거르기엔 무겁다).
	if local["TEXT"] != "" {
		crit.Text = append(crit.Text, strings.TrimSpace(a.Text))
		delete(local, "TEXT")
	}
	uids, err := c.UidSearch(crit)
	if err != nil {
		return "", fmt.Errorf("search: %w", err)
	}
	sort.Slice(uids, func(i, j int) bool { return uids[i] > uids[j] })

	// 한글 헤더 조건이 있으면 최근 메일부터 봉투를 받아 직접 거른다 (최대 1000통까지).
	scan := a.Limit
	if len(local) > 0 {
		scan = 1000
	}
	if len(uids) > scan {
		uids = uids[:scan]
	}
	if len(uids) == 0 {
		return "결과 없음", nil
	}

	msgs, err := fetchEnvelopes(c, uids)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	n := 0
	for _, uid := range uids {
		msg := msgs[uid]
		if msg == nil || msg.Envelope == nil {
			continue
		}
		e := msg.Envelope
		if v := local["From"]; v != "" && !strings.Contains(strings.ToLower(addrs(e.From)), v) {
			continue
		}
		if v := local["To"]; v != "" && !strings.Contains(strings.ToLower(addrs(e.To)+addrs(e.Cc)), v) {
			continue
		}
		if v := local["Subject"]; v != "" && !strings.Contains(strings.ToLower(e.Subject), v) {
			continue
		}
		read := "안읽음"
		if hasAttr(msg.Flags, imap.SeenFlag) {
			read = "읽음"
		}
		att := ""
		if hasAttachment(msg.BodyStructure) {
			att = "\t📎"
		}
		fmt.Fprintf(&b, "uid=%d\t%s\t%s\t%s\t%s%s\n", uid, e.Date.Local().Format("2006-01-02 15:04"), read, addrs(e.From), e.Subject, att)
		n++
		if n >= a.Limit {
			break
		}
	}
	if n == 0 {
		return "결과 없음", nil
	}
	return fmt.Sprintf("folder=%s, %d건 (최신순)\n", folder, n) + b.String(), nil
}

func fetchEnvelopes(c *client.Client, uids []uint32) (map[uint32]*imap.Message, error) {
	set := new(imap.SeqSet)
	set.AddNum(uids...)
	ch := make(chan *imap.Message, 32)
	done := make(chan error, 1)
	go func() {
		done <- c.UidFetch(set, []imap.FetchItem{imap.FetchUid, imap.FetchEnvelope, imap.FetchFlags, imap.FetchBodyStructure}, ch)
	}()
	out := make(map[uint32]*imap.Message, len(uids))
	for msg := range ch {
		out[msg.Uid] = msg
	}
	return out, <-done
}

func hasAttachment(bs *imap.BodyStructure) bool {
	if bs == nil {
		return false
	}
	if strings.EqualFold(bs.Disposition, "attachment") {
		return true
	}
	for _, p := range bs.Parts {
		if hasAttachment(p) {
			return true
		}
	}
	return false
}

func addrs(list []*imap.Address) string {
	var s []string
	for _, a := range list {
		addr := a.Address()
		if a.PersonalName != "" {
			s = append(s, a.PersonalName+" <"+addr+">")
		} else {
			s = append(s, addr)
		}
	}
	return strings.Join(s, ", ")
}

// ---- read_email ----

type readArgs struct {
	UID      uint32 `json:"uid"`
	Folder   string `json:"folder"`
	MaxChars int    `json:"max_chars"`
}

func (m *mailer) read(ctx context.Context, a readArgs) (string, error) {
	if a.UID == 0 {
		return "", errors.New("uid가 필요합니다")
	}
	if a.MaxChars <= 0 {
		a.MaxChars = 20000
	}
	folder := folderOr(a.Folder)
	c, err := m.dial(ctx)
	if err != nil {
		return "", err
	}
	defer closeIMAP(c)
	if _, err := c.Select(folder, true); err != nil {
		return "", fmt.Errorf("select %q: %w", folder, err)
	}

	// BODY.PEEK이라 읽음 표시가 바뀌지 않는다.
	section := &imap.BodySectionName{Peek: true}
	set := new(imap.SeqSet)
	set.AddNum(a.UID)
	ch := make(chan *imap.Message, 1)
	done := make(chan error, 1)
	go func() {
		done <- c.UidFetch(set, []imap.FetchItem{imap.FetchUid, imap.FetchFlags, section.FetchItem()}, ch)
	}()
	var msg *imap.Message
	for x := range ch {
		msg = x
	}
	if err := <-done; err != nil {
		return "", err
	}
	if msg == nil {
		return "", fmt.Errorf("uid %d 메일이 %s에 없습니다", a.UID, folder)
	}
	r := msg.GetBody(section)
	if r == nil {
		return "", errors.New("본문을 받지 못했습니다")
	}
	return renderMessage(r, a.UID, folder, msg.Flags, a.MaxChars)
}

func renderMessage(r io.Reader, uid uint32, folder string, flags []string, maxChars int) (string, error) {
	mr, err := gmail.CreateReader(r)
	if err != nil && mr == nil {
		return "", fmt.Errorf("parse: %w", err)
	}
	h := mr.Header
	var b strings.Builder
	fmt.Fprintf(&b, "uid: %d (folder %s)\n", uid, folder)
	if d, err := h.Date(); err == nil {
		fmt.Fprintf(&b, "date: %s\n", d.Local().Format("2006-01-02 15:04 -0700"))
	}
	for _, f := range []string{"From", "To", "Cc", "Reply-To"} {
		if l, err := h.AddressList(f); err == nil && len(l) > 0 {
			var s []string
			for _, a := range l {
				if a.Name != "" {
					s = append(s, a.Name+" <"+a.Address+">")
				} else {
					s = append(s, a.Address)
				}
			}
			fmt.Fprintf(&b, "%s: %s\n", strings.ToLower(f), strings.Join(s, ", "))
		}
	}
	subj, _ := h.Subject()
	fmt.Fprintf(&b, "subject: %s\n", subj)
	if id, err := h.MessageID(); err == nil && id != "" {
		fmt.Fprintf(&b, "message-id: <%s>\n", id)
	}
	if hasAttr(flags, imap.SeenFlag) {
		b.WriteString("status: 읽음\n")
	} else {
		b.WriteString("status: 안읽음\n")
	}

	var plain, htm string
	var atts []string
	for {
		p, err := mr.NextPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			if p == nil {
				break
			}
		}
		switch ph := p.Header.(type) {
		case *gmail.InlineHeader:
			ct, _, _ := ph.ContentType()
			if ct != "text/plain" && ct != "text/html" {
				continue
			}
			data, _ := io.ReadAll(io.LimitReader(p.Body, int64(maxChars)*4+4096))
			if ct == "text/plain" && plain == "" {
				plain = string(data)
			} else if ct == "text/html" && htm == "" {
				htm = string(data)
			}
		case *gmail.AttachmentHeader:
			name, _ := ph.Filename()
			ct, _, _ := ph.ContentType()
			n, _ := io.Copy(io.Discard, p.Body)
			atts = append(atts, fmt.Sprintf("%s (%s, %s)", name, ct, humanSize(n)))
		}
	}
	body := plain
	if strings.TrimSpace(body) == "" && htm != "" {
		body = htmlToText(htm)
	}
	body = strings.TrimSpace(body)
	if utf8.RuneCountInString(body) > maxChars {
		rs := []rune(body)
		body = string(rs[:maxChars]) + fmt.Sprintf("\n…(잘림, 전체 %d자)", len(rs))
	}
	if len(atts) > 0 {
		b.WriteString("attachments:\n")
		for _, a := range atts {
			b.WriteString("  - " + a + "\n")
		}
	}
	b.WriteString("\n")
	b.WriteString(body)
	return b.String(), nil
}

func humanSize(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1fMB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.0fKB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%dB", n)
}

var (
	reDrop  = regexp.MustCompile(`(?is)<(script|style|head)[^>]*>.*?</(script|style|head)>`)
	reBreak = regexp.MustCompile(`(?i)<(br|/p|/div|/tr|/li|/h[1-6])[^>]*>`)
	reTag   = regexp.MustCompile(`(?s)<[^>]*>`)
	reSpace = regexp.MustCompile(`[ \t\r\f\v\x{00a0}]+`)
	reLines = regexp.MustCompile(`\n\s*\n\s*\n+`)
)

func htmlToText(s string) string {
	s = reDrop.ReplaceAllString(s, "")
	s = reBreak.ReplaceAllString(s, "\n")
	s = reTag.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	s = reSpace.ReplaceAllString(s, " ")
	s = reLines.ReplaceAllString(s, "\n\n")
	return s
}

// ---- mark_read ----

type markArgs struct {
	UIDs   []uint32 `json:"uids"`
	Folder string   `json:"folder"`
	Read   *bool    `json:"read"`
}

func (m *mailer) mark(ctx context.Context, a markArgs) (string, error) {
	if len(a.UIDs) == 0 {
		return "", errors.New("uids가 필요합니다")
	}
	read := a.Read == nil || *a.Read
	folder := folderOr(a.Folder)
	c, err := m.dial(ctx)
	if err != nil {
		return "", err
	}
	defer closeIMAP(c)
	if _, err := c.Select(folder, false); err != nil {
		return "", fmt.Errorf("select %q: %w", folder, err)
	}
	set := new(imap.SeqSet)
	set.AddNum(a.UIDs...)
	var op imap.FlagsOp = imap.AddFlags
	if !read {
		op = imap.RemoveFlags
	}
	if err := c.UidStore(set, imap.FormatFlagsOp(op, true), []interface{}{imap.SeenFlag}, nil); err != nil {
		return "", err
	}
	state := "읽음"
	if !read {
		state = "안읽음"
	}
	return fmt.Sprintf("%d통을 %s으로 표시했습니다", len(a.UIDs), state), nil
}

// ---- send_email ----

type sendArgs struct {
	To          []string `json:"to"`
	Cc          []string `json:"cc"`
	Bcc         []string `json:"bcc"`
	Subject     string   `json:"subject"`
	Body        string   `json:"body"`
	ReplyToUID  uint32   `json:"reply_to_uid"`
	ReplyFolder string   `json:"reply_folder"`
}

func parseAddrs(list []string) ([]*mail.Address, error) {
	var out []*mail.Address
	for _, s := range list {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		a, err := mail.ParseAddress(s)
		if err != nil {
			return nil, fmt.Errorf("주소 %q: %w", s, err)
		}
		out = append(out, a)
	}
	return out, nil
}

func fmtAddrs(list []*mail.Address) string {
	var s []string
	for _, a := range list {
		s = append(s, a.String()) // net/mail이 이름을 RFC 2047로 인코딩한다
	}
	return strings.Join(s, ", ")
}

func (m *mailer) send(ctx context.Context, a sendArgs) (string, error) {
	to, err := parseAddrs(a.To)
	if err != nil {
		return "", err
	}
	cc, err := parseAddrs(a.Cc)
	if err != nil {
		return "", err
	}
	bcc, err := parseAddrs(a.Bcc)
	if err != nil {
		return "", err
	}
	if len(to) == 0 {
		return "", errors.New("to가 비었습니다")
	}
	if len(to)+len(cc)+len(bcc) > 50 {
		return "", errors.New("받는 사람은 50명까지")
	}
	subject := strings.ReplaceAll(strings.ReplaceAll(a.Subject, "\r", ""), "\n", " ")

	var inReplyTo, references string
	if a.ReplyToUID != 0 {
		irt, refs, origSubj, err := m.replyHeaders(ctx, folderOr(a.ReplyFolder), a.ReplyToUID)
		if err != nil {
			return "", fmt.Errorf("답장 대상 읽기: %w", err)
		}
		inReplyTo, references = irt, refs
		if subject == "" {
			subject = origSubj
		}
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(subject)), "re:") {
			subject = "Re: " + subject
		}
	}

	from := &mail.Address{Name: m.cfg.Name, Address: m.cfg.Email}
	var buf bytes.Buffer
	hdr := func(k, v string) { fmt.Fprintf(&buf, "%s: %s\r\n", k, v) }
	hdr("From", from.String())
	hdr("To", fmtAddrs(to))
	if len(cc) > 0 {
		hdr("Cc", fmtAddrs(cc))
	}
	hdr("Subject", mime.BEncoding.Encode("UTF-8", subject))
	hdr("Date", time.Now().Format(time.RFC1123Z))
	hdr("Message-ID", newMessageID(m.cfg.Email))
	if inReplyTo != "" {
		hdr("In-Reply-To", inReplyTo)
		hdr("References", strings.TrimSpace(references+" "+inReplyTo))
	}
	hdr("MIME-Version", "1.0")
	hdr("Content-Type", "text/plain; charset=UTF-8")
	hdr("Content-Transfer-Encoding", "base64")
	buf.WriteString("\r\n")
	body := strings.ReplaceAll(a.Body, "\r\n", "\n")
	body = strings.ReplaceAll(body, "\n", "\r\n")
	enc := base64.StdEncoding.EncodeToString([]byte(body))
	for len(enc) > 76 {
		buf.WriteString(enc[:76] + "\r\n")
		enc = enc[76:]
	}
	buf.WriteString(enc + "\r\n")

	var rcpt []string
	for _, l := range [][]*mail.Address{to, cc, bcc} {
		for _, x := range l {
			rcpt = append(rcpt, x.Address)
		}
	}
	if err := m.smtpSend(ctx, rcpt, buf.Bytes()); err != nil {
		return "", err
	}
	return fmt.Sprintf("보냈습니다: %q → %s", subject, strings.Join(rcpt, ", ")), nil
}

func newMessageID(from string) string {
	var r [12]byte
	_, _ = rand.Read(r[:])
	domain := "naver.com"
	if i := strings.LastIndex(from, "@"); i >= 0 {
		domain = from[i+1:]
	}
	return fmt.Sprintf("<%d.%s@%s>", time.Now().UnixNano(), hex.EncodeToString(r[:]), domain)
}

func (m *mailer) replyHeaders(ctx context.Context, folder string, uid uint32) (inReplyTo, refs, subject string, err error) {
	c, err := m.dial(ctx)
	if err != nil {
		return
	}
	defer closeIMAP(c)
	if _, err = c.Select(folder, true); err != nil {
		return
	}
	section := &imap.BodySectionName{Peek: true, BodyPartName: imap.BodyPartName{
		Specifier: imap.HeaderSpecifier, Fields: []string{"MESSAGE-ID", "REFERENCES"},
	}}
	set := new(imap.SeqSet)
	set.AddNum(uid)
	ch := make(chan *imap.Message, 1)
	done := make(chan error, 1)
	go func() {
		done <- c.UidFetch(set, []imap.FetchItem{imap.FetchEnvelope, section.FetchItem()}, ch)
	}()
	var msg *imap.Message
	for x := range ch {
		msg = x
	}
	if err = <-done; err != nil {
		return
	}
	if msg == nil {
		err = fmt.Errorf("uid %d 메일이 없습니다", uid)
		return
	}
	if msg.Envelope != nil {
		subject = msg.Envelope.Subject
		if id := msg.Envelope.MessageId; id != "" {
			inReplyTo = id
		}
	}
	if r := msg.GetBody(section); r != nil {
		tp := textproto.NewReader(bufio.NewReader(r))
		if h, e := tp.ReadMIMEHeader(); e == nil || len(h) > 0 {
			if v := h.Get("Message-Id"); v != "" {
				inReplyTo = strings.TrimSpace(v)
			}
			refs = strings.Join(strings.Fields(h.Get("References")), " ")
		}
	}
	return
}

func (m *mailer) smtpSend(ctx context.Context, rcpt []string, msg []byte) error {
	host, _, _ := net.SplitHostPort(m.cfg.SMTPAddr)
	d := &tls.Dialer{NetDialer: &net.Dialer{Timeout: 15 * time.Second}, Config: tlsConfig(host)}
	conn, err := d.DialContext(ctx, "tcp", m.cfg.SMTPAddr)
	if err != nil {
		return fmt.Errorf("smtp connect: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(60 * time.Second))
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if err := c.Auth(smtp.PlainAuth("", m.cfg.Email, m.cfg.Password, host)); err != nil {
		return fmt.Errorf("smtp login failed: %w", err)
	}
	if err := c.Mail(m.cfg.Email); err != nil {
		return err
	}
	for _, r := range rcpt {
		if err := c.Rcpt(r); err != nil {
			return fmt.Errorf("rcpt %s: %w", r, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}
