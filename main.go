// naver-mail-mcp: 1인용 네이버 메일 MCP 서버.
//
// 가벼움이 최우선이다.
//   - 표준 라이브러리 HTTP + 손으로 쓴 JSON-RPC (MCP SDK 없음)
//   - Streamable HTTP의 stateless 모드: 세션·SSE·백그라운드 고루틴 없음
//   - IMAP/SMTP 연결은 도구 호출 때만 열고 바로 닫는다 (상시 연결·폴링 없음)
//   - 대기 중에는 HTTP 리스너 하나만 남는다
package main

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"
)

const serverName = "naver-mail-mcp"

var version = "dev"

type config struct {
	Email    string
	Password string
	Name     string
	Token    string
	Addr     string
	IMAPAddr string
	SMTPAddr string
	Timeout  time.Duration
	// Cloudflare Access 로그인 확인 (ACCESS_* 환경 변수가 없으면 nil, 꺼짐)
	Access *accessVerifier
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func loadConfig() config {
	return config{
		Email:    env("NAVER_EMAIL", ""),
		Password: os.Getenv("NAVER_APP_PASSWORD"),
		Name:     env("NAVER_NAME", ""),
		Token:    os.Getenv("MCP_TOKEN"),
		Addr:     env("LISTEN_ADDR", ":8080"),
		IMAPAddr: env("IMAP_ADDR", "imap.naver.com:993"),
		SMTPAddr: env("SMTP_ADDR", "smtp.naver.com:465"),
		Timeout:  30 * time.Second,
	}
}

func main() {
	health := flag.Bool("healthcheck", false, "GET /healthz on LISTEN_ADDR and exit 0/1 (for docker healthcheck)")
	flag.Parse()
	cfg := loadConfig()

	// distroless에는 tzdata가 없다. TZ가 없으면 한국 시간으로 보여 준다 (tzdata 임베드 없이).
	if os.Getenv("TZ") == "" {
		time.Local = time.FixedZone("KST", 9*3600)
	}

	if *health {
		os.Exit(healthcheck(cfg.Addr))
	}

	// 작은 힙에서 GC가 일찍 돌게 해 RSS를 낮게 유지한다 (GOMEMLIMIT 환경변수가 있으면 그것을 따른다).
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(24 << 20)
	}

	if len(cfg.Token) < 16 {
		log.Fatal("MCP_TOKEN must be set (16+ chars)")
	}
	if cfg.Email == "" || cfg.Password == "" {
		log.Fatal("NAVER_EMAIL and NAVER_APP_PASSWORD must be set")
	}
	access, err := loadAccess()
	if err != nil {
		log.Fatal(err)
	}
	cfg.Access = access
	if access != nil {
		log.Printf("cloudflare access login on (team %s)", access.team)
	}

	srv := &http.Server{
		Addr:              cfg.Addr,
		Handler:           newMux(cfg),
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
	}()

	log.Printf("%s %s listening on %s", serverName, version, cfg.Addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func healthcheck(addr string) int {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return 1
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	c := http.Client{Timeout: 3 * time.Second}
	resp, err := c.Get("http://" + net.JoinHostPort(host, port) + "/healthz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		return 1
	}
	return 0
}

func newMux(cfg config) http.Handler {
	h := &handler{cfg: cfg, access: cfg.Access}
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	// 헤더를 못 넣는 클라이언트(예: claude.ai 커스텀 커넥터)를 위해 /mcp/<토큰> 경로도 받는다.
	mux.HandleFunc("/mcp", h.serveMCP)
	mux.HandleFunc("/mcp/", h.serveMCP)
	return mux
}

type handler struct {
	cfg    config
	access *accessVerifier
}

// authorized는 두 가지 로그인을 받는다.
//  1. Cloudflare Access(관리형 OAuth)로 들어온 요청: Cf-Access-Jwt-Assertion을 서명까지 확인한다.
//     이때 Authorization 헤더에는 Access가 준 OAuth 토큰이 그대로 올 수 있으므로 JWT를 먼저 본다.
//  2. 예전 방식: Authorization: Bearer <MCP_TOKEN> 또는 /mcp/<MCP_TOKEN> 경로.
func (h *handler) authorized(r *http.Request) bool {
	if h.access != nil {
		if jwt := r.Header.Get(accessHeader); jwt != "" {
			_, err := h.access.verify(jwt)
			if err == nil {
				return true
			}
			log.Printf("access jwt rejected: %v", err)
		}
	}
	var got string
	if a := r.Header.Get("Authorization"); strings.HasPrefix(a, "Bearer ") {
		got = strings.TrimPrefix(a, "Bearer ")
	} else if p := strings.TrimPrefix(r.URL.Path, "/mcp/"); p != r.URL.Path {
		got = p
	}
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(h.cfg.Token)) == 1
}

// ---- JSON-RPC / MCP ----

type rpcReq struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcErr struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcResp struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  any             `json:"result,omitempty"`
	Error   *rpcErr         `json:"error,omitempty"`
}

var supportedVersions = []string{"2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"}

func (h *handler) serveMCP(w http.ResponseWriter, r *http.Request) {
	if !h.authorized(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	switch r.Method {
	case http.MethodPost:
	case http.MethodDelete:
		w.WriteHeader(http.StatusOK) // stateless: 지울 세션이 없다
		return
	default:
		// stateless 서버라 GET SSE 스트림을 열지 않는다.
		w.Header().Set("Allow", "POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	body := http.MaxBytesReader(w, r.Body, 12<<20)
	var raw json.RawMessage
	if err := json.NewDecoder(body).Decode(&raw); err != nil {
		writeJSON(w, rpcResp{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcErr{-32700, "parse error"}})
		return
	}

	// 배치(배열)도 받는다 (2025-03-26 스펙).
	if t := strings.TrimSpace(string(raw)); strings.HasPrefix(t, "[") {
		var reqs []rpcReq
		if err := json.Unmarshal(raw, &reqs); err != nil {
			writeJSON(w, rpcResp{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcErr{-32700, "parse error"}})
			return
		}
		var out []rpcResp
		for _, q := range reqs {
			if resp, ok := h.dispatch(r.Context(), q); ok {
				out = append(out, resp)
			}
		}
		if len(out) == 0 {
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeJSON(w, out)
		return
	}

	var q rpcReq
	if err := json.Unmarshal(raw, &q); err != nil {
		writeJSON(w, rpcResp{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcErr{-32600, "invalid request"}})
		return
	}
	resp, ok := h.dispatch(r.Context(), q)
	if !ok {
		w.WriteHeader(http.StatusAccepted) // notification / response
		return
	}
	writeJSON(w, resp)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// dispatch는 응답이 필요 없으면(알림) ok=false를 돌려준다.
func (h *handler) dispatch(ctx context.Context, q rpcReq) (rpcResp, bool) {
	if len(q.ID) == 0 || string(q.ID) == "null" || q.Method == "" {
		return rpcResp{}, false
	}
	resp := rpcResp{JSONRPC: "2.0", ID: q.ID}
	switch q.Method {
	case "initialize":
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		_ = json.Unmarshal(q.Params, &p)
		ver := supportedVersions[0]
		for _, v := range supportedVersions {
			if v == p.ProtocolVersion {
				ver = v
			}
		}
		resp.Result = map[string]any{
			"protocolVersion": ver,
			"capabilities":    map[string]any{"tools": map[string]any{}},
			"serverInfo":      map[string]any{"name": serverName, "version": version},
			"instructions":    "네이버 메일(" + h.cfg.Email + ") 한 계정을 다룬다. 메일을 보내기 전에는 받는 사람과 내용을 사용자에게 확인받는다.",
		}
	case "ping":
		resp.Result = map[string]any{}
	case "tools/list":
		resp.Result = map[string]any{"tools": toolDefs}
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
		}
		if err := json.Unmarshal(q.Params, &p); err != nil {
			resp.Error = &rpcErr{-32602, "invalid params"}
			break
		}
		if len(p.Arguments) == 0 {
			p.Arguments = json.RawMessage("{}")
		}
		cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
		text, err := h.callTool(cctx, p.Name, p.Arguments)
		cancel()
		if errors.Is(err, errUnknownTool) {
			resp.Error = &rpcErr{-32602, "unknown tool: " + p.Name}
			break
		}
		isErr := err != nil
		if isErr {
			text = "error: " + err.Error()
		}
		resp.Result = map[string]any{
			"content": []map[string]any{{"type": "text", "text": text}},
			"isError": isErr,
		}
	default:
		resp.Error = &rpcErr{-32601, "method not found: " + q.Method}
	}
	return resp, true
}

var errUnknownTool = errors.New("unknown tool")

func (h *handler) callTool(ctx context.Context, name string, args json.RawMessage) (string, error) {
	m := &mailer{cfg: h.cfg}
	switch name {
	case "list_folders":
		return m.listFolders(ctx)
	case "search_emails":
		var a searchArgs
		if err := json.Unmarshal(args, &a); err != nil {
			return "", fmt.Errorf("bad arguments: %w", err)
		}
		return m.search(ctx, a)
	case "read_email":
		var a readArgs
		if err := json.Unmarshal(args, &a); err != nil {
			return "", fmt.Errorf("bad arguments: %w", err)
		}
		return m.read(ctx, a)
	case "mark_read":
		var a markArgs
		if err := json.Unmarshal(args, &a); err != nil {
			return "", fmt.Errorf("bad arguments: %w", err)
		}
		return m.mark(ctx, a)
	case "send_email":
		var a sendArgs
		if err := json.Unmarshal(args, &a); err != nil {
			return "", fmt.Errorf("bad arguments: %w", err)
		}
		return m.send(ctx, a)
	}
	return "", errUnknownTool
}

func obj(props map[string]any, required ...string) map[string]any {
	o := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		o["required"] = required
	}
	return o
}

var (
	folderProp = map[string]any{"type": "string", "description": "폴더 이름. 기본 INBOX. list_folders의 이름을 그대로 쓴다 (예: 보낸메일함)."}
	ro         = map[string]any{"readOnlyHint": true, "openWorldHint": true}
)

var toolDefs = []map[string]any{
	{
		"name":        "list_folders",
		"description": "메일 폴더 목록과 폴더별 전체/안 읽은 메일 수.",
		"inputSchema": obj(map[string]any{}),
		"annotations": ro,
	},
	{
		"name":        "search_emails",
		"description": "메일 검색. 최신순으로 uid, 날짜, 보낸 사람, 제목, 읽음 여부를 돌려준다. 조건을 비우면 최근 메일.",
		"inputSchema": obj(map[string]any{
			"folder":      folderProp,
			"from":        map[string]any{"type": "string", "description": "보낸 사람 이름/주소 일부"},
			"to":          map[string]any{"type": "string", "description": "받는 사람 이름/주소 일부"},
			"subject":     map[string]any{"type": "string", "description": "제목 일부"},
			"text":        map[string]any{"type": "string", "description": "본문·헤더 전체에서 찾을 말"},
			"since":       map[string]any{"type": "string", "description": "이 날짜 이후 (YYYY-MM-DD)"},
			"before":      map[string]any{"type": "string", "description": "이 날짜 이전 (YYYY-MM-DD)"},
			"unread_only": map[string]any{"type": "boolean"},
			"limit":       map[string]any{"type": "integer", "description": "최대 개수, 기본 20, 최대 100"},
		}),
		"annotations": ro,
	},
	{
		"name":        "read_email",
		"description": "uid로 메일 한 통을 읽는다: 헤더, 본문(텍스트, HTML은 텍스트로 변환), 첨부 목록. 읽음 표시는 바꾸지 않는다.",
		"inputSchema": obj(map[string]any{
			"uid":       map[string]any{"type": "integer"},
			"folder":    folderProp,
			"max_chars": map[string]any{"type": "integer", "description": "본문 최대 글자 수, 기본 20000"},
		}, "uid"),
		"annotations": ro,
	},
	{
		"name":        "mark_read",
		"description": "메일을 읽음 또는 안 읽음으로 표시한다.",
		"inputSchema": obj(map[string]any{
			"uids":   map[string]any{"type": "array", "items": map[string]any{"type": "integer"}},
			"folder": folderProp,
			"read":   map[string]any{"type": "boolean", "description": "true=읽음(기본), false=안 읽음"},
		}, "uids"),
		"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true},
	},
	{
		"name":        "send_email",
		"description": "메일을 보낸다 (텍스트 본문). reply_to_uid를 주면 그 메일에 대한 답장으로 스레드를 잇는다. 보내기 전에 사용자 확인을 받는다.",
		"inputSchema": obj(map[string]any{
			"to":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"cc":           map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"bcc":          map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
			"subject":      map[string]any{"type": "string"},
			"body":         map[string]any{"type": "string"},
			"reply_to_uid": map[string]any{"type": "integer", "description": "답장할 메일의 uid"},
			"reply_folder": map[string]any{"type": "string", "description": "reply_to_uid가 있는 폴더, 기본 INBOX"},
		}, "to", "subject", "body"),
		"annotations": map[string]any{"readOnlyHint": false, "destructiveHint": false, "idempotentHint": false, "openWorldHint": true},
	},
}
