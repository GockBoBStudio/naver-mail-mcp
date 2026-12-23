# naver-mail-mcp

1인용 네이버 메일 MCP 서버. 나스(Synology DS423+) 도커에서 최소 자원으로 돌도록 만들었다.

- Go 정적 바이너리 하나 (~9MB), 표준 라이브러리 HTTP + 손으로 쓴 JSON-RPC
- MCP Streamable HTTP, stateless (세션·SSE·백그라운드 작업 없음)
- IMAP/SMTP는 도구 호출 때만 접속하고 바로 끊는다 (상시 연결·폴링 없음)
- 대기 메모리 약 10MB, CPU 0
- 도커 이미지를 빌드하지 않는다: 바이너리를 distroless(~2MB) 이미지에 마운트

## 도구

| 이름 | 설명 |
|---|---|
| `list_folders` | 폴더 목록, 전체/안읽음 수 |
| `search_emails` | from/to/subject/text/since/before/unread_only/limit로 검색 (최신순). 한글 from/to/subject는 서버 지원이 들쭉날쭉해서 최근 1000통에서 직접 거른다 |
| `read_email` | uid로 한 통 읽기 (헤더, 본문, 첨부 목록). 읽음 표시는 안 바뀜 |
| `mark_read` | 읽음/안읽음 표시 |
| `send_email` | 텍스트 메일 보내기, `reply_to_uid`로 답장 스레드 잇기 |

## 배포

`main`에 푸시하면 나스 self-hosted 러너가 golang 컨테이너를 한 번 돌려 테스트·빌드하고(이미지 빌드 없음), `/volume2/docker/naver-mail-mcp`에 바이너리와 `compose.yml`, `.env`를 놓고 컨테이너를 다시 띄운다.

저장소 **Settings > Secrets and variables > Actions**:

| 종류 | 이름 | 값 |
|---|---|---|
| Secret | `NAVER_EMAIL` | 네이버 메일 주소 (예: id@naver.com) |
| Secret | `NAVER_APP_PASSWORD` | 네이버 애플리케이션 비밀번호 |
| Secret | `MCP_TOKEN` | 클라이언트가 쓸 토큰, 16자 이상 (`openssl rand -hex 32`) |
| Variable (선택) | `NAVER_NAME` | 보낸 사람 이름 |
| Variable (선택) | `MCP_PORT` | 나스에 열 포트, 기본 `8090` |
| Variable (선택) | `ACCESS_TEAM_DOMAIN`, `ACCESS_AUD`, `ACCESS_EMAILS` | Cloudflare Access 로그인 확인. 기본값은 워크플로에 있다 (이메일 기본은 `NAVER_EMAIL`) |

네이버 쪽: 메일 환경설정 > POP3/IMAP 설정에서 IMAP/SMTP 사용, 내정보 > 보안설정 > 2단계 인증 관리 > 애플리케이션 비밀번호 생성.

## 연결

엔드포인트: `http://<나스IP>:8090/mcp`, 헤더 `Authorization: Bearer <MCP_TOKEN>`.
주소에 토큰을 넣는 방식(`/mcp/<MCP_TOKEN>`)은 없앴다. 밖에서는 아래 OAuth 로그인 주소를 쓴다.

Claude Code:

```sh
claude mcp add --transport http naver-mail http://<나스IP>:8090/mcp --header "Authorization: Bearer <MCP_TOKEN>"
```

밖에서 쓰려면 Cloudflare Tunnel에 `http://<나스IP>:8090`로 가는 호스트를 하나 추가한다 (HTTPS로만 노출).

### Claude 커넥터 (OAuth 로그인, 주소에 토큰 없음)

호스트에 Cloudflare Access self-hosted 앱을 붙이고 **Managed OAuth**(동적 클라이언트 등록, 허용 리디렉트
`https://claude.ai/api/mcp/auth_callback`)를 켠다. 커넥터 주소는 `https://<호스트>/mcp`, OAuth 칸은 비워 둔다.
연결할 때 Access 로그인 화면이 뜨고, 들어온 요청에는 Access가 `Cf-Access-Jwt-Assertion`을 붙인다.
서버는 `ACCESS_TEAM_DOMAIN`·`ACCESS_AUD`·`ACCESS_EMAILS`가 있으면 그 JWT의 서명·발급자·AUD·만료·이메일을
직접 확인한다 (`access.go`). 셋 다 없으면 이 확인은 꺼지고 토큰 방식만 쓴다.

## 로컬

```sh
go test ./...
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o naver-mail-mcp .
NAVER_EMAIL=... NAVER_APP_PASSWORD=... MCP_TOKEN=... ./naver-mail-mcp
```
