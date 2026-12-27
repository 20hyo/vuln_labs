# vuln_labs — WordPress Security Lab

WordPress(`wordpress:php8.3-apache` + `mariadb:11`) 위에서 웹 취약점 **원리**를 코드와 헤더 단위로 확인하는 로컬 실습 환경입니다.
공격 페이로드 암기보다 "이 검증이 왜 부족한가"를 보는 데 초점을 둡니다. 각 모드는 **취약 구현 → 우회 → 방어 구현(대조군)** 순으로 구성되어 있습니다.

> [!WARNING]
> 이 프로젝트는 **의도적으로 취약하게 만든** 학습용 환경입니다.
> 로컬(`127.0.0.1`) 전용이며, 운영 서버나 외부에 노출된 서버에는 **절대 설치하지 마세요.**
> `docker-compose.yml`의 포트 바인딩(`127.0.0.1:8080`)을 `0.0.0.0`으로 바꾸지 마세요.
> 포함된 비밀번호는 모두 랩 전용 더미 값입니다.

## 빠른 시작

```bash
docker compose up -d        # WordPress 설치, 플러그인 활성화, 실습 페이지 생성까지 자동
docker compose logs -f setup  # 진행 상황 (30~60초)
```

| 항목 | 값 |
|---|---|
| 사이트 | http://127.0.0.1:8080 |
| 관리자 | http://127.0.0.1:8080/wp-admin (`admin` / `admin_lab_password`) |
| Path Traversal | http://127.0.0.1:8080/pt-lab/ |
| SQLi | http://127.0.0.1:8080/sqli-lab/ |
| XSS(SOP/CORS/CSP) | http://127.0.0.1:8080/xss-lab/ |

초기화: `docker compose down -v` (DB, 업로드 파일 모두 삭제)

## 랩 구성

| 플러그인 | 내용 |
|---|---|
| [`lab-plugin/sec-lab.php`](lab-plugin/sec-lab.php) | **Path Traversal** mode 1~16 (클래식 우회, WP 함수 오용, 엣지케이스, 방어) |
| [`lab-plugin/sqli-lab.php`](lab-plugin/sqli-lab.php) | **SQLi** mode 1~25 (`$wpdb->prepare` 오용, ORDER BY, Blind, Second-Order, 방어) |
| [`lab-plugin/xss-lab.php`](lab-plugin/xss-lab.php) | **SOP / CORS / CSP / 프레이밍 / 쿠키** 헤더 실험실 |

각 실습 페이지에는 모드별 **sink 코드**가 함께 표시됩니다. 코드만 보려면:

```text
/wp-admin/admin-ajax.php?action=seclab_read&mode=N&code=1     # Path Traversal
/?sqli_lab=1&mode=N&code=1                                    # SQLi
/?xss_lab=code                                                # XSS Lab
```

### Path Traversal (mode 1~16)
- A. 클래식: 검증 없음, 1회 치환, 이중 인코딩, 접두사 비교, 심볼릭 링크, 절대경로/스트림 래퍼
- B. WordPress: `wp_normalize_path()` 오용, `validate_file()` 맹점, `wp_unslash()` 순서, 인가 누락(IDOR)
- C. 엣지케이스: `basename()`만 신뢰, 타입 미검증, 내부 심볼릭 링크, 응답 헤더 미고정
- D. 방어 대조군: `realpath` + 구분자 접두사 + `is_link`, DB 불투명 ID 매핑

기준 경로는 `wp-content/uploads/sec-lab/` 이고, 형제 폴더 `sec-lab-private/` 의 `secret.txt` 가 목표 파일입니다.
공격 요청 모음: `sh test-payloads.sh`

### SQLi (mode 1~25)
문자열/숫자 WHERE, UNION, Error/Boolean/Time-based, LIKE, IN, Second-Order, UPDATE, ORDER BY(표현식/dir/`%i`/`sanitize_sql_orderby`),
LIMIT, 동적 식별자, 따옴표 없는 컨텍스트, `wp_unslash` 순서, 블랙리스트 치환, `prepare()` 오용, Stacked Queries, 방어 패턴(`prepare`, `esc_like`, Allowlist, 최소 권한).
`?reset=1` 로 샘플 데이터를 초기화합니다.

### XSS Lab — 브라우저 정책 실험실
`localhost:8080` 과 `127.0.0.1:8080` 을 서로 다른 Origin 으로 사용해 교차 출처 동작을 확인합니다.

- 응답 헤더를 쿼리로 조절하는 엔드포인트(`?xss_lab=api`) 와 **서버가 실제로 받은 요청/preflight 로그**
- fetch/CORS 프리셋 14종, SOP(임베딩 vs 읽기), `X-Frame-Options`/`frame-ancestors`, CSP 효과 표, 쿠키 속성
- 서버측 동작 확인: `sh test-xss-lab.sh`

## 파일 구조

```text
.
├── docker-compose.yml     # db / wordpress / setup(자동 설정) / wpcli(tools 프로필)
├── setup.sh               # WP 설치, 플러그인 활성화, 실습 페이지 생성 (멱등)
├── lab-plugin/            # 실습 플러그인 (컨테이너의 plugins/sec-lab 로 마운트)
├── test-payloads.sh       # Path Traversal 요청 모음
└── test-xss-lab.sh        # XSS Lab 서버측 확인
```

WP-CLI: `docker compose --profile tools run --rm wpcli wp --info`

## 참고

- Path Traversal 의 완전한 방어는 경로 검증 하나로 끝나지 않습니다(인가, 확장자 제한, ID 매핑, 권한 최소화 병행).
- 이 저장소의 코드는 교육 목적입니다. 취약한 구현을 실제 서비스에 복사하지 마세요.

## License

[MIT](LICENSE)
