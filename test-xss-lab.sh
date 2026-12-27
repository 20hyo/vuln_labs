#!/bin/sh
# xss-lab 서버측 동작 확인 (헤더/preflight/로그). 브라우저 동작은 /?xss_lab=client 에서 확인.
A="http://127.0.0.1:8080"
B="http://localhost:8080"
echo "### 1. 응답 헤더 설정 (acao=reflect, acac, aceh, corp, xfo, csp)"
curl -s -D - -o /dev/null -H "Origin: http://evil.example" \
  "$A/?xss_lab=api&acao=reflect&acac=1&aceh=X-Lab-Secret&corp=same-origin&xfo=DENY&csp=default-src%20'none'&xcto=1&cookie=1&cs=None&csec=1&chttp=1&rid=t1" \
  | grep -iE "^(HTTP|access-control|cross-origin|x-frame|content-security|x-content|set-cookie|x-lab|content-type)"
echo
echo "### 2. preflight (OPTIONS)"
curl -s -D - -o /dev/null -X OPTIONS -H "Origin: $B" -H "Access-Control-Request-Method: GET" -H "Access-Control-Request-Headers: x-lab-token" \
  "$A/?xss_lab=api&acao=*&acah=X-Lab-Token&acam=GET,POST&maxage=60&rid=t2" | grep -iE "^(HTTP|access-control)"
echo
echo "### 3. 인증 쿠키가 있을 때 본문 (credentialed CORS 데이터)"
curl -s -H "Cookie: xsslab_sid=alice-session" -H "Origin: $B" "$A/?xss_lab=api&acao=reflect&acac=1&rid=t3"
echo
echo "### 4. 서버 로그 (rid=t2)"
curl -s "$A/?xss_lab=log&rid=t2"
echo
echo "### 5. client / page / 다른 Origin 에서 열리는지"
for u in "$A/?xss_lab=client" "$B/?xss_lab=client" "$A/?xss_lab=page&csp=script-src%20'nonce-{nonce}'" "$A/xss-lab/"; do
  curl -s -o /dev/null -w "%{http_code} %{redirect_url} $u\n" "$u"
done
curl -s "$A/?xss_lab=page&csp=script-src%20'nonce-%7Bnonce%7D'" | grep -E "nonce|Content-Security" | head -4
echo "### 6. code"
curl -s "$A/?xss_lab=code" | head -12
