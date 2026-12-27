<?php
/**
 * Plugin Name: Sec XSS Lab - SOP / CORS / CSP Header Playground (LOCAL ONLY)
 * Description: 요청/응답 헤더에 따라 브라우저 동작(SOP, CORS, CSP, 프레이밍, 쿠키, 리소스 정책)이 어떻게 바뀌는지 확인하는 로컬 실습용 플러그인
 * Version: 1.0
 */

if (!defined('ABSPATH')) {
    exit;
}

const XSSLAB_LOG_OPT = 'xsslab_log';

function xsslab_g(string $k, ?string $d = null): ?string {
    return (isset($_GET[$k]) && is_string($_GET[$k])) ? wp_unslash($_GET[$k]) : $d;
}

function xsslab_req_headers(): array {
    $all = function_exists('getallheaders') ? getallheaders() : [];
    $out = [];
    foreach ($all as $k => $v) {
        $out[strtolower($k)] = $v;
    }
    return $out;
}

function xsslab_req_snapshot(): array {
    $h    = xsslab_req_headers();
    $keep = ['host', 'origin', 'referer', 'cookie', 'content-type', 'sec-fetch-site', 'sec-fetch-mode',
             'sec-fetch-dest', 'sec-fetch-user', 'access-control-request-method',
             'access-control-request-headers', 'x-lab-token'];
    $snap = [];
    foreach ($keep as $k) {
        if (isset($h[$k])) {
            $snap[$k] = $h[$k];
        }
    }
    return $snap;
}

function xsslab_origin_of(string $host): string {
    return (is_ssl() ? 'https' : 'http') . '://' . $host;
}

function xsslab_other_origin(): string {
    $host = $_SERVER['HTTP_HOST'] ?? '127.0.0.1:8080';
    $parts = explode(':', $host, 2);
    $other = ($parts[0] === 'localhost') ? '127.0.0.1' : 'localhost';
    return xsslab_origin_of($other . (isset($parts[1]) ? ':' . $parts[1] : ''));
}

function xsslab_clean(string $v): string {
    return trim(preg_replace('/[\r\n]+/', ' ', $v));
}

/** 쿼리 파라미터 -> 응답 헤더 매핑 (허용 목록). $sent 에 실제 설정한 헤더를 기록 */
function xsslab_apply(array &$sent): void {
    $add = function (string $name, string $value) use (&$sent) {
        $value = xsslab_clean($value);
        header($name . ': ' . $value, false);
        $sent[] = $name . ': ' . $value;
    };
    $reqHeaders = xsslab_req_headers();
    $origin     = $reqHeaders['origin'] ?? '';

    // --- CORS ---
    $acao = xsslab_g('acao');
    if ($acao !== null && $acao !== '') {
        if ($acao === 'reflect') {
            $acao = $origin; // 요청 Origin 을 그대로 반사 (흔한 설정 실수)
        }
        if ($acao !== '') {
            $add('Access-Control-Allow-Origin', $acao);
        }
    }
    if (xsslab_g('acac') === '1')           $add('Access-Control-Allow-Credentials', 'true');
    if (($v = xsslab_g('acah')) !== null && $v !== '')   $add('Access-Control-Allow-Headers', $v);
    if (($v = xsslab_g('acam')) !== null && $v !== '')   $add('Access-Control-Allow-Methods', $v);
    if (($v = xsslab_g('aceh')) !== null && $v !== '')   $add('Access-Control-Expose-Headers', $v);
    if (($v = xsslab_g('maxage')) !== null && $v !== '') $add('Access-Control-Max-Age', $v);
    if (($v = xsslab_g('vary')) !== null && $v !== '')   $add('Vary', $v);
    if (($v = xsslab_g('tao')) !== null && $v !== '')    $add('Timing-Allow-Origin', $v);

    // --- 리소스 / 격리 정책 ---
    if (($v = xsslab_g('corp')) !== null && $v !== '')   $add('Cross-Origin-Resource-Policy', $v);
    if (($v = xsslab_g('coop')) !== null && $v !== '')   $add('Cross-Origin-Opener-Policy', $v);
    if (($v = xsslab_g('coep')) !== null && $v !== '')   $add('Cross-Origin-Embedder-Policy', $v);

    // --- CSP / 프레이밍 / MIME / Referrer ---
    $nonce = $GLOBALS['xsslab_nonce'] ?? '';
    if (($v = xsslab_g('csp')) !== null && $v !== '')   $add('Content-Security-Policy', str_replace('{nonce}', $nonce, $v));
    if (($v = xsslab_g('cspro')) !== null && $v !== '') $add('Content-Security-Policy-Report-Only', str_replace('{nonce}', $nonce, $v));
    if (($v = xsslab_g('xfo')) !== null && $v !== '')   $add('X-Frame-Options', $v);
    if (xsslab_g('xcto') === '1')                       $add('X-Content-Type-Options', 'nosniff');
    if (($v = xsslab_g('refpol')) !== null && $v !== '') $add('Referrer-Policy', $v);
    if (($v = xsslab_g('cache')) !== null && $v !== '') $add('Cache-Control', $v);

    // --- 쿠키 ---
    if (xsslab_g('cookie') === '1') {
        $c  = 'xsslab_sid=alice-session; Path=/';
        $ss = xsslab_g('cs', '');
        if (in_array($ss, ['None', 'Lax', 'Strict'], true)) $c .= '; SameSite=' . $ss;
        if (xsslab_g('csec') === '1')  $c .= '; Secure';
        if (xsslab_g('chttp') === '1') $c .= '; HttpOnly';
        header('Set-Cookie: ' . $c, false);
        $sent[] = 'Set-Cookie: ' . $c;
    }

    // 항상 붙는 데모용 커스텀 헤더 (Access-Control-Expose-Headers 로 JS 노출 여부 확인용)
    $add('X-Lab-Visible', 'visible-to-js-only-if-exposed');
    $add('X-Lab-Secret', 'FLAG{header_value}');
}

function xsslab_log(array $entry): void {
    $log = get_option(XSSLAB_LOG_OPT, []);
    if (!is_array($log)) $log = [];
    $log[] = $entry;
    update_option(XSSLAB_LOG_OPT, array_slice($log, -60), false);
}

function xsslab_code_snippet(): string {
    $src = file_get_contents(__FILE__);
    $out = [];
    if ($src !== false && preg_match('/function xsslab_apply\b.*?\n\}\n/s', $src, $m)) {
        $out[] = trim($m[0]);
    }
    if ($src !== false && preg_match('#// <<API\n(.*?)// API>>#s', $src, $m)) {
        $out[] = "// --- api 엔드포인트 핵심 (preflight 처리 포함) ---\n" . trim($m[1]);
    }
    return implode("\n\n", $out);
}

add_action('init', function () {
    $route = xsslab_g('xss_lab');
    if ($route === null) {
        return;
    }
    $GLOBALS['xsslab_nonce'] = rtrim(strtr(base64_encode(random_bytes(12)), '+/', '-_'), '=');
    $other = xsslab_other_origin();

    switch ($route) {

        // ---------------------------------------------------------------
        // api: 쿼리로 응답 헤더를 조절하는 실험용 엔드포인트
        // ---------------------------------------------------------------
        case 'api':
            // <<API
            $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
            $sent   = [];
            xsslab_apply($sent);
            $rid    = xsslab_g('rid', '');

            if ($method === 'OPTIONS') {                       // CORS preflight
                $status = (int) xsslab_g('pf_status', '204');
                http_response_code($status);
                xsslab_log(['t' => gmdate('H:i:s'), 'rid' => $rid, 'kind' => 'preflight', 'method' => $method,
                            'status' => $status, 'req' => xsslab_req_snapshot(), 'res' => $sent]);
                exit;
            }

            $type   = xsslab_g('type', 'json');
            $status = (int) xsslab_g('status', '200');
            http_response_code($status);
            $ct     = xsslab_g('ct');
            $hdrs   = xsslab_req_headers();
            $authed = str_contains($hdrs['cookie'] ?? '', 'xsslab_sid=alice-session');
            // API>>

            xsslab_log(['t' => gmdate('H:i:s'), 'rid' => $rid, 'kind' => 'request', 'method' => $method,
                        'status' => $status, 'req' => xsslab_req_snapshot(), 'res' => $sent]);

            if ($type === 'js') {
                header('Content-Type: ' . xsslab_clean($ct ?: 'application/javascript'));
                echo 'window.__lab_ext = 1;';
            } elseif ($type === 'img') {
                header('Content-Type: ' . xsslab_clean($ct ?: 'image/gif'));
                echo base64_decode('R0lGODlhAQABAIAAAP///wAAACH5BAEAAAAALAAAAAABAAEAAAICRAEAOw==');
            } elseif ($type === 'html') {
                header('Content-Type: ' . xsslab_clean($ct ?: 'text/html; charset=utf-8'));
                echo '<!doctype html><meta charset="utf-8"><title>framed</title><body style="font:14px sans-serif">'
                   . '<h3>프레임 안 콘텐츠 (origin: <span id="o"></span>)</h3>'
                   . '<script>document.getElementById("o").textContent=location.origin;'
                   . 'try{parent.postMessage("xsslab-frame-loaded","*")}catch(e){}</script>';
            } elseif ($type === 'text') {
                header('Content-Type: ' . xsslab_clean($ct ?: 'text/plain; charset=utf-8'));
                echo "plain text body\n";
            } else {
                header('Content-Type: ' . xsslab_clean($ct ?: 'application/json; charset=utf-8'));
                echo wp_json_encode([
                    'method'      => $method,
                    'server_saw'  => xsslab_req_snapshot(),
                    'authed'      => $authed,
                    'secret'      => $authed ? "alice's private data: FLAG{cors_credentials}" : 'anonymous: no private data',
                ], JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
            }
            exit;

        // 서버가 실제로 받은 요청 / 보낸 헤더 로그 (브라우저는 preflight 를 JS 에 노출하지 않음)
        case 'log':
            header('Content-Type: application/json; charset=utf-8');
            header('Access-Control-Allow-Origin: *');
            header('Cache-Control: no-store');
            $log = get_option(XSSLAB_LOG_OPT, []);
            if (!is_array($log)) $log = [];
            if (xsslab_g('reset') === '1') {
                update_option(XSSLAB_LOG_OPT, [], false);
                $log = [];
            }
            $rid = xsslab_g('rid');
            if ($rid !== null && $rid !== '') {
                $log = array_values(array_filter($log, fn($e) => ($e['rid'] ?? '') === $rid));
            }
            echo wp_json_encode($log, JSON_UNESCAPED_UNICODE);
            exit;

        case 'code':
            header('Content-Type: text/plain; charset=utf-8');
            echo xsslab_code_snippet();
            exit;

        // CSP 테스트 페이지에서 사용하는 외부 스크립트
        case 'js':
            header('Content-Type: application/javascript; charset=utf-8');
            header('Access-Control-Allow-Origin: *');
            $name = xsslab_g('name', '');
            if ($name === 'self') {
                echo 'window.t_self_script=1;';
            } elseif ($name === 'cross') {
                echo 'window.t_cross_script=1;';
            } elseif ($name === 'eval') {
                echo 'try{eval("window.t_eval=1")}catch(e){} try{new Function("window.t_newfunction=1")()}catch(e){}';
            } elseif ($name === 'fetch') {
                echo 'fetch(' . wp_json_encode($other . '/?xss_lab=api&type=text&acao=*') . ')'
                   . '.then(function(){window.t_connect=1}).catch(function(){});';
            }
            exit;

        // ---------------------------------------------------------------
        // page: CSP 가 적용되는 테스트 페이지 (결과는 client 가 읽어서 표시)
        // ---------------------------------------------------------------
        case 'page':
            $sent = [];
            header('Content-Type: text/html; charset=utf-8');
            xsslab_apply($sent);
            $n = $GLOBALS['xsslab_nonce'];
            ?>
<!doctype html><meta charset="utf-8"><title>csp test page</title>
<style>#sb{color:rgb(255,0,0)}</style>
<body style="font:13px monospace">
<p id="sb">style 블록</p>
<p id="si" style="color:rgb(255,0,0)">style 속성</p>
<button id="btn" onclick="window.t_handler=1">onclick 핸들러</button><br>
<img id="img_same" src="/?xss_lab=api&type=img">
<img id="img_cross" src="<?php echo esc_url($other . '/?xss_lab=api&type=img'); ?>">
<script>window.t_inline=1</script>
<script nonce="<?php echo esc_attr($n); ?>">window.t_nonce_script=1</script>
<script src="/?xss_lab=js&name=self"></script>
<script src="/?xss_lab=js&name=eval"></script>
<script src="/?xss_lab=js&name=fetch"></script>
<script src="<?php echo esc_url($other . '/?xss_lab=js&name=cross'); ?>"></script>
<pre id="applied"><?php echo esc_html(implode("\n", array_filter($sent, fn($h) => stripos($h, 'Content-Security') === 0))); ?></pre>
<?php
            exit;

        // ---------------------------------------------------------------
        // client: 실습 UI (WP 테마 / redirect_canonical 영향 없이 두 Origin 모두에서 열림)
        // ---------------------------------------------------------------
        case 'client':
            header('Content-Type: text/html; charset=utf-8');
            header('Cache-Control: no-store');
            echo xsslab_client_html();
            exit;
    }
    exit;
}, 1);

// [xss_lab_info] 숏코드: 실습 진입 링크
add_shortcode('xss_lab_info', function () {
    $host  = $_SERVER['HTTP_HOST'] ?? '127.0.0.1:8080';
    $self  = xsslab_origin_of($host);
    $other = xsslab_other_origin();
    $out  = '<h3>XSS Lab — SOP / CORS / CSP 헤더 실험실</h3>';
    $out .= '<p>같은 서버를 <b>두 개의 서로 다른 Origin</b>으로 열어 교차 출처 동작을 봅니다.</p><ul>';
    $out .= '<li><a href="' . esc_url($self . '/?xss_lab=client') . '">Origin A: ' . esc_html($self) . '</a></li>';
    $out .= '<li><a href="' . esc_url($other . '/?xss_lab=client') . '">Origin B: ' . esc_html($other) . '</a></li></ul>';
    $out .= '<p>서버 코드: <a href="' . esc_url($self . '/?xss_lab=code') . '">?xss_lab=code</a> | 로그 초기화: <a href="' . esc_url($self . '/?xss_lab=log&reset=1') . '">?xss_lab=log&amp;reset=1</a></p>';
    return $out;
});

function xsslab_client_html(): string {
    return <<<'HTML'
<!doctype html>
<html lang="ko"><head><meta charset="utf-8"><title>XSS Lab - SOP/CORS/CSP</title>
<style>
body{font:14px/1.5 -apple-system,Segoe UI,sans-serif;margin:0;background:#f6f7f7;color:#1d2327}
header{background:#1d2327;color:#fff;padding:12px 20px}
header code{background:#2c3338;padding:2px 6px;border-radius:3px}
main{max-width:1100px;margin:0 auto;padding:16px}
section{background:#fff;border:1px solid #c3c4c7;border-radius:4px;padding:14px 16px;margin:14px 0}
h2{margin:0 0 8px;font-size:17px}
label{margin-right:12px;white-space:nowrap}
input[type=text],textarea,select{font:13px monospace;padding:3px 6px}
textarea{width:100%;box-sizing:border-box}
button{padding:4px 12px;cursor:pointer}
pre{background:#f0f0f1;border:1px solid #dcdcde;padding:8px;overflow:auto;white-space:pre-wrap;margin:6px 0;font-size:12px}
.row{margin:6px 0}.note{color:#50575e;font-size:13px}
.ok{color:#007017;font-weight:600}.bad{color:#b32d2e;font-weight:600}
table{border-collapse:collapse;font-size:13px}td,th{border:1px solid #dcdcde;padding:3px 8px;text-align:left}
.pre-btn{margin:2px 4px 2px 0;font-size:12px}
</style></head><body>
<header>XSS Lab · SOP / CORS / CSP &nbsp; 현재 Origin: <code id="self"></code> &nbsp; 다른 Origin: <a id="otherlink" style="color:#72aee6"></a></header>
<main>

<section>
<h2>1. fetch / CORS 실험</h2>
<div class="note">서버(<code>?xss_lab=api</code>)가 쿼리로 받은 응답 헤더를 그대로 설정합니다. 아래에서 <b>브라우저(JS)가 본 것</b>과 <b>서버가 실제로 받은 요청(preflight 포함)</b>을 비교하세요.</div>
<div class="row" id="presets"></div>
<div class="row">
 <label>대상 <select id="target"><option value="same">같은 Origin</option><option value="other">다른 Origin</option></select></label>
 <label>method <select id="method"><option>GET</option><option>POST</option><option>PUT</option><option>DELETE</option></select></label>
 <label>mode <select id="mode"><option>cors</option><option>no-cors</option><option>same-origin</option></select></label>
 <label>credentials <select id="cred"><option>omit</option><option selected>same-origin</option><option>include</option></select></label>
 <label>Content-Type <select id="ctype"><option value="">(없음)</option><option>text/plain</option><option>application/x-www-form-urlencoded</option><option>application/json</option></select></label>
 <label><input type="checkbox" id="custom"> 커스텀 헤더 X-Lab-Token</label>
</div>
<div class="row"><textarea id="params" rows="2" placeholder="서버 응답 헤더 파라미터 (예: acao=*&acac=1&aceh=X-Lab-Secret)"></textarea>
<div class="note">파라미터: acao(<code>reflect</code> 가능) acac=1 acah acam aceh maxage vary tao corp coop coep csp cspro xfo xcto=1 refpol cache cookie=1 cs csec chttp status pf_status type ct. <code>{self}</code> <code>{other}</code> 는 Origin 으로 치환.</div></div>
<div class="row"><button id="run">실행</button> <button id="resetlog">서버 로그 초기화</button></div>
<div id="presetnote" class="note"></div>
<h3 style="margin:10px 0 2px;font-size:14px">A. 브라우저(JS)가 본 결과</h3><pre id="outJs">-</pre>
<h3 style="margin:10px 0 2px;font-size:14px">B. 서버가 받은 요청 / 보낸 응답 헤더 (preflight 포함)</h3><div id="outLog" class="note">-</div>
</section>

<section>
<h2>2. SOP 체험 (읽기 vs 임베딩 vs 전송)</h2>
<div class="row">
 <button data-sop="iframe-same">iframe DOM 접근 (같은 Origin)</button>
 <button data-sop="iframe-cross">iframe DOM 접근 (다른 Origin)</button>
 <button data-sop="script-cross">&lt;script src&gt; 교차 출처 로드</button>
 <button data-sop="script-nosniff">script + text/plain + nosniff</button>
 <button data-sop="img-corp">&lt;img&gt; + CORP same-origin</button>
 <button data-sop="form-cross">cross-origin form POST (CSRF 형태)</button>
</div>
<pre id="outSop">-</pre>
<div id="outSopLog" class="note"></div>
<iframe id="sopframe" style="display:none"></iframe><iframe name="hidden_target" style="display:none"></iframe>
</section>

<section>
<h2>3. 프레이밍 (X-Frame-Options / frame-ancestors)</h2>
<div class="row">
 <label>부모 → 대상 <select id="ftarget"><option value="same">같은 Origin 프레임</option><option value="other">다른 Origin 프레임</option></select></label>
 <label>정책 <select id="fpreset">
  <option value="">(없음)</option>
  <option value="xfo=DENY">X-Frame-Options: DENY</option>
  <option value="xfo=SAMEORIGIN">X-Frame-Options: SAMEORIGIN</option>
  <option value="csp=frame-ancestors 'none'">CSP frame-ancestors 'none'</option>
  <option value="csp=frame-ancestors 'self'">CSP frame-ancestors 'self'</option>
  <option value="csp=frame-ancestors {self}">CSP frame-ancestors {self}</option>
  <option value="csp=frame-ancestors {other}">CSP frame-ancestors {other}</option>
  <option value="xfo=SAMEORIGIN&csp=frame-ancestors *">XFO SAMEORIGIN + CSP frame-ancestors * (둘 다 적용)</option>
 </select></label>
 <button id="frun">프레임 로드</button> <span id="fverdict"></span>
</div>
<iframe id="fframe" style="width:100%;height:110px;border:1px dashed #999;background:#fff"></iframe>
</section>

<section>
<h2>4. CSP 효과 (테스트 페이지를 iframe 으로 로드해 결과 수집)</h2>
<div class="row">
 <label>프리셋 <select id="cpreset"></select></label>
 <label><input type="checkbox" id="cspro"> Report-Only (차단하지 않고 콘솔에만 보고)</label>
 <button id="crun">테스트 실행</button>
</div>
<textarea id="csp" rows="2" placeholder="Content-Security-Policy 값. {nonce} 사용 가능 (nonce 인라인 스크립트용)"></textarea>
<table id="cresult" style="margin-top:8px"></table>
<pre id="capplied">-</pre>
<iframe id="cframe" style="width:100%;height:40px;border:1px dashed #999"></iframe>
</section>

<section>
<h2>5. 쿠키 / document.cookie</h2>
<div class="row">
 <label>SameSite <select id="cs"><option value="">(미지정)</option><option>None</option><option>Lax</option><option>Strict</option></select></label>
 <label><input type="checkbox" id="csec"> Secure</label>
 <label><input type="checkbox" id="chttp"> HttpOnly</label>
 <button id="cset">이 Origin 에 쿠키 설정</button>
 <button id="cshow">document.cookie 보기</button>
</div>
<pre id="outCookie">-</pre>
<div class="note">활용: 한 Origin 에서 쿠키를 설정한 뒤, <b>다른 Origin 페이지</b>에서 1번 섹션을 <code>credentials=include</code> 로 호출해 쿠키가 전송되는지(서버 로그의 Cookie 항목)와 응답을 읽을 수 있는지를 확인하세요. localhost 와 127.0.0.1 은 서로 다른 site 라서 SameSite 가 영향을 줍니다. (쿠키는 포트로 격리되지 않습니다.)</div>
</section>

<section>
<h2>서버 코드 (헤더 설정 / preflight 처리)</h2>
<button id="loadcode">코드 보기</button><pre id="code" style="display:none"></pre>
</section>
</main>
<script>
const SELF=location.origin;
const OTHER=location.protocol+'//'+(location.hostname==='localhost'?'127.0.0.1':'localhost')+(location.port?':'+location.port:'');
const $=id=>document.getElementById(id);
const sub=s=>s.split('{self}').join(SELF).split('{other}').join(OTHER);
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const rid=()=>Math.random().toString(36).slice(2,8);
$('self').textContent=SELF; $('otherlink').textContent=OTHER; $('otherlink').href=OTHER+'/?xss_lab=client';

const PRESETS=[
 {n:'기준: 같은 Origin',t:'same',p:'',note:'SOP 허용. 응답을 읽을 수 있고 Origin 헤더는 보통 없음(GET 동일 출처).'},
 {n:'다른 Origin, CORS 헤더 없음',t:'other',p:'',note:'요청은 서버에 도달(B에서 확인)하지만 응답은 브라우저가 JS 에 주지 않음. 에러는 TypeError: Failed to fetch.'},
 {n:'ACAO: *',t:'other',p:'acao=*',note:'비인증 요청은 읽힘. 단 X-Lab-Secret 은 expose 되지 않아 JS 에서 안 보임.'},
 {n:'ACAO: * + aceh',t:'other',p:'acao=*&aceh=X-Lab-Secret',cred:'omit',note:'Access-Control-Expose-Headers 에 적은 헤더만 response.headers 로 읽힘.'},
 {n:'ACAO: * + credentials include',t:'other',p:'acao=*&acac=1',cred:'include',note:'자격증명 요청에서 ACAO:* 는 불허 → 실패.'},
 {n:'ACAO: 고정 Origin + ACAC',t:'other',p:'acao={self}&acac=1&vary=Origin',cred:'include',note:'올바른 자격증명 CORS 설정. 쿠키가 있으면 서버가 받고 응답도 읽힘.'},
 {n:'ACAO: reflect + ACAC (위험)',t:'other',p:'acao=reflect&acac=1',cred:'include',note:'Origin 을 그대로 반사 = 사실상 모든 Origin 허용. 자격증명 포함 데이터 탈취 가능 구성.'},
 {n:'ACAO: null',t:'other',p:'acao=null',note:'Origin 이 "null" 인 문서(sandbox iframe 등)만 매칭. 일반 페이지에서는 실패.'},
 {n:'preflight 실패 (헤더 불허)',t:'other',p:'acao=*',custom:true,note:'X-Lab-Token 때문에 preflight(OPTIONS) 발생. ACAH 가 없어 실패 → 실제 요청은 아예 전송되지 않음(B 로그 확인).'},
 {n:'preflight 성공',t:'other',p:'acao=*&acah=X-Lab-Token&acam=GET,POST&maxage=60',custom:true,note:'OPTIONS 후 실제 GET 전송. maxage 동안 preflight 캐시.'},
 {n:'PUT 메서드 preflight',t:'other',m:'PUT',p:'acao=*&acam=GET,POST',note:'ACAM 에 PUT 없음 → 실패.'},
 {n:'Content-Type: application/json',t:'other',m:'POST',c:'application/json',p:'acao=*&acah=Content-Type&acam=POST',note:'JSON POST 는 simple 요청이 아니라 preflight 발생. text/plain 으로 바꾸면 preflight 없음.'},
 {n:'no-cors',t:'other',mode:'no-cors',p:'',note:'응답은 opaque(status 0, 본문 못 읽음). 요청은 전송됨(전송 ≠ 읽기).'},
 {n:'preflight 상태 500',t:'other',p:'acao=*&acah=X-Lab-Token&acam=GET&pf_status=500',custom:true,note:'preflight 는 2xx 여야 통과.'},
];
(function(){
 const box=$('presets');
 PRESETS.forEach((x,i)=>{const b=document.createElement('button');b.className='pre-btn';b.textContent=x.n;b.onclick=()=>applyPreset(x);box.appendChild(b);});
})();
function applyPreset(x){
 $('target').value=x.t||'same';$('method').value=x.m||'GET';$('mode').value=x.mode||'cors';
 $('cred').value=x.cred||'same-origin';$('ctype').value=x.c||'';$('custom').checked=!!x.custom;
 $('params').value=x.p||'';$('presetnote').textContent='설명: '+(x.note||'');
}
applyPreset(PRESETS[0]);

function kv(o){return Object.keys(o).map(k=>k+': '+o[k]).join('\n');}
function renderLog(entries,el){
 if(!entries.length){el.innerHTML='<b class="bad">서버에 도달한 요청 없음</b> (브라우저가 전송 전에 차단했거나 preflight 실패)';return;}
 let h='';
 entries.forEach(e=>{
  h+='<div style="margin:6px 0"><b>'+e.t+' · '+(e.kind==='preflight'?'<span class="bad">PREFLIGHT</span>':'REQUEST')+' · '+e.method+' → '+e.status+'</b>';
  h+='<pre></pre><pre></pre></div>';
 });
 el.innerHTML=h;
 const pres=el.querySelectorAll('pre');
 entries.forEach((e,i)=>{
  pres[i*2].textContent='[서버가 받은 요청 헤더]\n'+kv(e.req||{});
  pres[i*2+1].textContent='[서버가 설정한 응답 헤더]\n'+(e.res||[]).join('\n');
 });
}
async function fetchLog(id,el){
 await sleep(250);
 try{const r=await fetch(SELF+'/?xss_lab=log&rid='+id);renderLog(await r.json(),el);}catch(e){el.textContent='로그 조회 실패: '+e.message;}
}

$('run').onclick=async()=>{
 const id=rid(), base=$('target').value==='other'?OTHER:SELF;
 const qs=new URLSearchParams(sub($('params').value.trim()));
 qs.set('xss_lab','api'); qs.set('rid',id);
 const init={method:$('method').value,mode:$('mode').value,credentials:$('cred').value,headers:{}};
 if($('custom').checked)init.headers['X-Lab-Token']='abc';
 if($('ctype').value)init.headers['Content-Type']=$('ctype').value;
 if(!['GET','HEAD'].includes(init.method))init.body='{"a":1}';
 const o=$('outJs'); o.textContent='요청 중...';
 let txt='요청: '+init.method+' '+base+'/?'+qs+'\n옵션: mode='+init.mode+', credentials='+init.credentials+'\n요청 헤더(JS 지정): '+JSON.stringify(init.headers)+'\n\n';
 try{
  const res=await fetch(base+'/?'+qs,init);
  txt+='[성공] status='+res.status+', type='+res.type+'\n';
  const hs=[];res.headers.forEach((v,k)=>hs.push(k+': '+v));
  txt+='\nJS 가 읽을 수 있는 응답 헤더:\n'+(hs.join('\n')||'(없음)')+'\n';
  txt+='X-Lab-Secret 읽기: '+res.headers.get('X-Lab-Secret')+'\n';
  txt+='\n본문:\n'+(res.type==='opaque'?'(opaque - 읽을 수 없음)':await res.text());
 }catch(e){txt+='[실패] '+e.name+': '+e.message+'\n(CORS 실패는 JS 에 상세 사유를 주지 않습니다. DevTools Console/Network 확인)';}
 o.textContent=txt;
 fetchLog(id,$('outLog'));
};
$('resetlog').onclick=async()=>{await fetch(SELF+'/?xss_lab=log&reset=1');$('outLog').textContent='초기화됨';};

// ---- SOP ----
function loadScript(src){return new Promise(r=>{const s=document.createElement('script');s.src=src;s.onload=()=>r('loaded');s.onerror=()=>r('error');document.body.appendChild(s);});}
document.querySelectorAll('[data-sop]').forEach(b=>b.onclick=async()=>{
 const k=b.dataset.sop,out=$('outSop'),lg=$('outSopLog');lg.textContent='';
 const id=rid();
 if(k.startsWith('iframe')){
  const f=$('sopframe');f.style.display='block';f.style.width='100%';f.style.height='60px';
  const o=k.endsWith('same')?SELF:OTHER;
  f.onload=()=>{let m;try{m='접근 성공 title="'+f.contentDocument.title+'"';}catch(e){m='접근 차단 → '+e.name+': '+e.message;}
   out.textContent='iframe('+o+') contentDocument: '+m;};
  f.src=o+'/?xss_lab=api&type=html&rid='+id;
 }else if(k==='script-cross'){
  delete window.__lab_ext;const r=await loadScript(OTHER+'/?xss_lab=api&type=js&rid='+id);
  out.textContent='다른 Origin <script src>: '+r+', window.__lab_ext='+window.__lab_ext+'\n→ SOP 는 임베딩(실행)을 막지 않음. 읽기(fetch/XHR)만 막음.';
  fetchLog(id,lg);
 }else if(k==='script-nosniff'){
  delete window.__lab_ext;const r=await loadScript(SELF+'/?xss_lab=api&type=js&ct=text/plain&xcto=1&rid='+id);
  out.textContent='Content-Type: text/plain + nosniff 스크립트: '+r+', window.__lab_ext='+window.__lab_ext+'\n→ nosniff 가 있으면 script MIME 이 맞지 않을 때 차단. xcto 를 빼면 실행됨(직접 URL 수정해보기).';
  fetchLog(id,lg);
 }else if(k==='img-corp'){
  const i=new Image();i.onload=()=>{out.textContent='img 로드 성공 (CORP 가 막지 않음)';};
  i.onerror=()=>{out.textContent='img 로드 실패 → Cross-Origin-Resource-Policy: same-origin 이 다른 Origin 의 no-cors 임베딩을 차단 (서버 로그에는 요청이 남음)';};
  i.src=OTHER+'/?xss_lab=api&type=img&corp=same-origin&rid='+id;
  fetchLog(id,lg);
 }else if(k==='form-cross'){
  const f=document.createElement('form');f.method='POST';f.action=OTHER+'/?xss_lab=api&type=text&rid='+id;f.target='hidden_target';
  document.body.appendChild(f);f.submit();f.remove();
  out.textContent='다른 Origin 으로 form POST 전송함 (CORS 와 무관하게 전송됨). 서버 로그의 Origin / Sec-Fetch-Site / Cookie 를 확인하세요.';
  fetchLog(id,lg);
 }
});

// ---- 프레이밍 ----
let fTimer;
$('frun').onclick=()=>{
 const base=$('ftarget').value==='other'?OTHER:SELF;
 const qs=new URLSearchParams(sub($('fpreset').value));
 qs.set('xss_lab','api');qs.set('type','html');qs.set('rid',rid());
 const v=$('fverdict');v.textContent='로딩...';v.className='';
 let got=false;
 const h=e=>{if(e.data==='xsslab-frame-loaded'){got=true;}};
 window.addEventListener('message',h);
 $('fframe').src=base+'/?'+qs;
 clearTimeout(fTimer);
 fTimer=setTimeout(()=>{window.removeEventListener('message',h);
  v.textContent=got?'프레임 로드됨 (허용)':'프레임 차단됨';v.className=got?'ok':'bad';},1500);
};

// ---- CSP ----
const CSPS=[
 ['(정책 없음)',''],
 ["default-src 'self'","default-src 'self'"],
 ["default-src 'none'","default-src 'none'"],
 ["script-src 'self'","script-src 'self'"],
 ["script-src 'self' 'unsafe-inline'","script-src 'self' 'unsafe-inline'"],
 ["script-src 'self' 'unsafe-eval'","script-src 'self' 'unsafe-eval'"],
 ["script-src 'nonce-{nonce}'","script-src 'nonce-{nonce}'"],
 ["script-src 'self' {other}","script-src 'self' {other}"],
 ["img-src 'self'","img-src 'self'"],
 ["connect-src 'none'","connect-src 'none'"],
 ["style-src 'self'","style-src 'self'"],
];
CSPS.forEach(c=>{const o=document.createElement('option');o.textContent=c[0];o.value=c[1];$('cpreset').appendChild(o);});
$('cpreset').onchange=()=>{$('csp').value=$('cpreset').value;};
$('crun').onclick=()=>{
 const csp=sub($('csp').value.trim());
 const qs=new URLSearchParams({xss_lab:'page'});
 if(csp)qs.set($('cspro').checked?'cspro':'csp',csp);
 const f=$('cframe');
 f.onload=()=>setTimeout(()=>cspReport(f),1500);
 f.src=SELF+'/?'+qs;
};
function cspReport(f){
 const w=f.contentWindow,d=f.contentDocument;
 const red=id=>getComputedStyle(d.getElementById(id)).color==='rgb(255, 0, 0)';
 const img=id=>{const e=d.getElementById(id);return e.complete&&e.naturalWidth>0;};
 d.getElementById('btn').click();
 const rows=[
  ['인라인 <script>',!!w.t_inline],['nonce 인라인 <script>',!!w.t_nonce_script],['인라인 onclick 핸들러',!!w.t_handler],
  ['같은 Origin 외부 <script>',!!w.t_self_script],['다른 Origin 외부 <script>',!!w.t_cross_script],
  ['eval()',!!w.t_eval],['new Function()',!!w.t_newfunction],['fetch → 다른 Origin (connect-src)',!!w.t_connect],
  ['같은 Origin <img>',img('img_same')],['다른 Origin <img>',img('img_cross')],
  ['<style> 블록',red('sb')],['style="" 속성',red('si')]];
 let h='<tr><th>항목</th><th>결과</th></tr>';
 rows.forEach(r=>h+='<tr><td></td><td class="'+(r[1]?'ok':'bad')+'">'+(r[1]?'실행/로드됨':'차단됨')+'</td></tr>');
 $('cresult').innerHTML=h;
 $('cresult').querySelectorAll('tr').forEach((tr,i)=>{if(i>0)tr.firstChild.textContent=rows[i-1][0];});
 $('capplied').textContent='적용된 헤더:\n'+(d.getElementById('applied').textContent||'(없음)')+
   ($('cspro').checked?'\n\n※ Report-Only: 위반은 보고만 되고 전부 실행됩니다. 위반 내용은 DevTools Console 확인.':'');
}

// ---- 쿠키 ----
$('cset').onclick=async()=>{
 const qs=new URLSearchParams({xss_lab:'api',type:'text',cookie:'1',cs:$('cs').value,csec:$('csec').checked?'1':'',chttp:$('chttp').checked?'1':'',rid:rid()});
 const r=await fetch(SELF+'/?'+qs,{credentials:'include'});
 $('outCookie').textContent='Set-Cookie 요청 완료 (status '+r.status+'). 브라우저가 쿠키를 거부했는지는 DevTools > Application > Cookies 에서 확인.\ndocument.cookie = '+JSON.stringify(document.cookie);
};
$('cshow').onclick=()=>{$('outCookie').textContent='document.cookie = '+JSON.stringify(document.cookie)+'\n(HttpOnly 쿠키는 여기에 보이지 않음)';};

$('loadcode').onclick=async()=>{const p=$('code');p.style.display='block';p.textContent=await (await fetch(SELF+'/?xss_lab=code')).text();};
</script></body></html>
HTML;
}
