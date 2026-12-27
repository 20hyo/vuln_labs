<?php
/**
 * Plugin Name: Sec Lab - Path Traversal
 * Description: 의도적으로 취약한 Path Traversal 실습용 플러그인 (mode 1~16). 로컬 랩 전용, 절대 운영 환경에 설치 금지.
 * Version: 2.3
 */

if (!defined('ABSPATH')) exit;

/** 실제 WordPress uploads 경로(/var/www/html/wp-content/uploads/sec-lab/) 사용 */
function seclab_base_dir() {
    $upload = wp_upload_dir();
    return trailingslashit($upload['basedir']) . 'sec-lab/';
}

/** 실습용 업로드 파일 및 심볼릭 링크 자동 생성 */
function seclab_ensure_sample_files() {
    $upload  = wp_upload_dir();
    $uploads = trailingslashit($upload['basedir']);
    $base    = $uploads . 'sec-lab/';
    $priv    = $uploads . 'sec-lab-private/';

    if (!is_dir($base)) wp_mkdir_p($base);
    if (!is_dir($priv)) wp_mkdir_p($priv);

    $files = [
        $base . 'normal.txt'             => "hello from wp-content/uploads/sec-lab\n",
        $base . 'private_other_user.txt' => "PRIVATE: other user's file (owner_id=2)\n",
        $base . 'xss.html'               => "<h1>stored html</h1><script>document.title=\"XSS-\"+document.domain</script>\n",
        $priv . 'secret.txt'             => "FLAG{path_traversal_lab_secret}\n",
    ];
    foreach ($files as $path => $content) {
        if (!file_exists($path)) file_put_contents($path, $content);
    }

    if (!file_exists($base . 'evil_link') && !is_link($base . 'evil_link')) {
        @symlink('../sec-lab-private/secret.txt', $base . 'evil_link');
    }
    if (!file_exists($base . 'link_to_other_user') && !is_link($base . 'link_to_other_user')) {
        @symlink('private_other_user.txt', $base . 'link_to_other_user');
    }
}
register_activation_hook(__FILE__, 'seclab_ensure_sample_files');

/** 현재 파일에서 함수 본문 또는 case 블록 추출 */
function seclab_extract_fn_code(string $fn): string {
    $src = file_get_contents(__FILE__);
    if ($src === false) return '';
    if (preg_match('/function\s+' . preg_quote($fn, '/') . '\s*\([^)]*\)\s*\{.*?\n\}/s', $src, $m)) {
        return trim($m[0]);
    }
    return '';
}

function seclab_extract_mode_code(int $mode): string {
    $src = file_get_contents(__FILE__);
    if ($src === false) return '';
    if (!preg_match('/case\s+' . $mode . ':\s*(.*?)(?=\n\s*(?:\/\/\s*[A-D]-|case\s+\d+:|default:))/s', $src, $m)) {
        return '';
    }
    $code = trim($m[0]);
    $helpers = [];
    if (str_contains($code, 'seclab_safe_resolve')) {
        $helpers[] = seclab_extract_fn_code('seclab_safe_resolve');
    }
    if (str_contains($code, 'seclab_out')) {
        $helpers[] = seclab_extract_fn_code('seclab_out');
    }
    $helpers = array_filter($helpers);
    return empty($helpers) ? $code : ($code . "\n\n// --- 호출되는 함수 ---\n" . implode("\n\n", $helpers));
}

function seclab_out($path, $ctype = 'text/plain; charset=utf-8', $nosniff = true) {
    header('Content-Type: ' . $ctype);
    if ($nosniff) header('X-Content-Type-Options: nosniff');
    readfile($path);
    exit;
}
function seclab_die($code, $msg) {
    status_header($code);
    header('Content-Type: text/plain; charset=utf-8');
    exit($msg);
}
function seclab_ctype($path) {
    $ext = strtolower(pathinfo($path, PATHINFO_EXTENSION));
    $map = ['html' => 'text/html', 'svg' => 'image/svg+xml', 'txt' => 'text/plain'];
    return ($map[$ext] ?? 'application/octet-stream') . '; charset=utf-8';
}

/** 모드 15 / 14 / 10 이 공유하는 "안전한" 경로 해석 (심볼릭 링크 허용 여부는 호출자가 결정) */
function seclab_safe_resolve($input, $reject_links = true) {
    if (!is_string($input) || $input === '' || strpos($input, "\0") !== false || strpos($input, '://') !== false) {
        return false;
    }
    $base_dir = seclab_base_dir();
    $base     = realpath($base_dir);
    $real     = realpath($base_dir . $input);
    if ($base === false || $real === false) return false;
    if (!str_starts_with($real, $base . DIRECTORY_SEPARATOR)) return false;
    if (!is_file($real)) return false;
    if ($reject_links && is_link($base_dir . $input)) return false;
    return $real;
}

/** 모드 16 용 DB 매핑 (옵션 테이블에 시드) */
function seclab_registry() {
    $default = [
        '11111111-1111-4111-8111-111111111111' => ['storage_name' => 'normal.txt',             'owner_id' => 0],
        '22222222-2222-4222-8222-222222222222' => ['storage_name' => 'private_other_user.txt', 'owner_id' => 2],
    ];
    if (get_option('seclab_registry') === false) add_option('seclab_registry', $default);
    return get_option('seclab_registry');
}

function seclab_read() {
    $base_dir = seclab_base_dir();
    if (!is_dir($base_dir)) seclab_ensure_sample_files();

    $mode = isset($_GET['mode']) ? (int)$_GET['mode'] : 1;
    if (!empty($_GET['code'])) {
        header('Content-Type: text/plain; charset=utf-8');
        $snippet = seclab_extract_mode_code($mode);
        echo $snippet !== '' ? $snippet . "\n" : "mode must be 1..16\n";
        exit;
    }

    $raw   = $_GET['file'] ?? '';        // WP 가 이미 addslashes() 적용한 값
    $input = $raw;

    switch ($mode) {

        // A-1. 검증 없음
        case 1:
            seclab_out($base_dir . $input);

        // A-2. 단순 1회 치환
        case 2:
            $input = str_replace('../', '', $input);
            seclab_out($base_dir . $input);

        // A-3. 디코딩 전 검증 (이중 인코딩)
        case 3:
            if (str_contains($input, '../')) seclab_die(403, 'Blocked');
            $input = urldecode($input);                 // 검사 이후 추가 디코딩
            seclab_out($base_dir . $input);

        // A-4. 구분자 없는 접두사 비교
        case 4:
            $real = realpath($base_dir . $input);
            $prefix = untrailingslashit(realpath($base_dir) ?: $base_dir);
            if ($real === false || !str_starts_with($real, $prefix)) seclab_die(403, 'Blocked');
            seclab_out($real);

        // A-5. 원시 문자열 비교 (심볼릭 링크 미해석)
        case 5:
            if (str_contains($input, '..')) seclab_die(403, 'Blocked');
            $path = $base_dir . $input;
            if (!str_starts_with($path, $base_dir)) seclab_die(403, 'Blocked');
            if (!is_file($path)) seclab_die(404, 'Not found');
            seclab_out($path);

        // A-6. 절대 경로 / 스트림 래퍼 (접두사 결합 없음)
        case 6:
            header('Content-Type: text/plain; charset=utf-8');
            echo file_get_contents($input);
            exit;

        // B-7. wp_normalize_path() 오용
        case 7:
            seclab_out(wp_normalize_path($base_dir . $input));

        // B-8. validate_file() 의 심볼릭 링크 맹점
        case 8:
            if (validate_file($input) !== 0) seclab_die(403, 'Blocked by validate_file()');
            if (!is_file($base_dir . $input)) seclab_die(404, 'Not found');
            seclab_out($base_dir . $input);

        // B-9. wp_unslash() 순서 실수 (슬래시 상태 값으로 검증 → unslash 2회)
        case 9:
            if (str_contains($raw, '..')) seclab_die(403, 'Blocked');
            $input = wp_unslash(wp_unslash($raw));      // 버그: 검증 후 이중 unslash
            seclab_out($base_dir . $input);

        // B-10. 권한 없는 파일 엔드포인트 (경로 검증은 안전, 인가 누락 → IDOR)
        case 10:
            $real = seclab_safe_resolve($input);
            if (!$real) seclab_die(404, 'Not found');
            // 누락: current_user_can() / owner 확인
            seclab_out($real);

        // C-11. basename() 만 믿기
        case 11:
            $path = $base_dir . basename($input);
            if (!file_exists($path)) seclab_die(404, 'Not found');
            seclab_out($path);

        // C-12. 타입 / 파일 종류 미검증
        case 12:
            $len  = strlen($input);                     // 배열이면 TypeError
            $path = $base_dir . $input;
            if (!file_exists($path)) seclab_die(404, 'Not found: ' . $path);
            seclab_out($path);

        // C-13. 내부 심볼릭 링크 (realpath 경계는 통과)
        case 13:
            $real = seclab_safe_resolve($input, false); // is_link 미확인
            if (!$real) seclab_die(403, 'Blocked');
            seclab_out($real);

        // C-14. 응답 헤더 미고정 (후속 Stored XSS)
        case 14:
            $real = seclab_safe_resolve($input);
            if (!$real) seclab_die(403, 'Blocked');
            seclab_out($real, seclab_ctype($real), false);   // 확장자 기반 타입, nosniff 없음

        // D-15. 경로 기반 최소 방어
        case 15:
            $real = seclab_safe_resolve($input);
            if (!$real) seclab_die(403, 'Forbidden');
            seclab_out($real, 'application/octet-stream');

        // D-16. DB 불투명 ID 매핑
        case 16:
            if (!is_string($input) || !preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i', $input)) {
                seclab_die(400, 'Invalid id');
            }
            $reg = seclab_registry();
            if (!isset($reg[$input])) seclab_die(404, 'Not found');
            $row = $reg[$input];
            if ($row['owner_id'] !== 0 && (int)$row['owner_id'] !== get_current_user_id()) {
                seclab_die(403, 'Forbidden');
            }
            $base = realpath($base_dir);
            $real = realpath($base_dir . $row['storage_name']);
            if ($real === false || !str_starts_with($real, $base . DIRECTORY_SEPARATOR) || !is_file($real) || is_link($base_dir . $row['storage_name'])) {
                seclab_die(404, 'Not found');
            }
            seclab_out($real, 'application/octet-stream');

        default:
            seclab_die(400, 'mode must be 1..16');
    }
}
add_action('wp_ajax_nopriv_seclab_read', 'seclab_read');
add_action('wp_ajax_seclab_read', 'seclab_read');

// [seclab_files] 숏코드: 페이지 안에서 테스트 실행 + 전체 sink 코드 확인
add_shortcode('seclab_files', function () {
    $u = admin_url('admin-ajax.php');
    $base_dir = seclab_base_dir();
    $names = [
        1 => '검증 없음', 2 => '1회 치환', 3 => '이중 인코딩', 4 => '접두사 비교', 5 => '문자열 비교(symlink)',
        6 => '절대경로/래퍼', 7 => 'wp_normalize_path', 8 => 'validate_file', 9 => 'wp_unslash 순서',
        10 => '인가 누락', 11 => 'basename', 12 => '타입 미검증', 13 => '내부 symlink', 14 => '헤더 미고정',
        15 => '정석 방어', 16 => 'DB 불투명 ID',
    ];
    $preStyle = 'font-size:12px;line-height:1.45;color:#1d2327;background:#f6f7f7;border:1px solid #dcdcde;padding:10px;overflow:auto;white-space:pre-wrap;margin:6px 0 14px;';

    $out  = '<h3>Path Traversal Lab (mode 1~16)</h3>';
    $out .= '<p>기준 경로: <code>' . esc_html($base_dir) . '</code> | 공통 입력: <code>$raw = $_GET[\'file\'] ?? \'\'; $input = $raw;</code></p>';
    $out .= '<div style="border:1px solid #c3c4c7;background:#fff;padding:12px;margin:12px 0;">';
    $out .= '<strong>빠른 테스트 (페이지 내에서 결과 + 코드 확인)</strong><div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px;">';
    $out .= '<select id="pt-mode">';
    foreach ($names as $m => $label) {
        $out .= '<option value="' . $m . '">mode ' . $m . ': ' . esc_html($label) . '</option>';
    }
    $out .= '</select>';
    $out .= '<input id="pt-file" type="text" value="normal.txt" style="min-width:260px;padding:4px 8px;" placeholder="file 파라미터" />';
    $out .= '<button type="button" id="pt-run" style="padding:4px 12px;cursor:pointer;">실행</button>';
    $out .= '</div><pre id="pt-out" style="' . $preStyle . 'display:none;"></pre><pre id="pt-code" style="' . $preStyle . 'display:none;"></pre></div>';

    $out .= '<ol>';
    foreach ($names as $m => $label) {
        $f = ($m === 16) ? '11111111-1111-4111-8111-111111111111' : (($m === 6) ? $base_dir . 'normal.txt' : 'normal.txt');
        $runUrl  = esc_url($u . '?action=seclab_read&mode=' . $m . '&file=' . rawurlencode($f));
        $codeUrl = esc_url($u . '?action=seclab_read&mode=' . $m . '&code=1');
        $code = seclab_extract_mode_code($m);
        $out .= '<li><a href="' . $runUrl . '">mode ' . $m . ': ' . esc_html($label) . '</a>'
              . ' (<a href="' . $codeUrl . '">코드만 보기</a>)'
              . '<pre style="' . $preStyle . '"><code>' . esc_html($code) . '</code></pre></li>';
    }
    $out .= '</ol>';

    $out .= '<script>(function(){var btn=document.getElementById("pt-run"),m=document.getElementById("pt-mode"),f=document.getElementById("pt-file"),o=document.getElementById("pt-out"),c=document.getElementById("pt-code"),u=' . wp_json_encode($u) . ';btn.addEventListener("click",async function(){var r1=await fetch(u+"?action=seclab_read&mode="+encodeURIComponent(m.value)+"&file="+encodeURIComponent(f.value));var r2=await fetch(u+"?action=seclab_read&mode="+encodeURIComponent(m.value)+"&code=1");o.style.display="block";c.style.display="block";o.textContent="[HTTP "+r1.status+"]\n"+await r1.text();c.textContent="[코드 / Sink]\n"+await r2.text();});})();</script>';
    return $out;
});
