<?php
/**
 * Plugin Name: Sec SQLi Lab (LOCAL ONLY)
 * Description: WordPress $wpdb & SQLi 전체 패턴(mode 1~25) 학습용 로컬 실습 플러그인
 * Version: 2.0
 */

if (!defined('ABSPATH')) {
    exit;
}

function sec_sqli_lab_seed(bool $forceReset = false): array {
    global $wpdb;
    $users = $wpdb->prefix . 'sec_lab_users';
    $notes = $wpdb->prefix . 'sec_lab_notes';

    $wpdb->query("
        CREATE TABLE IF NOT EXISTS {$users} (
            id INT PRIMARY KEY,
            name VARCHAR(50) NOT NULL,
            role VARCHAR(20) NOT NULL,
            secret_code VARCHAR(100) NOT NULL,
            salary INT NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    ");
    $wpdb->query("
        CREATE TABLE IF NOT EXISTS {$notes} (
            id INT AUTO_INCREMENT PRIMARY KEY,
            author_name VARCHAR(100) NOT NULL,
            body VARCHAR(255) NOT NULL
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4
    ");

    if ($forceReset) {
        $wpdb->query("TRUNCATE TABLE {$users}");
        $wpdb->query("TRUNCATE TABLE {$notes}");
    }

    if ((int) $wpdb->get_var("SELECT COUNT(*) FROM {$users}") === 0) {
        $wpdb->query("
            INSERT INTO {$users} (id, name, role, secret_code, salary) VALUES
            (1, 'Charlie', 'user', 'flag{wp_sqli_123}', 5000),
            (2, 'Alice',   'user', 'dummy_a',           9000),
            (3, 'Bob',     'user', 'dummy_b',           3000)
        ");
    }
    if ((int) $wpdb->get_var("SELECT COUNT(*) FROM {$notes}") === 0) {
        $wpdb->query($wpdb->prepare(
            "INSERT INTO {$notes} (author_name, body) VALUES (%s, %s)",
            'Alice',
            'initial note'
        ));
    }

    return [$users, $notes];
}

register_activation_hook(__FILE__, function () {
    sec_sqli_lab_seed(false);
});

/** 현재 파일에서 해당 mode의 실제 PHP 코드(sink 포함) 추출 */
function sec_sqli_extract_mode_code(string $mode): string {
    $src = file_get_contents(__FILE__);
    if ($src === false) return '';
    if (preg_match("/case\s+'" . preg_quote($mode, '/') . "':\s*(.*?)(?=\n\s*(?:\/\/\s*\d+\.|case\s+'|default:))/s", $src, $m)) {
        return trim($m[0]);
    }
    return '';
}

add_action('init', function () {
    if (!isset($_GET['sqli_lab'])) {
        return;
    }

    global $wpdb;
    $forceReset = !empty($_GET['reset']);
    [$table, $notes] = sec_sqli_lab_seed($forceReset);
    $wpdb->show_errors(false);
    $wpdb->last_error = '';

    header('Content-Type: text/plain; charset=utf-8');

    $mode = isset($_GET['mode']) ? (string) wp_unslash($_GET['mode']) : '1';
    if (!empty($_GET['code'])) {
        $snippet = sec_sqli_extract_mode_code($mode);
        echo $snippet !== '' ? $snippet . "\n" : "mode must be 1..25\n";
        exit;
    }

    $rawQ       = isset($_GET['q']) && is_string($_GET['q']) ? $_GET['q'] : '1';
    $unslashQ   = wp_unslash($rawQ);
    $rawDir     = isset($_GET['dir']) && is_string($_GET['dir']) ? wp_unslash($_GET['dir']) : 'ASC';
    $unslashCol = isset($_GET['col']) && is_string($_GET['col']) ? wp_unslash($_GET['col']) : 'id, name';
    $unslashTbl = isset($_GET['tbl']) && is_string($_GET['tbl']) ? wp_unslash($_GET['tbl']) : $table;

    echo "MODE       : {$mode}" . ($forceReset ? " (RESET DONE)" : "") . "\n";
    echo "RAW \$_GET  : {$rawQ}\n";
    echo "UNSLASHED  : {$unslashQ}\n";
    echo str_repeat('-', 70) . "\n";

    $sql      = '';
    $rows     = [];
    $blindOut = null;
    $start    = microtime(true);

    switch ($mode) {
        // 1. 문자열형 WHERE
        case '1':
            $label = '1. 취약: 문자열형 WHERE 직접 결합';
            $sql   = "SELECT id, name, role FROM {$table} WHERE name = '{$unslashQ}'";
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 2. 숫자형 WHERE (따옴표 없어 wp_magic_quotes 무력)
        case '2':
            $label = '2. 취약: 숫자형 WHERE 직접 결합 (addslashes 무력)';
            $sql   = "SELECT id, name, role FROM {$table} WHERE id = {$rawQ}";
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 3. UNION-based (2컬럼)
        case '3':
            $label = '3. 취약: UNION-based (SELECT id, name)';
            $sql   = "SELECT id, name FROM {$table} WHERE id = {$rawQ}";
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 4. Error-based (MariaDB 에러 메시지 노출)
        case '4':
            $label = '4. 취약: Error-based (DB 에러 메시지 응답 노출)';
            $sql   = "SELECT id, name FROM {$table} WHERE id = {$rawQ}";
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 5. Boolean-based Blind (행 데이터 숨기고 존재 여부 1비트만 반환)
        case '5':
            $label    = '5. 취약: Boolean-based Blind (EXISTS 여부만 반환)';
            $sql      = "SELECT 1 FROM {$table} WHERE id = {$rawQ} LIMIT 1";
            $hit      = $wpdb->get_var($sql);
            $blindOut = ($hit !== null) ? 'EXISTS: true' : 'EXISTS: false';
            break;

        // 6. Time-based Blind (참/거짓 응답 동일, 소요 시간만 차이)
        case '6':
            $label    = '6. 취약: Time-based Blind (응답 동일, 소요 시간으로 판별)';
            $sql      = "SELECT 1 FROM {$table} WHERE id = {$rawQ} LIMIT 1";
            $wpdb->get_var($sql);
            $blindOut = 'STATUS: OK';
            break;

        // 7. LIKE 검색창 주입 (esc_like 누락)
        case '7':
            $label = '7. 취약: LIKE 검색 직접 결합 (esc_like 누락)';
            $sql   = "SELECT id, name, role FROM {$table} WHERE name LIKE '%{$unslashQ}%'";
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 8. IN (...) 절 주입
        case '8':
            $label = '8. 취약: IN (...) 절 가변 입력 직접 결합';
            $sql   = "SELECT id, name, role FROM {$table} WHERE id IN ({$unslashQ})";
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 9. Second-Order SQLi (1단계 prepare 저장 -> 2단계 DB 값 직접 결합)
        case '9':
            $label = '9. 취약: Second-Order SQLi (prepare 저장 후 DB 값 직접 결합)';
            $step  = isset($_GET['step']) ? (string) wp_unslash($_GET['step']) : 'read';
            if ($step === 'save') {
                $ins = $wpdb->prepare("INSERT INTO {$notes} (author_name, body) VALUES (%s, %s)", $unslashQ, 'saved via prepare()');
                $wpdb->query($ins);
                $sql      = $ins;
                $blindOut = "SAVED author_name={$unslashQ} (step=read 로 2차 실행 확인)";
            } else {
                $savedAuthor = (string) $wpdb->get_var("SELECT author_name FROM {$notes} ORDER BY id DESC LIMIT 1");
                $sql         = "SELECT id, name, role FROM {$table} WHERE name = '{$savedAuthor}'";
                $rows        = $wpdb->get_results($sql, ARRAY_A);
            }
            break;

        // 10. UPDATE 주입 (?reset=1 로 복구 가능)
        case '10':
            $label = '10. 취약: UPDATE SET 직접 결합 (?reset=1 로 초기화)';
            $sql   = "UPDATE {$table} SET name = '{$unslashQ}' WHERE id = 2";
            $wpdb->query($sql);
            $rows  = $wpdb->get_results("SELECT id, name, role FROM {$table} WHERE id = 2", ARRAY_A);
            break;

        // 11. ORDER BY 표현식 주입
        case '11':
            $label = '11. 취약: ORDER BY 직접 결합';
            $sql   = "SELECT id, name, salary FROM {$table} ORDER BY {$unslashQ}";
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 12. ORDER BY 방향(dir) 미검증
        case '12':
            $label = '12. 취약: 컬럼은 Allowlist, dir(ASC/DESC)만 미검증';
            $col   = match ($unslashQ) {
                'id'     => 'id',
                'name'   => 'name',
                'role'   => 'role',
                'salary' => 'salary',
                default  => 'role',
            };
            $sql  = "SELECT id, name, role, salary FROM {$table} ORDER BY {$col} {$rawDir}";
            $rows = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 13. ORDER BY 사이드 채널 (%i / sanitize_sql_orderby)
        case '13':
            $via = isset($_GET['via']) ? (string) wp_unslash($_GET['via']) : 'ident';
            if ($via === 'san') {
                $label = '13. 주의: sanitize_sql_orderby() (문법 차단, 민감 컬럼 정렬은 열림)';
                $safe  = sanitize_sql_orderby($unslashQ);
                if ($safe === false) {
                    $blindOut = '[BLOCKED] sanitize_sql_orderby() returned false';
                    break;
                }
                $sql = "SELECT id, name, salary FROM {$table} ORDER BY {$safe}";
            } else {
                $label = '13. 주의: WP 6.2+ %i 바인딩 (문법 차단, 민감 컬럼 정렬은 열림)';
                $sql   = $wpdb->prepare("SELECT id, name, salary FROM {$table} ORDER BY %i ASC", $unslashQ);
            }
            $rows = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 14. LIMIT / OFFSET 주입
        case '14':
            $label = '14. 취약: LIMIT 절 직접 결합';
            $sql   = "SELECT id, name, salary FROM {$table} ORDER BY id LIMIT {$unslashQ}";
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 15. 동적 테이블/컬럼명 미검증
        case '15':
            $label = '15. 취약: 동적 테이블/컬럼명 직접 결합';
            $sql   = "SELECT {$unslashCol} FROM {$unslashTbl}";
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 16. 따옴표 없는 우회 (wp_magic_quotes 무력 컨텍스트)
        case '16':
            $label = '16. 취약: 따옴표 없는 컨텍스트 (Hex/CHAR/숫자식 우회 가능)';
            $sql   = "SELECT id, name FROM {$table} WHERE name = {$rawQ}";
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 17. wp_unslash() 순서 실수 (slashed 상태 검사 후 이중 unslash)
        case '17':
            $label = '17. 취약: wp_unslash() 순서 실수 (검증 후 이중 unslash)';
            if (str_contains($rawQ, "'")) {
                $blindOut = '[BLOCKED] raw $_GET contained quote';
                break;
            }
            $val  = wp_unslash(wp_unslash($rawQ));
            $sql  = "SELECT id, name FROM {$table} WHERE name = '{$val}'";
            $rows = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 18. 단순 블랙리스트 치환
        case '18':
            $label    = '18. 취약: 단순 블랙리스트 치환 (str_ireplace)';
            $filtered = str_ireplace(['union', 'select', ' '], '', $unslashQ);
            $sql      = "SELECT id, name FROM {$table} WHERE id = {$filtered}";
            $rows     = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 19. $wpdb->prepare() 오용 패턴 (?sub=1..4)
        case '19':
            $sub = isset($_GET['sub']) ? (string) wp_unslash($_GET['sub']) : '1';
            if ($sub === '2') {
                $label = '19-2. prepare() 오용: ORDER BY %s (리터럴 문자열 취급)';
                $sql   = $wpdb->prepare("SELECT id, name, salary FROM {$table} ORDER BY %s", $unslashQ);
            } elseif ($sub === '3') {
                $label = '19-3. 오용: esc_sql()만 믿고 따옴표 생략';
                $esc   = esc_sql($unslashQ);
                $sql   = "SELECT id, name FROM {$table} WHERE id = {$esc}";
            } elseif ($sub === '4') {
                $label = '19-4. prepare() 오용: 중첩 prepare() 호출';
                $inner = $wpdb->prepare("SELECT id, name FROM {$table} WHERE name LIKE %s", '%' . $unslashQ . '%');
                $sql   = $wpdb->prepare($inner);
            } else {
                $label = '19-1. prepare() 오용: 쿼리 문자열에 변수 직접 보간';
                $sql   = $wpdb->prepare("SELECT id, name FROM {$table} WHERE name = '{$unslashQ}'");
            }
            $rows = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 20. Stacked Queries 검증 (mysqli 단일 쿼리 제한 확인)
        case '20':
            $label = '20. 검증: Stacked Queries (; 멀티 쿼리 차단 여부)';
            $sql   = "SELECT id, name FROM {$table} WHERE id = {$unslashQ}";
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 21. 방어: 일반 값 $wpdb->prepare() (%d / %s)
        case '21':
            $label = '21. 방어: $wpdb->prepare() (%d, %s 바인딩)';
            $sql   = $wpdb->prepare("SELECT id, name, role FROM {$table} WHERE id = %d OR name = %s", (int) $unslashQ, $unslashQ);
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 22. 방어: IN (...) 가변 배열 안전 바인딩
        case '22':
            $label = '22. 방어: IN (...) intval + 동적 %d 플레이스홀더';
            $ids   = array_values(array_filter(array_map('intval', explode(',', $unslashQ)), fn($n) => $n > 0));
            if (empty($ids)) {
                $blindOut = '(유효한 정수 ID 없음)';
                break;
            }
            $ph   = implode(',', array_fill(0, count($ids), '%d'));
            $sql  = $wpdb->prepare("SELECT id, name, role FROM {$table} WHERE id IN ({$ph})", $ids);
            $rows = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 23. 방어: LIKE 안전 바인딩 (esc_like + prepare)
        case '23':
            $label = '23. 방어: esc_like() + $wpdb->prepare()';
            $like  = '%' . $wpdb->esc_like($unslashQ) . '%';
            $sql   = $wpdb->prepare("SELECT id, name, role FROM {$table} WHERE name LIKE %s", $like);
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 24. 방어: ORDER BY / 방향 / 컬럼 match Allowlist 매핑
        case '24':
            $label = '24. 방어: match Allowlist 매핑 (col + dir 고정)';
            $col   = match ($unslashQ) {
                'name'   => 'name',
                'salary' => 'salary',
                default  => 'id',
            };
            $dir  = strtoupper($rawDir) === 'DESC' ? 'DESC' : 'ASC';
            $sql  = "SELECT id, name, salary FROM {$table} ORDER BY {$col} {$dir}";
            $rows = $wpdb->get_results($sql, ARRAY_A);
            break;

        // 25. 방어/점검: DB 계정 최소 권한 상태 확인
        case '25':
            $label = '25. 점검: 현재 DB 계정 권한 (SHOW GRANTS)';
            $sql   = 'SHOW GRANTS FOR CURRENT_USER()';
            $rows  = $wpdb->get_results($sql, ARRAY_A);
            break;

        default:
            echo "mode must be 1..25\n";
            exit;
    }

    $elapsedMs = round((microtime(true) - $start) * 1000, 1);

    echo "[{$label}]\n";
    echo "실행 SQL   : {$sql}\n";
    echo "소요 시간  : {$elapsedMs} ms\n";
    if ($wpdb->last_error !== '') {
        echo "DB 에러    : {$wpdb->last_error}\n";
    }
    if ($blindOut !== null) {
        echo "결과       : {$blindOut}\n";
    } elseif (!empty($rows)) {
        echo "결과 행    : " . wp_json_encode($rows, JSON_UNESCAPED_UNICODE) . "\n";
    } else {
        echo "결과 행    : (없음)\n";
    }

    $snippet = sec_sqli_extract_mode_code($mode);
    if ($snippet !== '') {
        echo "\n[코드 / Sink]\n{$snippet}\n";
    }

    exit;
});

// [sqli_lab_list] 숏코드: 페이지 내에서 테스트 실행 + 모드 1~25 전체 sink 코드 확인
add_shortcode('sqli_lab_list', function () {
    $u = home_url('/');
    $modes = [
        '1'  => ['문자열형 WHERE',        'q=Alice'],
        '2'  => ['숫자형 WHERE',          'q=1'],
        '3'  => ['UNION-based (2컬럼)',   'q=1'],
        '4'  => ['Error-based (DB 에러)', 'q=1'],
        '5'  => ['Boolean-based Blind',   'q=1'],
        '6'  => ['Time-based Blind',      'q=1'],
        '7'  => ['LIKE 검색 (esc_like 누락)', 'q=Ali'],
        '8'  => ['IN (...) 절 주입',      'q=1,2'],
        '9'  => ['Second-Order SQLi',     'step=read'],
        '10' => ['UPDATE 주입',           'q=Alice'],
        '11' => ['ORDER BY 표현식 주입',  'q=name'],
        '12' => ['ORDER BY dir 미검증',   'q=role&dir=ASC'],
        '13' => ['ORDER BY %i / sanitize','q=id'],
        '14' => ['LIMIT / OFFSET 주입',   'q=2'],
        '15' => ['동적 테이블·컬럼명',    'col=id,name'],
        '16' => ['따옴표 없는 컨텍스트',  'q=0x416c696365'],
        '17' => ['wp_unslash 순서 실수',  'q=Alice'],
        '18' => ['단순 블랙리스트 치환',  'q=1'],
        '19' => ['prepare() 오용 (?sub=1..4)', 'sub=1&q=Alice'],
        '20' => ['Stacked Queries 검증',  'q=1'],
        '21' => ['방어: prepare (%d/%s)', 'q=1'],
        '22' => ['방어: IN 가변 배열',    'q=1,3'],
        '23' => ['방어: LIKE esc_like',   'q=Ali'],
        '24' => ['방어: match Allowlist', 'q=salary&dir=DESC'],
        '25' => ['점검: DB 계정 권한',    ''],
    ];
    $preStyle = 'font-size:12px;line-height:1.45;color:#1d2327;background:#f6f7f7;border:1px solid #dcdcde;padding:10px;overflow:auto;white-space:pre-wrap;margin:6px 0 14px;';

    $out  = '<h3>SQLi Lab (mode 1~25)</h3>';
    $out .= '<p>공통 입력: <code>$rawQ = $_GET[\'q\'] ?? \'1\'; $unslashQ = wp_unslash($rawQ);</code> | 초기화: <a href="' . esc_url($u . '?sqli_lab=1&reset=1') . '">?sqli_lab=1&amp;reset=1</a></p>';
    $out .= '<div style="border:1px solid #c3c4c7;background:#fff;padding:12px;margin:12px 0;">';
    $out .= '<strong>빠른 테스트 (페이지 내에서 결과 + 코드 확인)</strong><div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px;">';
    $out .= '<select id="sqli-mode">';
    foreach ($modes as $m => [$label, $qs]) {
        $out .= '<option value="' . esc_attr($m) . '">mode ' . esc_html($m) . ': ' . esc_html($label) . '</option>';
    }
    $out .= '</select>';
    $out .= '<input id="sqli-q" type="text" value="Alice" style="min-width:240px;padding:4px 8px;" placeholder="q 파라미터" />';
    $out .= '<input id="sqli-dir" type="text" value="ASC" style="width:120px;padding:4px 8px;" placeholder="dir (12,24)" />';
    $out .= '<button type="button" id="sqli-run" style="padding:4px 12px;cursor:pointer;">실행</button>';
    $out .= '</div><pre id="sqli-out" style="' . $preStyle . 'display:none;"></pre></div>';

    $out .= '<ol>';
    foreach ($modes as $m => [$label, $qs]) {
        $href    = $u . '?sqli_lab=1&mode=' . $m . ($qs !== '' ? '&' . $qs : '');
        $codeUrl = $u . '?sqli_lab=1&mode=' . $m . '&code=1';
        $code    = sec_sqli_extract_mode_code($m);
        $out .= '<li><a href="' . esc_url($href) . '">mode ' . esc_html($m) . ': ' . esc_html($label) . '</a>'
              . ' (<a href="' . esc_url($codeUrl) . '">코드만 보기</a>)'
              . '<pre style="' . $preStyle . '"><code>' . esc_html($code) . '</code></pre></li>';
    }
    $out .= '</ol>';
    $out .= '<script>(function(){var btn=document.getElementById("sqli-run"),m=document.getElementById("sqli-mode"),q=document.getElementById("sqli-q"),d=document.getElementById("sqli-dir"),o=document.getElementById("sqli-out"),u=' . wp_json_encode($u) . ';btn.addEventListener("click",async function(){var r=await fetch(u+"?sqli_lab=1&mode="+encodeURIComponent(m.value)+"&q="+encodeURIComponent(q.value)+"&dir="+encodeURIComponent(d.value));o.style.display="block";o.textContent="[HTTP "+r.status+"]\n"+await r.text();});})();</script>';
    return $out;
});
