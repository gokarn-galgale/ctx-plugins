#!/bin/bash
set -e

PROJECT_DIR="$(pwd)"

# Verify required PHP extensions
php -r '
$req = ["curl", "openssl", "dom", "xml", "json", "session", "ctype"];
$missing = array_filter($req, fn($e) => !extension_loaded($e));
if (version_compare(PHP_VERSION, "8.1.0", "<")) {
    fwrite(STDERR, "PHP 8.1+ required, found " . PHP_VERSION . "\n");
    exit(1);
}
if ($missing) {
    fwrite(STDERR, "Missing PHP extensions: " . implode(", ", $missing) . "\n");
    exit(1);
}
'

# Router script replicating .htaccess security & rewrite rules for php -S
cat > "$PROJECT_DIR/router.php" <<'EOF'
<?php
declare(strict_types=1);

if (PHP_SAPI !== 'cli-server') {
    http_response_code(403);
    exit;
}

$root = realpath(__DIR__);
$rawPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH);
$path = is_string($rawPath) ? rawurldecode($rawPath) : '';

if ($path === '' || str_contains($path, "\0") || str_contains($path, '\\')
    || preg_match('~(^|/)\.\.(?:/|$)~', $path)) {
    http_response_code(400);
    exit('Bad request');
}

$rel = ltrim($path, '/');
$base = basename($rel);

// Block dotfiles, sensitive extensions, internal dirs, and this router
if ($rel === 'router.php'
    || ($base !== '' && str_starts_with($base, '.'))
    || preg_match('~\.(ini|jtv|zip|log|lock|bak|env)$~i', $base)
    || preg_match('~^(?:\.|test/|tests/|storage/|app/(?:Core|Views|assets/data)/)~i', $rel)) {
    http_response_code(403);
    exit('Forbidden');
}

$_SERVER['TSJIO_REWRITE'] = '1';

$servePhp = static function (string $file, array $params = []) use ($root): void {
    $target = realpath($root . '/' . ltrim($file, '/'));
    if ($target === false || !str_starts_with($target, $root . DIRECTORY_SEPARATOR) || !is_file($target)) {
        http_response_code(404);
        exit('Not found');
    }
    if ($params) {
        $_GET = array_merge($_GET, $params);
    }
    $scriptName = '/' . ltrim(str_replace(DIRECTORY_SEPARATOR, '/', substr($target, strlen($root))), '/');
    $_SERVER['SCRIPT_FILENAME'] = $target;
    $_SERVER['SCRIPT_NAME'] = $scriptName;
    $_SERVER['PHP_SELF'] = $scriptName;
    chdir(dirname($target));
    require $target;
};

// Rewrites from app/catchup/.htaccess
if (preg_match('~^app/catchup/(.+)$~', $rel, $sub)) {
    $c = $sub[1];
    $rules = [
        ['~^([0-9]{1,10})/([a-zA-Z0-9_-]{1,64})/([0-9T]+)/([0-9T]+)\.m3u8$~', 'app/catchup/cpapi.php', ['id', 'srno', 'begin', 'end']],
        ['~^cpSonyAuth(?:\.php)?$~', 'app/stream.php', [], ['legacy' => 'sony', 'catchup' => '1']],
        ['~^cpauth(?:\.php)?$~', 'app/stream.php', [], ['legacy' => 'auth', 'catchup' => '1']],
        ['~^cpstream(?:\.php)?$~', 'app/stream.php', [], ['catchup' => '1']],
        ['~^(cp|cplay)_([a-f0-9]+)/?$~i', null, [], []],
        ['~^ts_catchup_([0-9]+)_([a-z0-9-]+)_([0-9T]+)_([0-9T]+)\.m3u8/?$~i', 'app/catchup/cpapi.php', ['id', 'srno', 'begin', 'end']],
        ['~^(cp|cplay|cpapi)$~', null, [], []],
    ];
    foreach ($rules as [$pattern, $target, $keys, $extra]) {
        if (preg_match($pattern, $c, $m)) {
            if ($target === null) {
                if (count($m) === 3) {
                    $servePhp('app/catchup/' . strtolower($m[1]) . '.php', ['data' => $m[2]]);
                } else {
                    $servePhp('app/catchup/' . $m[1] . '.php');
                }
                exit;
            }
            $params = $extra ?? [];
            foreach ($keys as $i => $k) {
                $params[$k] = $m[$i + 1];
            }
            $servePhp($target, $params);
            exit;
        }
    }
}

// Rewrites from app/.htaccess
if (preg_match('~^app/(.+)$~', $rel, $sub)) {
    $a = $sub[1];
    $rules = [
        ['~^watch/([0-9]{1,10})/?$~', 'app/play.php', ['id']],
        ['~^channel/([0-9]{1,10})/?$~', 'app/details.php', ['id']],
        ['~^guide/([0-9]{1,10})/(0|-[1-7])/?$~', 'app/catchup/cp.php', ['id', 'day']],
        ['~^replay/([0-9]{1,10})/([a-zA-Z0-9_-]{1,64})/([0-9T]+)/([0-9T]+)/?$~', 'app/catchup/cplay.php', ['id', 'srno', 'begin', 'end']],
        ['~^live/([0-9]{1,10})\.m3u8$~', 'app/live.php', ['id']],
        ['~^playlist\.m3u$~', 'app/playlist.php', []],
        ['~^s_live(?:\.php)?$~', 'app/stream.php', [], ['legacy' => 'sony']],
        ['~^auth(?:\.php)?$~', 'app/stream.php', [], ['legacy' => 'auth']],
        ['~^(details|play)_([a-f0-9]+)/?$~i', null, [], []],
        ['~^ts_live_([0-9]+)\.m3u8/?$~i', 'app/live.php', ['id']],
        ['~^ts_sony_live_([0-9]+)\.m3u8/?$~i', 'app/live.php', ['id']],
        ['~^tsjio_playlist\.m3u/?$~i', 'app/playlist.php', []],
        ['~^(details|play|live|stream|playlist|settings|channels)$~', null, [], []],
    ];
    foreach ($rules as [$pattern, $target, $keys, $extra]) {
        if (preg_match($pattern, $a, $m)) {
            if ($target === null) {
                if (count($m) === 3) {
                    $servePhp('app/' . strtolower($m[1]) . '.php', ['data' => $m[2]]);
                } else {
                    $servePhp('app/' . $m[1] . '.php');
                }
                exit;
            }
            $params = $extra ?? [];
            foreach ($keys as $i => $k) {
                $params[$k] = $m[$i + 1];
            }
            $servePhp($target, $params);
            exit;
        }
    }
}

// Root extensionless PHP rewrite
if (preg_match('~^([a-zA-Z0-9_-]+)$~', $rel, $m) && is_file($root . '/' . $m[1] . '.php')) {
    $servePhp($m[1] . '.php');
    exit;
}

// Existing file or directory index
$full = realpath($root . '/' . $rel);
if ($full !== false && str_starts_with($full, $root)) {
    if (is_dir($full) && is_file($full . '/index.php')) {
        $servePhp(rtrim($rel, '/') . '/index.php');
        exit;
    }
    if (is_file($full)) {
        if (str_ends_with(strtolower($full), '.php')) {
            $servePhp($rel);
            exit;
        }
        return false; // Let php -S serve static assets
    }
}

http_response_code(404);
exit('Not found');
EOF

echo "TS-JioTV setup complete (router.php created)."
