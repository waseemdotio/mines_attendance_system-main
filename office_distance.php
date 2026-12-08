<?php
/**
 * office_distance.php
 * - User ki current location (browser GPS) leta hai
 * - Address nikalta hai (OpenStreetMap Nominatim)
 * - Directorate General of Mines & Minerals, Punjab (Poonch House, Lahore) tak
 *   road distance (OSRM) + seedhi distance (Haversine) nikalta hai
 * - Sab kuch MySQL table `user_locations` mein save karta hai
 */
session_start();

// Save request par PHP ke warning/notice JSON ko kharab na karen (page par "Location save nahi hui" ki ek wajah ye hoti hai)
if (($_GET['action'] ?? '') === 'save') {
    ini_set('display_errors', '0');
    ob_start();
    register_shutdown_function(function () {
        $e = error_get_last();
        if ($e && in_array($e['type'], [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR], true)) {
            while (ob_get_level()) { ob_end_clean(); }
            if (!headers_sent()) { header('Content-Type: application/json; charset=utf-8'); http_response_code(500); }
            echo json_encode(['ok' => false, 'error' => 'Server error: ' . $e['message']]);
        }
    });
}

/* ====================== CONFIG ====================== */
// Database connection (db.php se $conn - mysqli - milta hai)
require_once __DIR__ . '/db.php';

const DEST_NAME = 'Directorate General of Mines & Minerals, Punjab, Poonch House Office, Multan Rd, Chauburji Quarters, Lahore 54000';
// NOTE: Google Maps mein office pin par right-click karke exact coordinates yahan paste kar lein
const DEST_LAT  = 31.5553;
const DEST_LNG  = 74.3020;

// Login user ki pehchan: session mein `device_user_id` hota hai (dashboards ki tarah)
$deviceUserId = $_SESSION['device_user_id'] ?? null;
$userId   = null;   // users.id
$userName = null;   // users.name
if ($deviceUserId !== null) {
    $q = $conn->prepare('SELECT id, name FROM users WHERE device_user_id = ? LIMIT 1');
    if ($q) {
        $dev = (string)$deviceUserId;
        $q->bind_param('s', $dev);
        $q->execute();
        $row = $q->get_result()->fetch_assoc();
        $q->close();
        if ($row) { $userId = (int)$row['id']; $userName = trim((string)$row['name']); }
    }
}
if (($userName === null || $userName === '') && !empty($_SESSION['name'])) { $userName = (string)$_SESSION['name']; }
if (($userName === null || $userName === '') && !empty($_SESSION['username'])) { $userName = (string)$_SESSION['username']; }

if (empty($_SESSION['csrf'])) {
    $_SESSION['csrf'] = bin2hex(random_bytes(16));
}

/* ====================== HELPERS ====================== */
function ensureTable(mysqli $conn): void {
    $conn->query("CREATE TABLE IF NOT EXISTS user_locations (
        id INT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
        user_id INT NULL,
        device_user_id VARCHAR(50) NULL,
        user_name VARCHAR(150) NULL,
        latitude DECIMAL(10,7) NOT NULL,
        longitude DECIMAL(10,7) NOT NULL,
        accuracy_m INT NULL,
        address TEXT NULL,
        distance_straight_km DECIMAL(8,2) NULL,
        distance_road_km DECIMAL(8,2) NULL,
        duration_min INT NULL,
        ip_address VARCHAR(45) NULL,
        source VARCHAR(20) NULL,
        created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
        INDEX (user_id)
    ) CHARACTER SET utf8mb4");

    // Agar table pehle se bani hui hai to naye columns add kar do
    $cols = [];
    if ($rs = $conn->query("SHOW COLUMNS FROM user_locations")) {
        while ($c = $rs->fetch_assoc()) { $cols[] = $c['Field']; }
    }
    if (!in_array('device_user_id', $cols, true)) {
        $conn->query("ALTER TABLE user_locations ADD device_user_id VARCHAR(50) NULL AFTER user_id");
    }
    if (!in_array('user_name', $cols, true)) {
        $conn->query("ALTER TABLE user_locations ADD user_name VARCHAR(150) NULL AFTER device_user_id");
    }
    if (!in_array('source', $cols, true)) {
        $conn->query("ALTER TABLE user_locations ADD source VARCHAR(20) NULL AFTER ip_address");   // login / qr_scan
    }
}

function lookupUserByDevice(mysqli $conn, string $dev): array {
    $id = null; $name = null;
    try {
        $q = $conn->prepare('SELECT id, name FROM users WHERE device_user_id = ? LIMIT 1');
        $q->bind_param('s', $dev);
        $q->execute();
        $row = $q->get_result()->fetch_assoc();
        $q->close();
        if ($row) { $id = (int)$row['id']; $name = trim((string)$row['name']); }
    } catch (Throwable $e) { /* ignore */ }
    if ($name === null || $name === '') {
        try {
            $q = $conn->prepare('SELECT name FROM device_users WHERE device_user_id = ? LIMIT 1');
            $q->bind_param('s', $dev);
            $q->execute();
            $row = $q->get_result()->fetch_assoc();
            $q->close();
            if ($row) { $name = trim((string)$row['name']); }
        } catch (Throwable $e) { /* ignore */ }
    }
    return [$id, $name];
}

function haversineKm(float $lat1, float $lon1, float $lat2, float $lon2): float {
    $r = 6371.0;
    $dLat = deg2rad($lat2 - $lat1);
    $dLon = deg2rad($lon2 - $lon1);
    $a = sin($dLat / 2) ** 2 + cos(deg2rad($lat1)) * cos(deg2rad($lat2)) * sin($dLon / 2) ** 2;
    return $r * 2 * atan2(sqrt($a), sqrt(1 - $a));
}

function httpGetJson(string $url): ?array {
    $ch = curl_init($url);
    curl_setopt_array($ch, [
        CURLOPT_RETURNTRANSFER => true,
        CURLOPT_TIMEOUT        => 10,
        CURLOPT_CONNECTTIMEOUT => 6,
        CURLOPT_FOLLOWLOCATION => true,
        CURLOPT_USERAGENT      => 'MinesAttendanceSystem/1.0 (attendance location lookup)',
        CURLOPT_HTTPHEADER     => ['Accept: application/json', 'Accept-Language: en'],
    ]);
    $body = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    if ($body === false || $code !== 200) return null;
    $json = json_decode($body, true);
    return is_array($json) ? $json : null;
}

// Address nikalna: pehle OpenStreetMap (Nominatim), na mile to BigDataCloud
function reverseGeocode(float $lat, float $lng): ?string {
    $geo = httpGetJson('https://nominatim.openstreetmap.org/reverse?format=jsonv2&zoom=18&addressdetails=1&lat=' . $lat . '&lon=' . $lng);
    if ($geo && !empty($geo['display_name'])) { return (string)$geo['display_name']; }

    $bd = httpGetJson('https://api.bigdatacloud.net/data/reverse-geocode-client?localityLanguage=en&latitude=' . $lat . '&longitude=' . $lng);
    if ($bd) {
        $parts = [];
        foreach (['locality', 'city', 'principalSubdivision', 'countryName'] as $k) {
            $v = trim((string)($bd[$k] ?? ''));
            if ($v !== '' && !in_array($v, $parts, true)) { $parts[] = $v; }
        }
        if ($parts) { return implode(', ', $parts); }
    }
    return null;
}

/* ====================== AJAX: SAVE LOCATION ====================== */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_GET['action'] ?? '') === 'save') {
    header('Content-Type: application/json; charset=utf-8');

    $in = json_decode(file_get_contents('php://input'), true) ?: [];

    if (!hash_equals($_SESSION['csrf'], (string)($in['csrf'] ?? ''))) {
        http_response_code(403);
        while (ob_get_level()) { ob_end_clean(); } echo json_encode(['ok' => false, 'error' => 'Invalid token']);
        exit;
    }

    // Agar ye employee_status.php (QR scan page) se aayi hai to location us card wale employee ke naam par jati hai.
    // Is ke liye page ne session mein ek ek-martaba token rakha hota hai.
    $source  = 'login';
    $isScan  = false;
    $scanTok = (string)($in['scan_token'] ?? '');
    if ($scanTok !== '') {
        $sl = $_SESSION['scan_loc'] ?? null;
        if (!is_array($sl) || !hash_equals((string)($sl['token'] ?? ''), $scanTok)) {
            http_response_code(403);
            while (ob_get_level()) { ob_end_clean(); } echo json_encode(['ok' => false, 'error' => 'Invalid scan token']);
            exit;
        }
        $source       = 'qr_scan';
        $isScan       = true;
        $slId = trim((string)($sl['id'] ?? ''));
        if ($slId !== '') {
            $deviceUserId = $slId;
            [$userId, $userName] = lookupUserByDevice($conn, $deviceUserId);
        } else {
            // bina login QR scan (leaves_record / new_daily): koi user nahi, sirf label
            $deviceUserId = null;
            $userId       = null;
            $userName     = trim((string)($sl['label'] ?? '')) !== '' ? trim((string)$sl['label']) : 'QR Scan';
        }
    }

    $lat = filter_var($in['lat'] ?? null, FILTER_VALIDATE_FLOAT);
    $lng = filter_var($in['lng'] ?? null, FILTER_VALIDATE_FLOAT);
    $acc = isset($in['accuracy']) ? (int)round((float)$in['accuracy']) : null;

    if ($lat === false || $lng === false || abs($lat) > 90 || abs($lng) > 180) {
        http_response_code(422);
        while (ob_get_level()) { ob_end_clean(); } echo json_encode(['ok' => false, 'error' => 'Invalid coordinates']);
        exit;
    }

    // Dashboard ko batao ke is login mein location save ho rahi hai (dobara na maange)
    // Session ko jaldi chhod do, taake lambi network calls ke dauran baqi pages na ruken
    if ($isScan) { $_SESSION['scan_loc_last'] = time(); } else { $_SESSION['loc_saved'] = 1; }
    session_write_close();

    // 1) Address (reverse geocoding)
    $address = null;
    // (a) browser (phone) ne apne internet se jo address nikala wo bhej diya ho
    $clientAddr = trim(strip_tags((string)($in['address'] ?? '')));
    if ($clientAddr !== '') { $address = mb_substr($clientAddr, 0, 500); }
    // (b) warna server khud nikalta hai
    if ($address === null) { $address = reverseGeocode((float)$lat, (float)$lng); }

    // 2) Seedhi distance
    $straight = round(haversineKm($lat, $lng, DEST_LAT, DEST_LNG), 2);

    // 3) Road distance + time (OSRM)
    $road = null; $mins = null; $geometry = null;
    $route = httpGetJson(sprintf(
        'https://router.project-osrm.org/route/v1/driving/%s,%s;%s,%s?overview=full&geometries=geojson',
        $lng, $lat, DEST_LNG, DEST_LAT
    ));
    if ($route && ($route['code'] ?? '') === 'Ok' && !empty($route['routes'][0])) {
        $road = round($route['routes'][0]['distance'] / 1000, 2);
        $mins = (int)round($route['routes'][0]['duration'] / 60);
        $geometry = $route['routes'][0]['geometry'] ?? null;
    }

    // 4) Database mein save
    try {
        ensureTable($conn);
        $ip = $_SERVER['REMOTE_ADDR'] ?? null;
        $st = $conn->prepare("INSERT INTO user_locations
            (user_id, device_user_id, user_name, latitude, longitude, accuracy_m, address, distance_straight_km, distance_road_km, duration_min, ip_address, source)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?)");
        $devStr = $deviceUserId !== null ? (string)$deviceUserId : null;
        $st->bind_param('issddisddiss', $userId, $devStr, $userName, $lat, $lng, $acc, $address, $straight, $road, $mins, $ip, $source);
        $st->execute();
        $id = $conn->insert_id;
        $st->close();
    } catch (Throwable $e) {
        session_start(); if ($isScan) { unset($_SESSION['scan_loc_last']); } else { unset($_SESSION['loc_saved']); } session_write_close();   // save fail hui, agli dafa dobara koshish ho
        http_response_code(500);
        while (ob_get_level()) { ob_end_clean(); } echo json_encode(['ok' => false, 'error' => 'Database error']);
        exit;
    }

    while (ob_get_level()) { ob_end_clean(); } echo json_encode([
        'ok'          => true,
        'id'          => $id,
        'address'     => $address,
        'user_name'   => $userName,
        'straight_km' => $straight,
        'road_km'     => $road,
        'minutes'     => $mins,
        'geometry'    => $geometry,
        'maps_url'    => "https://www.google.com/maps/dir/?api=1&origin={$lat},{$lng}&destination=" . DEST_LAT . ',' . DEST_LNG,
    ]);
    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Distance to Mines & Minerals Office</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<style>
  body{font-family:system-ui,Arial,sans-serif;background:#f3f5f8;margin:0;padding:24px;color:#1b2430}
  .card{max-width:960px;margin:0 auto;background:#fff;border-radius:14px;padding:24px;box-shadow:0 4px 18px rgba(0,0,0,.08)}
  h1{font-size:20px;margin:0 0 6px}
  .dest{color:#566;font-size:14px;margin-bottom:18px}
  button{background:#1a73e8;color:#fff;border:0;border-radius:8px;padding:10px 18px;font-size:15px;cursor:pointer}
  button:disabled{opacity:.6;cursor:default}
  .row{display:flex;gap:12px;margin-top:18px;flex-wrap:wrap}
  .box{flex:1;min-width:140px;background:#f0f5ff;border-radius:10px;padding:14px;text-align:center}
  .box b{display:block;font-size:24px;color:#1a73e8}
  .box span{font-size:12px;color:#556}
  #msg{margin-top:14px;font-size:14px}
  .err{color:#c62828}
  .help{display:none;margin-top:12px;background:#fff6e5;border:1px solid #ffd27a;border-radius:10px;padding:12px 14px;font-size:13.5px;line-height:1.6}
  .help ol{margin:6px 0 0 18px;padding:0}
  #map{height:460px;border-radius:12px;margin-top:18px;border:1px solid #dde3ec}
  a.link{display:inline-block;margin-top:14px;color:#1a73e8}
  .tip{font-size:12.5px;color:#667;margin-top:8px}
  .dist-label{background:#1a73e8;color:#fff;border:0;border-radius:8px;font-weight:700;font-size:13px;padding:4px 10px;box-shadow:0 2px 8px rgba(0,0,0,.3)}
  .dist-label:before{display:none}
  .office-label{background:#e53935;color:#fff;border:0;border-radius:6px;font-weight:600;font-size:12px;box-shadow:0 2px 6px rgba(0,0,0,.3)}
  .office-label:before{display:none}
  #pinbox{display:none;margin-top:12px;background:#10202f;color:#9ef0b8;border-radius:10px;padding:12px 14px;font:13px/1.6 ui-monospace,Consolas,monospace;white-space:pre}
  /* ---- Route animation: jugnu (firefly) line + udta kabootar ---- */
  .firefly{filter:drop-shadow(0 0 5px #ffd54a) drop-shadow(0 0 11px #ffb300);animation:ffFlow 1.1s linear infinite}
  @keyframes ffFlow{to{stroke-dashoffset:-16}}
  .trail-line{filter:drop-shadow(0 0 6px rgba(26,115,232,.75))}
  .pg-rot{width:56px;height:36px;transform-origin:50% 50%;will-change:transform}
  .pg-bob{width:56px;height:36px;animation:pgBob .75s ease-in-out infinite alternate;filter:drop-shadow(0 8px 5px rgba(0,0,0,.35))}
  .pg-bob svg{overflow:visible;display:block}
  @keyframes pgBob{from{transform:translateY(-2.5px)}to{transform:translateY(2.5px)}}
  .pg-wing{transform-box:fill-box;transform-origin:100% 100%;animation:pgFlap .42s ease-in-out infinite alternate}
  .pg-wing.back{animation-delay:-.21s;opacity:.85}
  @keyframes pgFlap{from{transform:rotate(-40deg) scaleY(1.08)}to{transform:rotate(24deg) scaleY(.68)}}
  .pg-letter{transform-box:fill-box;transform-origin:0% 0%;animation:ltSwing .7s ease-in-out infinite alternate;transition:opacity .5s,transform .5s}
  @keyframes ltSwing{from{transform:rotate(-7deg)}to{transform:rotate(9deg)}}
  .delivered .pg-letter{opacity:0;animation:none;transform:translateY(16px) rotate(35deg)}   /* office par khat de diya */
  .landed .pg-bob{animation:none}
  .landed .pg-wing{animation:none;transform:rotate(16deg) scaleY(.78)}
  .pin-pop{transform-origin:50% 100%;animation:pinPop .85s ease-out}
  @keyframes pinPop{0%{transform:scale(1)}35%{transform:scale(1.28) translateY(-7px)}65%{transform:scale(.94)}100%{transform:scale(1)}}
  @media (prefers-reduced-motion: reduce){.firefly,.pg-bob,.pg-wing,.pg-letter,.pin-pop{animation:none}}
</style>
</head>
<body>
<div class="card">
  <h1>Office tak ka distance</h1>
  <div class="dest">📍 <?= htmlspecialchars(DEST_NAME) ?></div>

  <button id="btn">Meri location se distance dekhein</button>
  <div id="msg"></div>

  <div class="help" id="help">
    <b>Location block hai. Is tarah allow karein:</b>
    <ol>
      <li>Address bar mein <b>location icon</b> (ya taale wale icon) par click karein → <b>Allow</b> / <b>Reset permission</b> chunein.</li>
      <li>Phir page <b>Reload</b> (F5) karein ya upar wala button dobara dabayein.</li>
      <li>Windows par: <i>Settings → Privacy &amp; security → Location</i> mein <b>Location services</b> ON hon aur Chrome ko ijazat ho.</li>
    </ol>
    <div style="margin-top:8px"><b>Ya phir:</b> neeche map par apni jagah par <b>click</b> kar dein, distance us point se nikal aayega.</div>
  </div>

  <div id="result" style="display:none">
    <div class="row">
      <div class="box"><b id="road">-</b><span>Road distance (km)</span></div>
      <div class="box"><b id="time">-</b><span>Safar ka waqt (min)</span></div>
      <div class="box"><b id="straight">-</b><span>Seedhi distance (km)</span></div>
    </div>
    <p id="addr" style="font-size:14px;margin-top:16px;white-space:pre-line"></p>
    <a id="gmaps" class="link" target="_blank" rel="noopener">Google Maps mein route kholein →</a>
  </div>

  <div id="pinbox"></div>
  <div id="map"></div>
  <button type="button" id="replay" style="display:none;margin-top:10px;background:#fff;color:#1a73e8;border:1.5px solid #1a73e8;padding:7px 14px;font-size:13.5px">🕊 Kabootar dobara udayein</button>
  <div class="tip">🔵 Neeli moti line = aap ki location se office tak ka route &nbsp;|&nbsp; 🟢 Aap &nbsp;|&nbsp; 📍 Office (laal pin)</div>
</div>

<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script>
const CSRF = <?= json_encode($_SESSION['csrf']) ?>;
const DEST = [<?= DEST_LAT ?>, <?= DEST_LNG ?>];
const btn  = document.getElementById('btn');
const msg  = document.getElementById('msg');
const help = document.getElementById('help');

function setMsg(t, isErr){ msg.textContent = t; msg.className = isErr ? 'err' : ''; }

/* ---------- Map ---------- */
const map = L.map('map').setView(DEST, 14);
L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {
  maxZoom: 19, attribution: '&copy; OpenStreetMap contributors'
}).addTo(map);

const dot = c => L.divIcon({
  className: '',
  html: `<div style="width:18px;height:18px;border-radius:50%;background:${c};border:3px solid #fff;box-shadow:0 0 0 2px ${c},0 2px 8px rgba(0,0,0,.4)"></div>`,
  iconSize: [18, 18], iconAnchor: [9, 9]
});

// Office ka pin (laal teardrop pin, neeche ki nok exact coordinates par)
const pinIcon = L.divIcon({
  className: '',
  html: `<svg width="38" height="50" viewBox="0 0 38 50" style="filter:drop-shadow(0 3px 4px rgba(0,0,0,.45))">
           <path d="M19 49C19 49 3 29.5 3 18.5a16 16 0 0 1 32 0C35 29.5 19 49 19 49z" fill="#e53935" stroke="#fff" stroke-width="2.5"/>
           <circle cx="19" cy="18.5" r="6.5" fill="#fff"/>
         </svg>`,
  iconSize: [38, 50], iconAnchor: [19, 49], popupAnchor: [0, -46], tooltipAnchor: [20, -28]
});

const EDIT_PIN = new URLSearchParams(location.search).get('pin') === '1';   // ?pin=1 => pin ko drag karke theek karein
const officeMarker = L.marker(DEST, {icon: pinIcon, draggable: EDIT_PIN, zIndexOffset: 1000}).addTo(map);
officeMarker.bindTooltip('Mines &amp; Minerals Office', {permanent: true, direction: 'right', className: 'office-label'});
officeMarker.bindPopup('<b>Directorate General of Mines &amp; Minerals</b><br>Poonch House, Multan Rd, Lahore');

if (EDIT_PIN) {
  const box = document.getElementById('pinbox');
  const show = ll => {
    box.style.display = 'block';
    box.textContent = 'const DEST_LAT  = ' + ll.lat.toFixed(6) + ';\nconst DEST_LNG  = ' + ll.lng.toFixed(6) + ';';
  };
  show(officeMarker.getLatLng());
  officeMarker.on('dragend', () => show(officeMarker.getLatLng()));
  map.on('click', e => { officeMarker.setLatLng(e.latlng); show(e.latlng); });
}

let routeLayer = null, meMarker = null, anim = null, lastPts = null;

/* ---------- Kabootar (pigeon) ka icon ---------- */
const PIGEON_SVG = `
<svg viewBox="0 0 64 40" width="56" height="36" aria-hidden="true">
  <path class="pg-wing back" d="M30 19C24 3 9 1 3 7C12 9 21 13 30 19Z" fill="#7f8ba0" stroke="#5f6b80" stroke-width=".8"/>
  <path d="M13 21L1 15L3 22L1 29L14 25Z" fill="#8995aa" stroke="#5f6b80" stroke-width=".8"/>
  <ellipse cx="30" cy="23" rx="19" ry="9.5" fill="#a9b4c6" stroke="#7d899e" stroke-width=".8"/>
  <ellipse cx="33" cy="26" rx="13" ry="5.8" fill="#dfe5ef"/>
  <path d="M44 20C46 12 52 10 55 14C58 18 54 24 48 27Z" fill="#9aa6bb"/>
  <circle cx="53" cy="15" r="6" fill="#aeb9cb" stroke="#7d899e" stroke-width=".8"/>
  <path d="M45 19C47 14 50 13 52 15C49 19 47 23 45 24Z" fill="#6f58b3" opacity=".75"/>
  <path d="M46 22C48 18 50 17 52 18C50 22 48 25 46 26Z" fill="#3fa58a" opacity=".6"/>
  <circle cx="55" cy="13.5" r="1.9" fill="#f08a1c"/><circle cx="55.4" cy="13.4" r=".9" fill="#222"/>
  <g class="pg-letter">
    <rect x="59" y="14.5" width="13" height="9" rx="1" fill="#fffdf5" stroke="#b08a3a" stroke-width=".9"/>
    <path d="M59 15L65.5 20L72 15" fill="none" stroke="#b08a3a" stroke-width=".9"/>
    <circle cx="65.5" cy="20.2" r="1.5" fill="#d62f2f"/>
  </g>
  <path d="M58.5 14L64 15.5L58.8 17.2Z" fill="#f2b75b"/>
  <path class="pg-wing" d="M31 21C25 3 9-1 2 6C12 8 22 13 31 21Z" fill="#8795ad" stroke="#5f6b80" stroke-width=".8"/>
</svg>`;
const pigeonIcon = L.divIcon({
  className: '',
  html: '<div class="pg-rot"><div class="pg-bob">' + PIGEON_SVG + '</div></div>',
  iconSize: [56, 36], iconAnchor: [28, 18]
});

function stopAnim() {
  if (anim) { anim.alive = false; cancelAnimationFrame(anim.raf); anim = null; }
}

// Bohat zyada points wale route ko halka kar dena (animation tez chalne ke liye)
function decimate(pts, target) {
  if (pts.length <= target) return pts.slice();
  let total = 0;
  for (let i = 1; i < pts.length; i++) total += L.latLng(pts[i - 1]).distanceTo(pts[i]);
  const step = total / target;
  const out = [pts[0]];
  let acc = 0;
  for (let i = 1; i < pts.length; i++) {
    acc += L.latLng(pts[i - 1]).distanceTo(pts[i]);
    if (acc >= step) { out.push(pts[i]); acc = 0; }
  }
  if (out[out.length - 1] !== pts[pts.length - 1]) out.push(pts[pts.length - 1]);
  return out;
}

const easeInOut = t => 0.5 - 0.5 * Math.cos(Math.PI * t);

// Kabootar user ki location se uda kar office tak jata hai, pichhe neeli line banti jati hai, phir dobara
function startFlight(pts) {
  stopAnim();
  const path = decimate(pts, 700);
  if (path.length < 2) return;

  const cum = [0];
  for (let i = 1; i < path.length; i++) cum[i] = cum[i - 1] + L.latLng(path[i - 1]).distanceTo(path[i]);
  const total = cum[cum.length - 1] || 1;

  const reduce = window.matchMedia && window.matchMedia('(prefers-reduced-motion: reduce)').matches;
  const trail = L.polyline([path[0]], {color: '#0b57d0', weight: 6, opacity: 1, lineCap: 'round', lineJoin: 'round', className: 'trail-line', interactive: false}).addTo(routeLayer);
  const bird  = L.marker(reduce ? path[path.length - 1] : path[0], {icon: pigeonIcon, interactive: false, zIndexOffset: 2000}).addTo(routeLayer);
  if (reduce) { trail.setLatLngs(path); return; }   // kam harkat ki setting: sirf tasveer

  function locate(d) {
    d = Math.max(0, Math.min(total, d));
    let lo = 0, hi = cum.length - 1;
    while (hi - lo > 1) { const mid = (lo + hi) >> 1; if (cum[mid] <= d) lo = mid; else hi = mid; }
    const seg = (cum[hi] - cum[lo]) || 1;
    const t = (d - cum[lo]) / seg;
    const a = path[lo], b = path[hi];
    return {ll: [a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t], idx: lo};
  }

  let curDeg = null;
  function heading(d) {
    const look = Math.max(40, total * 0.012);
    const a = locate(d + look > total ? total - look : d);
    const b = locate(d + look > total ? total : d + look);
    const z = map.getZoom();
    const pa = map.project(a.ll, z), pb = map.project(b.ll, z);
    return Math.atan2(pb.y - pa.y, pb.x - pa.x) * 180 / Math.PI;
  }

  function place(d) {
    const loc = locate(d);
    bird.setLatLng(loc.ll);
    const target = heading(d);
    if (curDeg === null) curDeg = target;
    let diff = ((target - curDeg + 540) % 360) - 180;   // sab se chhota mor
    curDeg += diff * 0.18;
    const rot = bird.getElement() && bird.getElement().querySelector('.pg-rot');
    if (rot) rot.style.transform = 'rotate(' + curDeg + 'deg) scaleY(' + (Math.cos(curDeg * Math.PI / 180) < 0 ? -1 : 1) + ')';
    return loc;
  }

  const FLY  = Math.min(32, Math.max(12, total / 1000 * 0.5 + 10)) * 1000;   // udaan ka waqt (dheemi raftaar)
  const HOLD = 2000, FADE = 450;
  const MAX_FLIGHTS = 3;                                                      // kabootar sirf 3 baar jata hai
  let round = 0;
  let t0 = performance.now(), popped = false;
  const me = anim = {alive: true, raf: 0};

  function pop() {
    const el = officeMarker.getElement();
    const svg = el && el.firstElementChild;
    if (!svg) return;
    svg.classList.remove('pin-pop'); void svg.getBoundingClientRect(); svg.classList.add('pin-pop');
  }

  function frame(now) {
    if (!me.alive) return;
    const e = now - t0;
    if (e < FLY) {
      const loc = place(easeInOut(e / FLY) * total);
      trail.setLatLngs(path.slice(0, loc.idx + 1).concat([loc.ll]));
    } else if (e < FLY + HOLD) {                       // office par pahunch gaya
      if (!popped) {
        popped = true; place(total); trail.setLatLngs(path); pop();
        round++;
        const rot = bird.getElement() && bird.getElement().querySelector('.pg-rot');
        if (rot) rot.classList.add('delivered');                 // khat office ko de diya
        if (round >= MAX_FLIGHTS) {                              // teesri dafa: office par baith gaya, ruk jao
          if (rot) rot.classList.add('landed');
          me.alive = false;
          return;
        }
      }
    } else if (e < FLY + HOLD + FADE) {                // halka sa ghayab
      bird.setOpacity(1 - (e - FLY - HOLD) / FADE);
    } else {                                           // dobara shuru
      t0 = now; popped = false; curDeg = null;
      const rot = bird.getElement() && bird.getElement().querySelector('.pg-rot');
      if (rot) rot.classList.remove('delivered');
      bird.setOpacity(1);
      bird.setLatLng(path[0]);
      trail.setLatLngs([path[0]]);
    }
    me.raf = requestAnimationFrame(frame);
  }
  me.raf = requestAnimationFrame(frame);
}

function drawRoute(from, d) {
  stopAnim();
  if (routeLayer) routeLayer.remove();
  if (meMarker)   meMarker.remove();
  routeLayer = L.layerGroup().addTo(map);

  let pts;
  if (d.geometry && d.geometry.coordinates) {
    pts = d.geometry.coordinates.map(c => [c[1], c[0]]);   // [lng,lat] -> [lat,lng]
  } else {
    pts = [from, DEST];                                     // route na mile to seedhi line
  }

  // sufaid kinara + halki neeli raah
  L.polyline(pts, {color: '#fff',    weight: 11, opacity: .9,  lineCap: 'round', lineJoin: 'round', interactive: false}).addTo(routeLayer);
  const line = L.polyline(pts, {color: '#1a73e8', weight: 6, opacity: .4, lineCap: 'round', lineJoin: 'round', interactive: false}).addTo(routeLayer);

  // jugnu (firefly) jaisi chamakti, behti hui roshni ki line (user -> office)
  L.polyline(pts, {color: '#ffd54a', weight: 4, opacity: 1, lineCap: 'round', lineJoin: 'round', dashArray: '1 15', className: 'firefly', interactive: false}).addTo(routeLayer);

  // route ke beech mein distance ka label
  const mid = pts[Math.floor(pts.length / 2)];
  const label = (d.road_km != null ? d.road_km : d.straight_km) + ' km' + (d.minutes != null ? ' • ' + d.minutes + ' min' : '');
  L.tooltip({permanent: true, direction: 'top', className: 'dist-label', offset: [0, -4]})
    .setLatLng(mid).setContent(label).addTo(routeLayer);

  meMarker = L.marker(from, {icon: dot('#2e9d4f')}).addTo(map).bindPopup('<b>Aap ki location</b>');
  map.fitBounds(line.getBounds(), {padding: [50, 50]});

  lastPts = pts;
  document.getElementById('replay').style.display = 'inline-block';
  startFlight(pts);   // udta kabootar + badhti hui neeli line (3 baar)
}

document.getElementById('replay').addEventListener('click', () => {
  if (!lastPts || !routeLayer) return;
  // purana kabootar aur neeli line hata kar nayi udaan shuru
  routeLayer.eachLayer(l => { if (l.options && (l.options.className === 'trail-line' || l.options.icon === pigeonIcon)) routeLayer.removeLayer(l); });
  startFlight(lastPts);
});

/* ---------- Server ko location bhejna ---------- */
async function sendPosition(lat, lng, accuracy) {
  try {
    setMsg('Distance nikala ja raha hai...');
    const res = await fetch('?action=save', {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({csrf: CSRF, lat, lng, accuracy})
    });
    const d = await res.json();
    if (!d.ok) throw new Error(d.error || 'Server error');

    document.getElementById('road').textContent     = d.road_km ?? 'N/A';
    document.getElementById('time').textContent     = d.minutes ?? 'N/A';
    document.getElementById('straight').textContent = d.straight_km;
    document.getElementById('addr').textContent     = (d.user_name ? '👤 ' + d.user_name + '\n' : '') + '📌 Aap ki location: ' + (d.address || 'Address nahi mila');
    document.getElementById('gmaps').href           = d.maps_url;
    document.getElementById('result').style.display = 'block';
    help.style.display = 'none';
    drawRoute([lat, lng], d);
    setMsg('Location database mein save ho gayi ✔');
  } catch (e) {
    setMsg('Error: ' + e.message, true);
  }
}

function getLocation() {
  if (!navigator.geolocation) {
    setMsg('Aap ka browser location support nahi karta. Map par click karein.', true);
    help.style.display = 'block';
    return;
  }
  btn.disabled = true;
  setMsg('Location li ja rahi hai...');
  navigator.geolocation.getCurrentPosition(
    async pos => {
      await sendPosition(pos.coords.latitude, pos.coords.longitude, pos.coords.accuracy);
      btn.disabled = false;
    },
    err => {
      const m = {1: 'Location ki ijazat nahi di gayi.', 2: 'Location dastiyab nahi (GPS/Wi-Fi check karein).', 3: 'Location lene mein time out ho gaya.'};
      setMsg(m[err.code] || err.message, true);
      help.style.display = 'block';
      btn.disabled = false;
    },
    {enableHighAccuracy: true, timeout: 15000, maximumAge: 0}
  );
}

// Agar location block ho to map par click karke apni jagah chun saken
if (!EDIT_PIN) map.on('click', e => sendPosition(e.latlng.lat, e.latlng.lng, null));

btn.addEventListener('click', getLocation);
window.addEventListener('load', getLocation);   // page khulte hi automatically
</script>
</body>
</html>
