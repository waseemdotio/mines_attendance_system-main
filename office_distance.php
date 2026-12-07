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
        CURLOPT_USERAGENT      => 'MinesLocationApp/1.0 (contact: admin@example.com)',
        CURLOPT_HTTPHEADER     => ['Accept: application/json'],
    ]);
    $body = curl_exec($ch);
    $code = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);
    if ($body === false || $code !== 200) return null;
    $json = json_decode($body, true);
    return is_array($json) ? $json : null;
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

    // GPS na mile (jaise phone par HTTPS na ho / signal na ho) to server network ke IP se andaza lagata hai.
    // Ye sirf shehar/ilaqe ka andaza hota hai, is liye accuracy 5000 m likhi jati hai aur source mein `_ip` lagta hai.
    $viaIp = !empty($in['ip_fallback']);
    if ($viaIp) {
        $ipRaw    = (string)($_SERVER['REMOTE_ADDR'] ?? '');
        $isPublic = filter_var($ipRaw, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE) !== false;
        $g = httpGetJson('https://ipwho.is/' . ($isPublic ? rawurlencode($ipRaw) : ''));
        if ($g && !empty($g['success']) && isset($g['latitude'], $g['longitude'])) {
            $in['lat']      = $g['latitude'];
            $in['lng']      = $g['longitude'];
            $in['accuracy'] = 5000;
            $source        .= '_ip';
        } else {
            while (ob_get_level()) { ob_end_clean(); }
            http_response_code(502);
            echo json_encode(['ok' => false, 'error' => 'IP se andazan location nahi mil saki']);
            exit;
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
    $geo = httpGetJson("https://nominatim.openstreetmap.org/reverse?format=jsonv2&lat={$lat}&lon={$lng}");
    if ($geo && !empty($geo['display_name'])) {
        $address = $geo['display_name'];
    }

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
        'approx'      => $viaIp,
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

let routeLayer = null, meMarker = null;

function drawRoute(from, d) {
  if (routeLayer) routeLayer.remove();
  if (meMarker)   meMarker.remove();
  routeLayer = L.layerGroup().addTo(map);

  let pts;
  if (d.geometry && d.geometry.coordinates) {
    pts = d.geometry.coordinates.map(c => [c[1], c[0]]);   // [lng,lat] -> [lat,lng]
  } else {
    pts = [from, DEST];                                     // route na mile to seedhi line
  }

  // sufaid kinara + neeli highlight line
  L.polyline(pts, {color: '#fff',    weight: 11, opacity: .9,  lineCap: 'round', lineJoin: 'round'}).addTo(routeLayer);
  const line = L.polyline(pts, {color: '#1a73e8', weight: 6, opacity: 1, lineCap: 'round', lineJoin: 'round'}).addTo(routeLayer);

  // route ke beech mein distance ka label
  const mid = pts[Math.floor(pts.length / 2)];
  const label = (d.road_km != null ? d.road_km : d.straight_km) + ' km' + (d.minutes != null ? ' • ' + d.minutes + ' min' : '');
  L.tooltip({permanent: true, direction: 'top', className: 'dist-label', offset: [0, -4]})
    .setLatLng(mid).setContent(label).addTo(routeLayer);

  meMarker = L.marker(from, {icon: dot('#2e9d4f')}).addTo(map).bindPopup('<b>Aap ki location</b>');
  map.fitBounds(line.getBounds(), {padding: [50, 50]});
}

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
