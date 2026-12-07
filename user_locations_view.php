<?php
// user_locations_view.php
// Admin page: `user_locations` table ki poori maloomat (IP address ke baghair),
// har entry ki location map par, aur har entry ka QR code.
// QR scan karne par phone mein Google Maps khulta hai: user ke naam ke saath uski location.

session_start();
if (!isset($_SESSION['device_user_id']) || ($_SESSION['role'] ?? '') !== 'admin') {
    header('Location: login.php');
    exit;
}

require_once __DIR__ . '/db.php';   // $conn (mysqli)

// Search box ke liye suggestions (naam likhte hi neeche list aati hai)
if (isset($_GET['suggest'])) {
    header('Content-Type: application/json; charset=utf-8');
    $out  = [];
    $term = trim((string)$_GET['suggest']);
    if ($term !== '') {
        try {
            $like   = '%' . $term . '%';
            $starts = $term . '%';
            $st = $conn->prepare("SELECT DISTINCT COALESCE(NULLIF(l.user_name,''), u.name) AS name, l.device_user_id AS device
                FROM user_locations l LEFT JOIN users u ON u.id = l.user_id
                WHERE (COALESCE(NULLIF(l.user_name,''), u.name) LIKE ? OR l.device_user_id LIKE ?)
                ORDER BY (COALESCE(NULLIF(l.user_name,''), u.name) LIKE ?) DESC, name ASC
                LIMIT 8");
            $st->bind_param('sss', $like, $like, $starts);
            $st->execute();
            $res = $st->get_result();
            while ($r = $res->fetch_assoc()) {
                if (trim((string)$r['name']) === '') continue;
                $out[] = ['name' => trim((string)$r['name']), 'device' => (string)($r['device'] ?? '')];
            }
            $st->close();
        } catch (Throwable $e) { $out = []; }
    }
    echo json_encode($out, JSON_UNESCAPED_UNICODE);
    exit;
}

$perPage = 25;
$page    = max(1, (int)($_GET['page'] ?? 1));
$q       = trim((string)($_GET['q'] ?? ''));
$rows    = [];
$total   = 0;
$error   = '';

try {
    $where  = '';
    $types  = '';
    $params = [];
    if ($q !== '') {
        $where   = " WHERE (COALESCE(NULLIF(l.user_name,''), u.name) LIKE ? OR l.device_user_id LIKE ?)";
        $like    = '%' . $q . '%';
        $types  .= 'ss';
        $params[] = $like;
        $params[] = $like;
    }
    $from = " FROM user_locations l LEFT JOIN users u ON u.id = l.user_id" . $where;

    // Total entries
    $st = $conn->prepare("SELECT COUNT(*)" . $from);
    if ($types !== '') { $st->bind_param($types, ...$params); }
    $st->execute();
    $st->bind_result($total);
    $st->fetch();
    $st->close();

    $pages = max(1, (int)ceil($total / $perPage));
    $page  = min($page, $pages);
    $offset = ($page - 1) * $perPage;

    // NOTE: ip_address jaan-boojh kar select nahi kiya gaya
    $sql = "SELECT l.id,
                   COALESCE(NULLIF(l.user_name,''), u.name) AS name,
                   l.device_user_id, l.latitude, l.longitude, l.accuracy_m, l.address,
                   l.distance_straight_km, l.distance_road_km, l.duration_min, l.created_at"
         . $from . " ORDER BY l.created_at DESC, l.id DESC LIMIT ? OFFSET ?";
    $st = $conn->prepare($sql);
    $t2 = $types . 'ii';
    $p2 = array_merge($params, [$perPage, $offset]);
    $st->bind_param($t2, ...$p2);
    $st->execute();
    $res = $st->get_result();
    while ($r = $res->fetch_assoc()) {
        $r['name'] = trim((string)($r['name'] ?? '')) !== '' ? trim((string)$r['name']) : 'Unknown user';
        $r['time'] = $r['created_at'] ? date('d M Y, h:i A', strtotime($r['created_at'])) : '';
        $rows[] = $r;
    }
    $st->close();
} catch (Throwable $e) {
    $error = 'Data load nahi ho saka. Pehle koi user dashboard khol kar location save karwa lein, phir dobara dekhein.';
    $pages = 1;
}

function h($v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function pageUrl(int $p, string $q): string {
    return '?' . http_build_query(array_filter(['q' => $q, 'page' => $p], fn($x) => $x !== '' && $x !== null));
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>User Locations</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css">
<link href="https://fonts.googleapis.com/css2?family=Bricolage+Grotesque:opsz,wght@12..96,700;12..96,800&family=Figtree:wght@400;500;600&display=swap" rel="stylesheet">
<style>
  :root{--navy-950:#07121f;--navy-900:#0c2238;--navy-800:#133a5c;--gold-300:#ffd98a;--gold-400:#ffb43b;--gold-500:#f58a1f;--ivory:#fff6e8;--mist:#bcd6ea}
  body{margin:0;min-height:100vh;font-family:'Figtree',sans-serif;color:var(--ivory);
       background:radial-gradient(1200px 600px at 80% -10%,#1b4b73 0%,transparent 60%),radial-gradient(900px 500px at 0% 100%,#5a3a12 0%,transparent 55%),var(--navy-950)}
  .navbar-mm{background:rgba(7,18,31,.85);backdrop-filter:blur(10px);border-bottom:1px solid rgba(255,180,59,.35);padding:12px 0}
  .navbar-mm .brand{font-family:'Bricolage Grotesque',sans-serif;font-weight:800;color:var(--gold-300);text-decoration:none;font-size:1.15rem}
  .navbar-mm a.nav-btn{color:var(--mist);text-decoration:none;padding:7px 16px;border-radius:999px;font-weight:500}
  .navbar-mm a.nav-btn:hover{color:var(--gold-300);background:rgba(255,180,59,.1)}
  .navbar-mm a.logout{color:#ffd9d4;border:1.5px solid rgba(255,140,125,.6);margin-left:8px}
  .navbar-mm a.logout:hover{background:#e0584a;color:#fff}
  h1.title{font-family:'Bricolage Grotesque',sans-serif;font-weight:800;font-size:clamp(1.7rem,4vw,2.5rem);margin:0}
  .sub{color:var(--mist)}
  .panel{background:rgba(12,34,56,.78);border:1px solid rgba(255,180,59,.28);border-radius:16px;padding:18px;box-shadow:0 14px 40px rgba(0,0,0,.35)}
  #overview{height:340px;border-radius:12px;border:1px solid rgba(255,255,255,.12)}
  .form-control,.form-control:focus{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.2);color:var(--ivory)}
  .form-control::placeholder{color:#8fa9bd}
  .btn-gold{background:linear-gradient(135deg,var(--gold-400),var(--gold-500));color:#07121f;font-weight:700;border:0;border-radius:10px}
  .btn-gold:hover{color:#07121f;filter:brightness(1.08)}
  .btn-ghost{border:1.5px solid rgba(255,180,59,.55);color:var(--gold-300);border-radius:10px;font-weight:600}
  .btn-ghost:hover{background:var(--gold-400);color:#07121f}
  table.loc{--bs-table-bg:transparent;--bs-table-color:var(--ivory);--bs-table-hover-bg:rgba(255,180,59,.08);--bs-table-hover-color:var(--ivory);margin:0}
  table.loc th{color:var(--gold-300);font-weight:600;white-space:nowrap;border-bottom:2px solid rgba(255,180,59,.4)}
  table.loc td{border-color:rgba(255,255,255,.08);vertical-align:middle}
  .name{font-weight:600}
  .muted{color:var(--mist);font-size:.85rem}
  .addr{max-width:260px;font-size:.85rem;color:#dbe9f4}
  .qr-cell{width:76px;height:76px;background:#fff;padding:4px;border-radius:8px;cursor:pointer}
  .qr-cell img,.qr-cell canvas{width:100%!important;height:100%!important;display:block}
  #sugBox{display:none;position:absolute;left:0;right:0;top:calc(100% + 6px);z-index:1050;background:var(--navy-900);border:1px solid rgba(255,180,59,.5);border-radius:12px;box-shadow:0 14px 34px rgba(0,0,0,.55);overflow:hidden;max-height:340px;overflow-y:auto}
  .sug-item{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:9px 14px;cursor:pointer;border-bottom:1px solid rgba(255,255,255,.06)}
  .sug-item:last-child{border-bottom:0}
  .sug-item:hover,.sug-item.active{background:rgba(255,180,59,.16)}
  .sug-item mark{background:transparent;color:var(--gold-400);font-weight:700;padding:0}
  .sug-id{color:var(--mist);font-size:.78rem;white-space:nowrap}
  .page-link{background:rgba(255,255,255,.08);border-color:rgba(255,255,255,.15);color:var(--ivory)}
  .page-item.active .page-link{background:var(--gold-500);border-color:var(--gold-500);color:#07121f}
  .page-item.disabled .page-link{background:rgba(255,255,255,.04);color:#6f8aa0}
  .modal-content{background:var(--navy-900);color:var(--ivory);border:1px solid rgba(255,180,59,.4);border-radius:16px}
  .modal-header,.modal-footer{border-color:rgba(255,255,255,.1)}
  #modalMap{height:340px;border-radius:12px;border:1px solid rgba(255,255,255,.15)}
  #bigQr{display:inline-block;background:#fff;padding:10px;border-radius:12px}
  .pin-label{background:#e53935;color:#fff;border:0;border-radius:6px;font-weight:600;box-shadow:0 2px 6px rgba(0,0,0,.35)}
  .pin-label:before{display:none}
</style>
</head>
<body>

<nav class="navbar-mm">
  <div class="container-fluid px-3 px-md-4 d-flex align-items-center justify-content-between">
    <a class="brand" href="admin_dashboard.php">Mines &amp; Minerals</a>
    <div>
      <a class="nav-btn" href="admin_dashboard.php">Home</a>
      <a class="nav-btn logout" href="logout.php">Logout</a>
    </div>
  </div>
</nav>

<div class="container-fluid px-3 px-md-4 py-4">

  <div class="d-flex flex-wrap align-items-end justify-content-between gap-3 mb-3">
    <div>
      <h1 class="title">User Locations</h1>
      <div class="sub">Kis user ne kahan se login kiya, office se distance, map aur QR code &mdash; total <b><?= (int)$total ?></b> entries</div>
    </div>
    <form class="d-flex gap-2" method="get" id="searchForm">
      <div class="position-relative">
        <input class="form-control" id="q" type="search" name="q" value="<?= h($q) ?>" placeholder="Naam ya Device ID dhoondein" style="min-width:260px" autocomplete="off" role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="sugBox">
        <div id="sugBox" role="listbox"></div>
      </div>
      <button class="btn btn-gold px-4" type="submit">Search</button>
      <?php if ($q !== ''): ?><a class="btn btn-ghost" href="user_locations_view.php">Clear</a><?php endif; ?>
    </form>
  </div>

  <?php if ($error): ?>
    <div class="alert alert-warning"><?= h($error) ?></div>
  <?php endif; ?>

  <!-- Is page ke sab users ki locations map par -->
  <div class="panel mb-4">
    <div class="d-flex justify-content-between align-items-center mb-2">
      <b>Map &mdash; is page ke sab users ki locations</b>
      <span class="muted">Pin par click karein to naam aur waqt dikhega</span>
    </div>
    <div id="overview"></div>
  </div>

  <div class="panel">
    <div class="table-responsive">
      <table class="table table-hover loc">
        <thead>
          <tr>
            <th>#</th>
            <th>User</th>
            <th>Date &amp; Time</th>
            <th>Location (lat, lng)</th>
            <th>Address</th>
            <th>Accuracy</th>
            <th>Road dist.</th>
            <th>Straight dist.</th>
            <th>Travel time</th>
            <th>Map</th>
            <th>QR code</th>
          </tr>
        </thead>
        <tbody>
        <?php if (!$rows): ?>
          <tr><td colspan="11" class="text-center py-5 muted">Abhi koi location save nahi hui.</td></tr>
        <?php endif; ?>
        <?php foreach ($rows as $i => $r): ?>
          <tr>
            <td><?= (int)$r['id'] ?></td>
            <td>
              <div class="name"><?= h($r['name']) ?></div>
              <div class="muted">ID: <?= h($r['device_user_id'] ?? '—') ?></div>
            </td>
            <td><?= h($r['time']) ?></td>
            <td><?= h(number_format((float)$r['latitude'], 6)) ?>,<br><?= h(number_format((float)$r['longitude'], 6)) ?></td>
            <td class="addr"><?= $r['address'] ? h($r['address']) : '<span class="muted">—</span>' ?></td>
            <td><?= $r['accuracy_m'] !== null ? (int)$r['accuracy_m'] . ' m' : '—' ?></td>
            <td><?= $r['distance_road_km'] !== null ? h($r['distance_road_km']) . ' km' : '—' ?></td>
            <td><?= $r['distance_straight_km'] !== null ? h($r['distance_straight_km']) . ' km' : '—' ?></td>
            <td><?= $r['duration_min'] !== null ? (int)$r['duration_min'] . ' min' : '—' ?></td>
            <td><button class="btn btn-ghost btn-sm" type="button" onclick="openLoc(<?= $i ?>)">📍 View</button></td>
            <td><div class="qr-cell" data-i="<?= $i ?>" title="Bada karne ke liye click karein"></div></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </div>

    <?php if (($pages ?? 1) > 1): ?>
    <nav class="mt-3">
      <ul class="pagination justify-content-center flex-wrap mb-0">
        <li class="page-item <?= $page <= 1 ? 'disabled' : '' ?>"><a class="page-link" href="<?= h(pageUrl($page - 1, $q)) ?>">&laquo; Prev</a></li>
        <li class="page-item disabled"><span class="page-link">Page <?= $page ?> / <?= $pages ?></span></li>
        <li class="page-item <?= $page >= $pages ? 'disabled' : '' ?>"><a class="page-link" href="<?= h(pageUrl($page + 1, $q)) ?>">Next &raquo;</a></li>
      </ul>
    </nav>
    <?php endif; ?>
  </div>
</div>

<!-- Ek entry ka detail: map + QR -->
<div class="modal fade" id="locModal" tabindex="-1" aria-hidden="true">
  <div class="modal-dialog modal-lg modal-dialog-centered">
    <div class="modal-content">
      <div class="modal-header">
        <h5 class="modal-title" id="mName">User</h5>
        <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal" aria-label="Close"></button>
      </div>
      <div class="modal-body">
        <div class="row g-3">
          <div class="col-lg-8"><div id="modalMap"></div></div>
          <div class="col-lg-4 text-center">
            <div id="bigQr"></div>
            <div class="muted mt-2">Phone se scan karein: naam ke saath user ki location Google Maps mein khulegi.</div>
          </div>
        </div>
        <div class="mt-3" id="mInfo"></div>
      </div>
      <div class="modal-footer">
        <a id="mGmaps" class="btn btn-gold" target="_blank" rel="noopener">Google Maps mein kholein</a>
        <button type="button" class="btn btn-ghost" data-bs-dismiss="modal">Band karein</button>
      </div>
    </div>
  </div>
</div>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
<script>
// Sirf zaroori data (IP address yahan nahi hai)
const ROWS = <?= json_encode(array_map(function ($r) {
    return [
        'id'      => (int)$r['id'],
        'name'    => $r['name'],
        'device'  => $r['device_user_id'],
        'lat'     => (float)$r['latitude'],
        'lng'     => (float)$r['longitude'],
        'address' => $r['address'],
        'time'    => $r['time'],
    ];
}, $rows), JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;

// QR scan karne par Google Maps mein pin ke saath user ka naam dikhta hai
function mapsUrl(r) {
  const label = encodeURIComponent((r.name || 'User').replace(/[()]/g, ''));
  return 'https://www.google.com/maps?q=' + r.lat + ',' + r.lng + '(' + label + ')&z=17';
}

const pin = c => L.divIcon({
  className: '',
  html: `<svg width="30" height="40" viewBox="0 0 38 50" style="filter:drop-shadow(0 3px 3px rgba(0,0,0,.5))">
           <path d="M19 49C19 49 3 29.5 3 18.5a16 16 0 0 1 32 0C35 29.5 19 49 19 49z" fill="${c}" stroke="#fff" stroke-width="2.5"/>
           <circle cx="19" cy="18.5" r="6.5" fill="#fff"/></svg>`,
  iconSize: [30, 40], iconAnchor: [15, 39], popupAnchor: [0, -36], tooltipAnchor: [14, -24]
});
const tiles = () => L.tileLayer('https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png', {maxZoom: 19, attribution: '&copy; OpenStreetMap contributors'});
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

/* ---- Overview map: is page ke sab users ---- */
const ov = L.map('overview').setView([31.5497, 74.3436], 11);
tiles().addTo(ov);
const group = L.featureGroup().addTo(ov);
ROWS.forEach((r, i) => {
  L.marker([r.lat, r.lng], {icon: pin('#e53935')}).addTo(group)
    .bindPopup('<b>' + esc(r.name) + '</b><br>' + esc(r.time) + '<br><a href="#" onclick="openLoc(' + i + ');return false">Detail &amp; QR</a>');
});
if (ROWS.length) { ov.fitBounds(group.getBounds(), {padding: [40, 40], maxZoom: 16}); }

/* ---- Table ke chhote QR codes ---- */
document.querySelectorAll('.qr-cell').forEach(el => {
  const r = ROWS[+el.dataset.i];
  new QRCode(el, {text: mapsUrl(r), width: 200, height: 200, correctLevel: QRCode.CorrectLevel.M});
  el.addEventListener('click', () => openLoc(+el.dataset.i));
});

/* ---- Detail modal ---- */
let cur = null, mm = null, mk = null;
const modalEl = document.getElementById('locModal');
const modal = new bootstrap.Modal(modalEl);

function openLoc(i) {
  cur = ROWS[i];
  document.getElementById('mName').textContent = cur.name;
  document.getElementById('mInfo').innerHTML =
    '<div><b>Waqt:</b> ' + esc(cur.time) + '</div>' +
    '<div><b>Location:</b> ' + cur.lat.toFixed(6) + ', ' + cur.lng.toFixed(6) + '</div>' +
    '<div><b>Address:</b> ' + esc(cur.address || '—') + '</div>';
  document.getElementById('mGmaps').href = mapsUrl(cur);
  modal.show();
}

modalEl.addEventListener('shown.bs.modal', () => {
  if (!cur) return;
  if (!mm) { mm = L.map('modalMap'); tiles().addTo(mm); }
  mm.invalidateSize();
  mm.setView([cur.lat, cur.lng], 16);
  if (mk) mk.remove();
  mk = L.marker([cur.lat, cur.lng], {icon: pin('#e53935')}).addTo(mm)
        .bindTooltip(esc(cur.name), {permanent: true, direction: 'right', className: 'pin-label'});

  const box = document.getElementById('bigQr');
  box.innerHTML = '';
  new QRCode(box, {text: mapsUrl(cur), width: 190, height: 190, correctLevel: QRCode.CorrectLevel.M});
});

/* ---- Search suggestions ---- */
(function () {
  const form = document.getElementById('searchForm');
  const input = document.getElementById('q');
  const box = document.getElementById('sugBox');
  let items = [], active = -1, timer = null, ctrl = null;

  function hide() { box.style.display = 'none'; active = -1; input.setAttribute('aria-expanded', 'false'); }

  function hl(text, term) {
    const i = text.toLowerCase().indexOf(term.toLowerCase());
    if (i < 0 || !term) return esc(text);
    return esc(text.slice(0, i)) + '<mark>' + esc(text.slice(i, i + term.length)) + '</mark>' + esc(text.slice(i + term.length));
  }

  function render(list, term) {
    items = list; active = -1;
    if (!list.length) { hide(); return; }
    box.innerHTML = list.map((s, i) =>
      '<div class="sug-item" role="option" data-i="' + i + '"><span>' + hl(s.name, term) + '</span>' +
      (s.device ? '<span class="sug-id">ID: ' + hl(s.device, term) + '</span>' : '') + '</div>').join('');
    box.style.display = 'block';
    input.setAttribute('aria-expanded', 'true');
  }

  function choose(i) {
    if (!items[i]) return;
    input.value = items[i].name;
    hide();
    form.submit();
  }

  function setActive(n) {
    const els = box.querySelectorAll('.sug-item');
    if (!els.length) return;
    active = (n + els.length) % els.length;
    els.forEach((e, k) => e.classList.toggle('active', k === active));
    els[active].scrollIntoView({block: 'nearest'});
  }

  input.addEventListener('input', () => {
    const term = input.value.trim();
    clearTimeout(timer);
    if (!term) { hide(); return; }
    timer = setTimeout(() => {
      if (ctrl) ctrl.abort();
      ctrl = new AbortController();
      fetch('?suggest=' + encodeURIComponent(term), {signal: ctrl.signal, credentials: 'same-origin'})
        .then(r => r.json())
        .then(list => { if (input.value.trim() === term) render(list, term); })
        .catch(() => {});
    }, 180);
  });

  input.addEventListener('keydown', e => {
    if (box.style.display !== 'block') return;
    if (e.key === 'ArrowDown') { e.preventDefault(); setActive(active + 1); }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setActive(active - 1); }
    else if (e.key === 'Enter' && active >= 0) { e.preventDefault(); choose(active); }
    else if (e.key === 'Escape') { hide(); }
  });

  box.addEventListener('mousedown', e => {
    const el = e.target.closest('.sug-item');
    if (el) { e.preventDefault(); choose(+el.dataset.i); }
  });
  document.addEventListener('click', e => { if (!form.contains(e.target)) hide(); });
})();
</script>
</body>
</html>
