<?php
// twofa_gate_view.php
// Admin page: `twofa_gate` (Google Authenticator) ke records, har record ke saath Delete ka option,
// aur user ke naam par search (autocomplete ke saath).
//
// Dhyan: `secret` (authenticator ki chaabi) page par poori nahi dikhai jati, sirf masked hoti hai.

session_start();
if (!isset($_SESSION['device_user_id']) || ($_SESSION['role'] ?? '') !== 'admin') {
    header('Location: login.php');
    exit;
}

require_once __DIR__ . '/db.php';   // $conn (mysqli)

if (empty($_SESSION['csrf'])) { $_SESSION['csrf'] = bin2hex(random_bytes(16)); }

function h($v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }

/* ---------- Table ke columns dekh kar user ka naam kahan se aayega ---------- */
$cols = [];
try {
    if ($rs = $conn->query('SHOW COLUMNS FROM twofa_gate')) {
        while ($c = $rs->fetch_assoc()) { $cols[] = $c['Field']; }
    }
} catch (Throwable $e) { $cols = []; }

$join     = '';
$nameExpr = null;   // user ka naam
$idExpr   = null;   // user ki device id
if (in_array('last_user_name', $cols, true)) {
    // twofa_gate: aakhri baar jis user ne scan / verify kiya
    $nameExpr = 'g.last_user_name';
    $idExpr   = in_array('last_user_id', $cols, true) ? 'g.last_user_id' : null;
} elseif (in_array('user_name', $cols, true)) {
    $nameExpr = 'g.user_name';
    $idExpr   = in_array('device_user_id', $cols, true) ? 'g.device_user_id' : null;
} elseif (in_array('device_user_id', $cols, true)) {
    $join     = ' LEFT JOIN users u ON u.device_user_id = g.device_user_id';
    $nameExpr = 'u.name';
    $idExpr   = 'g.device_user_id';
} elseif (in_array('user_id', $cols, true)) {
    $join     = ' LEFT JOIN users u ON u.id = g.user_id';
    $nameExpr = 'u.name';
    $idExpr   = 'g.user_id';
}
$canSearchUsers = $nameExpr !== null;

/* ---------- Delete (POST) ---------- */
if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'delete') {
    $ok = false;
    if (hash_equals($_SESSION['csrf'], (string)($_POST['csrf'] ?? ''))) {
        $id = (int)($_POST['id'] ?? 0);
        if ($id > 0) {
            try {
                $st = $conn->prepare('DELETE FROM twofa_gate WHERE id = ?');
                $st->bind_param('i', $id);
                $st->execute();
                $ok = $st->affected_rows > 0;
                $st->close();
            } catch (Throwable $e) { $ok = false; }
        }
    }
    $_SESSION['flash'] = $ok ? ['ok', 'Record delete ho gaya.'] : ['bad', 'Record delete nahi ho saka.'];
    $back = isset($_POST['q']) && $_POST['q'] !== '' ? '?q=' . urlencode((string)$_POST['q']) : '';
    header('Location: twofa_gate_view.php' . $back);
    exit;
}

/* ---------- Suggestions (autocomplete) ---------- */
if (isset($_GET['suggest'])) {
    header('Content-Type: application/json; charset=utf-8');
    $out  = [];
    $term = trim((string)$_GET['suggest']);
    if ($term !== '' && $canSearchUsers) {
        try {
            $like   = '%' . $term . '%';
            $starts = $term . '%';
            $devSel = $idExpr ? "$idExpr AS device" : "'' AS device";
            $cond   = "$nameExpr LIKE ?" . ($idExpr ? " OR $idExpr LIKE ?" : '');
            $sql = "SELECT DISTINCT $nameExpr AS name, $devSel FROM twofa_gate g $join
                    WHERE $nameExpr IS NOT NULL AND $nameExpr <> '' AND ($cond)
                    ORDER BY ($nameExpr LIKE ?) DESC, name ASC LIMIT 8";
            $st = $conn->prepare($sql);
            if ($idExpr) { $st->bind_param('sss', $like, $like, $starts); }
            else         { $st->bind_param('ss',  $like, $starts); }
            $st->execute();
            $res = $st->get_result();
            while ($r = $res->fetch_assoc()) {
                $out[] = ['name' => trim((string)$r['name']), 'device' => (string)($r['device'] ?? '')];
            }
            $st->close();
        } catch (Throwable $e) { $out = []; }
    }
    echo json_encode($out, JSON_UNESCAPED_UNICODE);
    exit;
}

/* ---------- Records ---------- */
$q     = trim((string)($_GET['q'] ?? ''));
$rows  = [];
$error = '';
$flash = $_SESSION['flash'] ?? null;
unset($_SESSION['flash']);

try {
    $where  = '';
    $types  = '';
    $params = [];
    if ($q !== '' && $canSearchUsers) {
        $where    = " WHERE ($nameExpr LIKE ?" . ($idExpr ? " OR $idExpr LIKE ?" : '') . ")";
        $like     = '%' . $q . '%';
        $types   .= $idExpr ? 'ss' : 's';
        $params[] = $like;
        if ($idExpr) { $params[] = $like; }
    }
    $nameSel = $nameExpr ? ", $nameExpr AS _name" : '';
    $st = $conn->prepare("SELECT g.*$nameSel FROM twofa_gate g $join $where ORDER BY g.id DESC");
    if ($types !== '') { $st->bind_param($types, ...$params); }
    $st->execute();
    $res = $st->get_result();
    while ($r = $res->fetch_assoc()) { $rows[] = $r; }
    $st->close();
} catch (Throwable $e) {
    $error = 'Data load nahi ho saka. Check karein ke `twofa_gate` table maujood hai.';
}

/* ---------- Display helpers ---------- */
function maskSecret(string $s): string {
    $s = trim($s);
    if ($s === '') return '—';
    return substr($s, 0, 4) . str_repeat('•', 12);
}
function fmtDate($v): string {
    if ($v === null || $v === '' || $v === '0' || $v === 0 || $v === '0000-00-00 00:00:00') return '—';
    if (is_numeric($v)) { $t = (int)$v; } else { $t = strtotime((string)$v); }
    return $t > 0 ? date('d M Y, h:i:s A', $t) : '—';
}
function lockInfo($v): string {
    $t = is_numeric($v) ? (int)$v : (int)strtotime((string)$v);
    if ($t > time()) return '<span class="badge-ev bad">Locked until ' . h(date('d M Y, h:i A', $t)) . '</span>';
    return '<span class="badge-ev ok">Not locked</span>';
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Google Authenticator</title>
<link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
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
  .form-control,.form-control:focus{background:rgba(255,255,255,.08);border:1px solid rgba(255,255,255,.2);color:var(--ivory)}
  .form-control::placeholder{color:#8fa9bd}
  .btn-gold{background:linear-gradient(135deg,var(--gold-400),var(--gold-500));color:#07121f;font-weight:700;border:0;border-radius:10px}
  .btn-gold:hover{color:#07121f;filter:brightness(1.08)}
  .btn-ghost{border:1.5px solid rgba(255,180,59,.55);color:var(--gold-300);border-radius:10px;font-weight:600}
  .btn-ghost:hover{background:var(--gold-400);color:#07121f}
  .btn-del{border:1.5px solid rgba(255,140,125,.7);color:#ffb3aa;border-radius:10px;font-weight:600;background:transparent}
  .btn-del:hover{background:#e0584a;border-color:#e0584a;color:#fff}
  table.loc{--bs-table-bg:transparent;--bs-table-color:var(--ivory);--bs-table-hover-bg:rgba(255,180,59,.08);--bs-table-hover-color:var(--ivory);margin:0}
  table.loc th{color:var(--gold-300);font-weight:600;white-space:nowrap;border-bottom:2px solid rgba(255,180,59,.4)}
  table.loc td{border-color:rgba(255,255,255,.08);vertical-align:middle}
  .name{font-weight:600}
  .muted{color:var(--mist);font-size:.85rem}
  td.dev{min-width:150px;font-size:.88rem;color:#dbe9f4}
  .secret{font-family:ui-monospace,Consolas,monospace;letter-spacing:1px;color:#c9dceb}
  .badge-ev{display:inline-block;padding:3px 10px;border-radius:999px;font-size:.78rem;font-weight:600;white-space:nowrap}
  .badge-ev.ok{background:rgba(63,181,110,.2);color:#8be6ae;border:1px solid rgba(63,181,110,.5)}
  .badge-ev.bad{background:rgba(224,88,74,.2);color:#ffb3aa;border:1px solid rgba(224,88,74,.55)}
  .badge-ev.info{background:rgba(74,168,232,.2);color:#a9d8f7;border:1px solid rgba(74,168,232,.5)}
  .modal-content{background:var(--navy-900);color:var(--ivory);border:1px solid rgba(255,180,59,.4);border-radius:16px}
  .modal-header,.modal-footer{border-color:rgba(255,255,255,.1)}
  /* autocomplete */
  #sugBox{display:none;position:absolute;left:0;right:0;top:calc(100% + 6px);z-index:1050;background:var(--navy-900);border:1px solid rgba(255,180,59,.5);border-radius:12px;box-shadow:0 14px 34px rgba(0,0,0,.55);overflow:hidden;max-height:340px;overflow-y:auto}
  .sug-item{display:flex;justify-content:space-between;align-items:center;gap:12px;padding:9px 14px;cursor:pointer;border-bottom:1px solid rgba(255,255,255,.06)}
  .sug-item:last-child{border-bottom:0}
  .sug-item:hover,.sug-item.active{background:rgba(255,180,59,.16)}
  .sug-item mark{background:transparent;color:var(--gold-400);font-weight:700;padding:0}
  .sug-id{color:var(--mist);font-size:.78rem;white-space:nowrap}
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
      <h1 class="title">Google Authenticator</h1>
      <div class="sub">
        Two-factor (<code>twofa_gate</code>) records &mdash; total <b><?= count($rows) ?></b>
        <?php if ($q !== ''): ?> (search: <b><?= h($q) ?></b>)<?php endif; ?>
      </div>
    </div>
    <form class="d-flex gap-2" method="get" id="searchForm">
      <div class="position-relative">
        <input class="form-control" id="q" type="search" name="q" value="<?= h($q) ?>" placeholder="User ka naam likhein" style="min-width:260px" autocomplete="off" role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="sugBox" <?= $canSearchUsers ? '' : 'disabled' ?>>
        <div id="sugBox" role="listbox"></div>
      </div>
      <button class="btn btn-gold px-4" type="submit" <?= $canSearchUsers ? '' : 'disabled' ?>>Search</button>
      <?php if ($q !== ''): ?><a class="btn btn-ghost" href="twofa_gate_view.php">Clear</a><?php endif; ?>
    </form>
  </div>

  <?php if ($flash): ?>
    <div class="alert alert-<?= $flash[0] === 'ok' ? 'success' : 'danger' ?>"><?= h($flash[1]) ?></div>
  <?php endif; ?>
  <?php if ($error): ?>
    <div class="alert alert-warning"><?= h($error) ?></div>
  <?php endif; ?>
  <?php if (!$canSearchUsers && !$error): ?>
    <div class="alert alert-info">
      <code>twofa_gate</code> table mein user ke naam ka column (<code>last_user_name</code>, <code>user_name</code>, <code>device_user_id</code> ya <code>user_id</code>) nahi hai, is liye naam se search band hai.
    </div>
  <?php endif; ?>

  <div class="panel">
    <div class="table-responsive">
      <table class="table table-hover loc">
        <thead>
          <tr>
            <th>#</th>
            <?php if ($canSearchUsers): ?><th>Last user</th><?php endif; ?>
            <th>Secret</th>
            <th>Confirmed</th>
            <th>Last step</th>
            <th>Fail count</th>
            <th>Lock status</th>
            <th>Created at</th>
            <th>Setup at</th>
            <th>Setup IP</th>
            <th>Setup device</th>
            <th>Last scan at</th>
            <th>Last scan IP</th>
            <th>Last scan device</th>
            <th class="text-end">Action</th>
          </tr>
        </thead>
        <tbody>
        <?php if (!$rows): ?>
          <tr><td colspan="15" class="text-center py-5 muted">Koi record nahi mila.</td></tr>
        <?php endif; ?>
        <?php foreach ($rows as $r): ?>
          <?php $uname = trim((string)($r['_name'] ?? '')); ?>
          <tr>
            <td><?= (int)($r['id'] ?? 0) ?></td>
            <?php if ($canSearchUsers): ?>
            <td>
              <div class="name"><?= h($uname !== '' ? $uname : 'Unknown user') ?></div>
              <?php $uid = $r['last_user_id'] ?? ($r['device_user_id'] ?? null); ?>
              <?php if ($uid !== null && $uid !== ''): ?><div class="muted">ID: <?= h($uid) ?></div><?php endif; ?>
            </td>
            <?php endif; ?>
            <td class="secret"><?= h(maskSecret((string)($r['secret'] ?? ''))) ?></td>
            <td><?= !empty($r['confirmed']) ? '<span class="badge-ev ok">Yes</span>' : '<span class="badge-ev info">No</span>' ?></td>
            <td><?= h($r['last_step'] ?? '—') ?></td>
            <td><?= (int)($r['fail_count'] ?? 0) ?></td>
            <td><?= lockInfo($r['locked_until'] ?? 0) ?></td>
            <td><?= fmtDate($r['created_at'] ?? null) ?></td>
            <td><?= fmtDate($r['setup_at'] ?? null) ?></td>
            <td><?= h(($r['setup_ip'] ?? '') !== '' ? $r['setup_ip'] : '—') ?></td>
            <td class="dev"><?= h(($r['setup_device'] ?? '') !== '' ? $r['setup_device'] : '—') ?></td>
            <td><?= fmtDate($r['last_scan_at'] ?? null) ?></td>
            <td><?= h(($r['last_scan_ip'] ?? '') !== '' ? $r['last_scan_ip'] : '—') ?></td>
            <td class="dev"><?= h(($r['last_scan_device'] ?? '') !== '' ? $r['last_scan_device'] : '—') ?></td>
            <td class="text-end">
              <button type="button" class="btn btn-del btn-sm"
                      data-id="<?= (int)($r['id'] ?? 0) ?>"
                      data-name="<?= h($uname !== '' ? $uname : 'Record #' . (int)($r['id'] ?? 0)) ?>"
                      onclick="askDelete(this)">🗑 Delete</button>
            </td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </div>
  </div>
</div>

<!-- Delete confirmation -->
<div class="modal fade" id="delModal" tabindex="-1" aria-hidden="true">
  <div class="modal-dialog modal-dialog-centered">
    <form class="modal-content" method="post">
      <div class="modal-header">
        <h5 class="modal-title">Record delete karein?</h5>
        <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal" aria-label="Close"></button>
      </div>
      <div class="modal-body">
        <p class="mb-2"><b id="delName"></b> ka Google Authenticator record hamesha ke liye delete ho jayega.</p>
        <p class="mb-0 muted">Delete ke baad Authenticator dobara set up (naya QR scan) karna paray ga. Ye amal wapas nahi ho sakta.</p>
        <input type="hidden" name="action" value="delete">
        <input type="hidden" name="csrf" value="<?= h($_SESSION['csrf']) ?>">
        <input type="hidden" name="id" id="delId">
        <input type="hidden" name="q" value="<?= h($q) ?>">
      </div>
      <div class="modal-footer">
        <button type="button" class="btn btn-ghost" data-bs-dismiss="modal">Cancel</button>
        <button type="submit" class="btn btn-del">Haan, delete karein</button>
      </div>
    </form>
  </div>
</div>

<script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
<script>
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

/* ---- Delete confirmation ---- */
const delModal = new bootstrap.Modal(document.getElementById('delModal'));
function askDelete(btn) {
  document.getElementById('delId').value = btn.dataset.id;
  document.getElementById('delName').textContent = btn.dataset.name;
  delModal.show();
}

/* ---- Search suggestions: naam likhte hi neeche list ---- */
(function () {
  const form = document.getElementById('searchForm');
  const input = document.getElementById('q');
  const box = document.getElementById('sugBox');
  if (input.disabled) return;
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
