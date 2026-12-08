<?php
// login_log_view.php
// Admin page: `twofa_log` table (login / 2FA log) ka poora data.
// Upar search box mein user ka naam likhte hi suggestions aate hain; search se sirf us user ka log dikhta hai.

session_start();
if (!isset($_SESSION['device_user_id']) || ($_SESSION['role'] ?? '') !== 'admin') {
    header('Location: login.php');
    exit;
}

require_once __DIR__ . '/db.php';   // $conn (mysqli)

/* ---------- Search suggestions (autocomplete) ---------- */
if (isset($_GET['suggest'])) {
    header('Content-Type: application/json; charset=utf-8');
    $out  = [];
    $term = trim((string)$_GET['suggest']);
    if ($term !== '') {
        try {
            $like   = '%' . $term . '%';
            $starts = $term . '%';
            $st = $conn->prepare("SELECT DISTINCT user_name AS name, device_user_id AS device
                FROM twofa_log
                WHERE user_name IS NOT NULL AND user_name <> ''
                  AND (user_name LIKE ? OR device_user_id LIKE ?)
                ORDER BY (user_name LIKE ?) DESC, user_name ASC
                LIMIT 8");
            $st->bind_param('sss', $like, $like, $starts);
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

/* ---------- Log list ---------- */
$perPage = 25;
$page    = max(1, (int)($_GET['page'] ?? 1));
$q       = trim((string)($_GET['q'] ?? ''));
$rows    = [];
$total   = 0;
$pages   = 1;
$error   = '';

try {
    $where  = '';
    $types  = '';
    $params = [];
    if ($q !== '') {
        $where    = " WHERE (user_name LIKE ? OR device_user_id LIKE ?)";
        $like     = '%' . $q . '%';
        $types   .= 'ss';
        $params[] = $like;
        $params[] = $like;
    }

    $st = $conn->prepare("SELECT COUNT(*) FROM twofa_log" . $where);
    if ($types !== '') { $st->bind_param($types, ...$params); }
    $st->execute();
    $st->bind_result($total);
    $st->fetch();
    $st->close();

    $pages  = max(1, (int)ceil($total / $perPage));
    $page   = min($page, $pages);
    $offset = ($page - 1) * $perPage;

    $st = $conn->prepare("SELECT * FROM twofa_log" . $where . " ORDER BY id DESC LIMIT ? OFFSET ?");
    $t2 = $types . 'ii';
    $p2 = array_merge($params, [$perPage, $offset]);
    $st->bind_param($t2, ...$p2);
    $st->execute();
    $res = $st->get_result();
    while ($r = $res->fetch_assoc()) { $rows[] = $r; }
    $st->close();
} catch (Throwable $e) {
    $error = 'Log load nahi ho saka. Check karein ke `twofa_log` table maujood hai.';
}

function h($v): string { return htmlspecialchars((string)$v, ENT_QUOTES, 'UTF-8'); }
function fmt($v): string {
    if (!$v || $v === '0000-00-00 00:00:00') return '—';
    $t = strtotime((string)$v);
    return $t ? date('d M Y, h:i:s A', $t) : h($v);
}
function pageUrl(int $p, string $q): string {
    return '?' . http_build_query(array_filter(['q' => $q, 'page' => $p], fn($x) => $x !== '' && $x !== null));
}
function eventClass(string $e): string {
    $e = strtolower($e);
    if (strpos($e, 'ok') !== false || strpos($e, 'success') !== false) return 'ok';
    if (strpos($e, 'fail') !== false || strpos($e, 'wrong') !== false || strpos($e, 'invalid') !== false || strpos($e, 'block') !== false) return 'bad';
    return 'info';
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Login Log</title>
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
  table.loc{--bs-table-bg:transparent;--bs-table-color:var(--ivory);--bs-table-hover-bg:rgba(255,180,59,.08);--bs-table-hover-color:var(--ivory);margin:0}
  table.loc th{color:var(--gold-300);font-weight:600;white-space:nowrap;border-bottom:2px solid rgba(255,180,59,.4)}
  table.loc td{border-color:rgba(255,255,255,.08);vertical-align:middle}
  .name{font-weight:600}
  .muted{color:var(--mist);font-size:.85rem}
  .ua{max-width:300px;font-size:.78rem;color:#c9dceb;word-break:break-word;display:-webkit-box;-webkit-line-clamp:2;-webkit-box-orient:vertical;overflow:hidden}
  .badge-ev{display:inline-block;padding:3px 10px;border-radius:999px;font-size:.78rem;font-weight:600;white-space:nowrap}
  .badge-ev.ok{background:rgba(63,181,110,.2);color:#8be6ae;border:1px solid rgba(63,181,110,.5)}
  .badge-ev.bad{background:rgba(224,88,74,.2);color:#ffb3aa;border:1px solid rgba(224,88,74,.55)}
  .badge-ev.info{background:rgba(74,168,232,.2);color:#a9d8f7;border:1px solid rgba(74,168,232,.5)}
  .page-link{background:rgba(255,255,255,.08);border-color:rgba(255,255,255,.15);color:var(--ivory)}
  .page-item.active .page-link{background:var(--gold-500);border-color:var(--gold-500);color:#07121f}
  .page-item.disabled .page-link{background:rgba(255,255,255,.04);color:#6f8aa0}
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
      <h1 class="title">Login Log</h1>
      <div class="sub">
        Kis user ne kab, kis device se login / 2FA verify kiya &mdash; total <b><?= (int)$total ?></b> entries
        <?php if ($q !== ''): ?> (search: <b><?= h($q) ?></b>)<?php endif; ?>
      </div>
    </div>
    <form class="d-flex gap-2" method="get" id="searchForm">
      <div class="position-relative">
        <input class="form-control" id="q" type="search" name="q" value="<?= h($q) ?>" placeholder="User ka naam likhein" style="min-width:260px" autocomplete="off" role="combobox" aria-autocomplete="list" aria-expanded="false" aria-controls="sugBox">
        <div id="sugBox" role="listbox"></div>
      </div>
      <button class="btn btn-gold px-4" type="submit">Search</button>
      <?php if ($q !== ''): ?><a class="btn btn-ghost" href="login_log_view.php">Clear</a><?php endif; ?>
    </form>
  </div>

  <?php if ($error): ?>
    <div class="alert alert-warning"><?= h($error) ?></div>
  <?php endif; ?>

  <div class="panel">
    <div class="table-responsive">
      <table class="table table-hover loc">
        <thead>
          <tr>
            <th>#</th>
            <th>User</th>
            <th>Event</th>
            <th>IP address</th>
            <th>Device</th>
            <th>User agent</th>
            <th>Created at</th>
            <th>Login at</th>
            <th>Logout at</th>
          </tr>
        </thead>
        <tbody>
        <?php if (!$rows): ?>
          <tr><td colspan="9" class="text-center py-5 muted">Koi log nahi mila.</td></tr>
        <?php endif; ?>
        <?php foreach ($rows as $r): ?>
          <?php $ev = (string)($r['event'] ?? ''); ?>
          <tr>
            <td><?= (int)($r['id'] ?? 0) ?></td>
            <td>
              <div class="name"><?= h(($r['user_name'] ?? '') !== '' ? $r['user_name'] : 'Unknown user') ?></div>
              <div class="muted">ID: <?= h($r['device_user_id'] ?? '—') ?></div>
            </td>
            <td><span class="badge-ev <?= eventClass($ev) ?>"><?= h($ev !== '' ? $ev : '—') ?></span></td>
            <td><?= h($r['ip_address'] ?? '—') ?></td>
            <td><?= h($r['device'] ?? '—') ?></td>
            <td><div class="ua" title="<?= h($r['user_agent'] ?? '') ?>"><?= h($r['user_agent'] ?? '—') ?></div></td>
            <td><?= fmt($r['created_at'] ?? null) ?></td>
            <td><?= fmt($r['login_at'] ?? null) ?></td>
            <td><?= fmt($r['logout_at'] ?? null) ?></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table>
    </div>

    <?php if ($pages > 1): ?>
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

<script>
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

/* ---- Search suggestions: naam likhte hi neeche list ---- */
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
