<?php
session_start();
include 'db.php';
include 'qr_config.php';

// Fetch users from the device_users table
$sql = "SELECT * FROM device_users ORDER BY id asc";
$result = $conn->query($sql);
$users = $result->fetch_all(MYSQLI_ASSOC);

$totalUsers = count($users);
$totalAdmins = count(array_filter($users, function ($u) { return $u['role'] === 'admin'; }));
?>

<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Manage Users | Mines & Minerals</title>
    <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
    <script src="https://code.jquery.com/jquery-3.6.0.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/qrcodejs/1.0.0/qrcode.min.js"></script>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/html5-qrcode/2.3.8/html5-qrcode.min.js"></script>

    <style>
        :root {
            --obsidian: #221f1c;
            --charcoal: #34302b;
            --copper: #b5703a;
            --copper-deep: #8c4f22;
            --gold: #e0a93b;
            --malachite: #2f8068;
            --malachite-deep: #1f5c4a;
            --rust: #b4492d;
            --sand: #f4eee3;
            --sand-dark: #e7dcc8;
            --stone: #7a7166;
            --line: #e8dfcd;
        }

        body {
            font-family: 'Plus Jakarta Sans', sans-serif;
            color: var(--obsidian);
            min-height: 100vh;
            /* Layered rock strata look */
            background:
                radial-gradient(900px 420px at 100% 0%, rgba(224, 169, 59, 0.20), transparent 60%),
                radial-gradient(800px 420px at 0% 100%, rgba(47, 128, 104, 0.14), transparent 60%),
                repeating-linear-gradient(172deg,
                    rgba(181, 112, 58, 0.045) 0px,
                    rgba(181, 112, 58, 0.045) 38px,
                    rgba(122, 113, 102, 0.035) 38px,
                    rgba(122, 113, 102, 0.035) 90px,
                    rgba(224, 169, 59, 0.04) 90px,
                    rgba(224, 169, 59, 0.04) 118px),
                var(--sand);
            background-attachment: fixed;
        }

        /* Navbar */
        .navbar-custom {
            background: linear-gradient(100deg, var(--obsidian) 0%, var(--charcoal) 100%);
            border-bottom: 4px solid var(--gold);
            box-shadow: 0 8px 22px rgba(34, 31, 28, 0.35);
            padding: 0.85rem 0;
        }

        .navbar-custom .navbar-brand {
            font-weight: 800;
            color: #fff;
            display: flex;
            align-items: center;
            gap: 0.6rem;
        }

        .brand-badge {
            width: 38px;
            height: 38px;
            border-radius: 10px;
            background: linear-gradient(135deg, var(--gold), var(--copper));
            display: inline-flex;
            align-items: center;
            justify-content: center;
            font-size: 1.2rem;
        }

        .brand-text small {
            display: block;
            font-size: 0.68rem;
            font-weight: 500;
            color: var(--gold);
            letter-spacing: 0.4px;
            line-height: 1;
            margin-top: 2px;
        }

        .navbar-custom .nav-link {
            color: rgba(255, 255, 255, 0.78);
            font-weight: 500;
            border-radius: 999px;
            padding: 0.45rem 1rem;
            transition: background 0.2s, color 0.2s;
        }

        .navbar-custom .nav-link:hover,
        .navbar-custom .nav-link.active {
            color: var(--gold);
            background: rgba(224, 169, 59, 0.14);
        }

        .navbar-custom .btn-logout {
            background: var(--rust);
            color: #fff;
            font-weight: 600;
            margin-left: 0.5rem;
        }

        .navbar-custom .btn-logout:hover {
            background: #96391f;
            color: #fff;
        }

        /* Page heading */
        .page-title {
            font-weight: 800;
            font-size: 2rem;
            color: var(--obsidian);
            margin-bottom: 0.25rem;
            padding-left: 0.9rem;
            border-left: 6px solid var(--copper);
        }

        .page-sub {
            color: var(--stone);
            margin: 0 0 2rem 1.15rem;
        }

        /* Stat boxes */
        .dashboard-box {
            position: relative;
            overflow: hidden;
            border-radius: 18px;
            padding: 1.5rem;
            color: #fff;
            min-height: 150px;
            box-shadow: 0 14px 28px rgba(34, 31, 28, 0.22);
            transition: transform 0.25s ease, box-shadow 0.25s ease;
        }

        .dashboard-box:hover {
            transform: translateY(-4px);
            box-shadow: 0 20px 36px rgba(34, 31, 28, 0.30);
        }

        /* faceted crystal corner */
        .dashboard-box::after {
            content: "";
            position: absolute;
            right: -30px;
            top: -30px;
            width: 130px;
            height: 130px;
            background: rgba(255, 255, 255, 0.13);
            transform: rotate(45deg);
            border-radius: 18px;
        }

        .dashboard-box h3 {
            font-size: 0.95rem;
            font-weight: 600;
            opacity: 0.92;
            margin-bottom: 0.4rem;
        }

        .dashboard-box .big {
            font-size: 2.6rem;
            font-weight: 800;
            line-height: 1.1;
        }

        .dashboard-icon {
            position: absolute;
            right: 1.25rem;
            bottom: 1rem;
            font-size: 2rem;
            z-index: 1;
        }

        .box-users { background: linear-gradient(135deg, var(--copper-deep), var(--copper) 60%, #d08a4e); }
        .box-admins { background: linear-gradient(135deg, var(--obsidian), var(--charcoal)); border: 1px solid rgba(224, 169, 59, 0.5); }
        .box-admins .big { color: var(--gold); }
        .box-sync { background: linear-gradient(135deg, var(--malachite-deep), var(--malachite) 65%, #4fa78b); }

        .box-sync .btn-sync {
            background: var(--gold);
            color: var(--obsidian);
            font-weight: 700;
            border: 0;
            border-radius: 999px;
            padding: 0.55rem 1.2rem;
            position: relative;
            z-index: 1;
            margin-top: 0.4rem;
            transition: transform 0.2s, background 0.2s;
        }

        .box-sync .btn-sync:hover {
            background: #f0bb52;
            transform: scale(1.05);
        }

        /* Table card */
        .table-card {
            background: #fffdf9;
            border: 1px solid var(--line);
            border-top: 5px solid var(--copper);
            border-radius: 18px;
            box-shadow: 0 14px 30px rgba(34, 31, 28, 0.10);
            padding: 1.5rem;
        }

        .table-toolbar {
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 0.75rem;
            margin-bottom: 1rem;
        }

        .table-toolbar h5 {
            margin: 0;
            font-weight: 700;
        }

        .search-input {
            max-width: 290px;
            border-radius: 999px;
            border: 1px solid var(--sand-dark);
            background: var(--sand);
            padding: 0.5rem 1rem;
        }

        .search-input:focus {
            border-color: var(--copper);
            box-shadow: 0 0 0 0.2rem rgba(181, 112, 58, 0.22);
            background: #fff;
        }

        .table {
            --bs-table-bg: transparent;
            --bs-table-hover-bg: #faf2e2;
            margin-bottom: 0;
        }

        .table thead th {
            background: var(--charcoal);
            color: var(--gold);
            font-weight: 700;
            font-size: 0.85rem;
            border-bottom: 0;
            padding: 0.9rem 1rem;
            white-space: nowrap;
        }

        .table thead th:first-child { border-radius: 12px 0 0 12px; }
        .table thead th:last-child { border-radius: 0 12px 12px 0; }

        .table tbody td {
            padding: 0.85rem 1rem;
            vertical-align: middle;
            border-bottom: 1px solid #f1e9d9;
            color: var(--obsidian);
        }

        .table tbody tr:last-child td { border-bottom: 0; }

        .avatar {
            width: 38px;
            height: 38px;
            border-radius: 12px;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            font-weight: 700;
            color: #fff;
            background: linear-gradient(135deg, var(--copper), var(--gold));
            margin-right: 0.75rem;
            flex-shrink: 0;
        }

        .user-cell {
            display: flex;
            align-items: center;
            font-weight: 600;
        }

        .muted { color: var(--stone); }

        .badge-role {
            padding: 0.4rem 0.85rem;
            border-radius: 999px;
            font-weight: 600;
            font-size: 0.78rem;
        }

        .badge-admin { background: #f8dfd7; color: #983520; }
        .badge-user { background: #d8efe7; color: #1f5c4a; }

        .id-pill {
            background: var(--sand);
            color: var(--copper-deep);
            border: 1px solid var(--sand-dark);
            padding: 0.2rem 0.6rem;
            border-radius: 8px;
            font-weight: 600;
            font-size: 0.85rem;
        }

        /* QR code */
        .qr-cell { text-align: center; }
        .qr-cell img { width: 130px; height: 130px; display: block; margin: 0 auto; cursor: zoom-in; background: #fff; padding: 4px; }
        .btn-scan {
            background: var(--copper);
            color: #fff;
            border: 0;
            border-radius: 999px;
            padding: 0.5rem 1.2rem;
            font-weight: 600;
        }
        .btn-scan:hover { background: var(--copper-deep); color: #fff; }
        .toolbar-actions {
            display: flex;
            flex-wrap: nowrap;
            align-items: center;
            gap: 0.6rem;
        }
        .toolbar-actions .btn-scan,
        .toolbar-actions .search-input {
            height: 42px;
            margin: 0;
        }
        .toolbar-actions .btn-scan {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            white-space: nowrap;
            flex-shrink: 0;
            padding: 0 1.2rem;
        }
        .toolbar-actions .search-input {
            width: 300px;
            max-width: none;
            flex: 0 1 300px;
            min-width: 0;
        }
        @media (max-width: 575.98px) {
            .table-toolbar { flex-direction: column; align-items: stretch; }
            .toolbar-actions { flex-direction: column; align-items: stretch; }
            .toolbar-actions .search-input { width: 100%; flex: 1 1 auto; }
        }
        .qr-overlay { position: fixed; inset: 0; background: rgba(34,31,28,.75); z-index: 2000; display: none; align-items: center; justify-content: center; padding: 1rem; }
        .qr-overlay.open { display: flex; }
        .qr-box { background: #fffdf9; border-radius: 16px; padding: 1.25rem; max-width: 560px; width: 100%; max-height: 92vh; overflow: auto; text-align: center; border-top: 5px solid var(--copper); }
        .qr-box img { width: 300px; max-width: 100%; background: #fff; padding: 8px; }
        .qr-box pre { text-align: left; background: var(--sand); border-radius: 10px; padding: .8rem 1rem; margin: 1rem 0; white-space: pre-wrap; font-family: inherit; font-size: .95rem; }
        #scanReader { width: 100%; min-height: 250px; }

        .btn-card {
            display: inline-block;
            background: var(--malachite);
            color: #fff;
            border-radius: 999px;
            padding: 0.4rem 0.95rem;
            font-weight: 600;
            font-size: 0.85rem;
            text-decoration: none;
            white-space: nowrap;
            transition: background 0.2s;
        }
        .btn-card:hover { background: var(--malachite-deep); color: #fff; }

        .no-results {
            display: none;
            text-align: center;
            padding: 2rem 0 1rem;
            color: var(--stone);
        }
    </style>
</head>
<body>

    <!-- Navigation Bar -->
    <nav class="navbar navbar-expand-lg navbar-dark navbar-custom">
        <div class="container-fluid px-4">
            <a class="navbar-brand" href="admin_dashboard.php">
                <span class="brand-badge">⛏️</span>
                <span class="brand-text">Admin Dashboard<small>Mines &amp; Minerals Department</small></span>
            </a>
            <button class="navbar-toggler" type="button" data-bs-toggle="collapse" data-bs-target="#navbarNav" aria-controls="navbarNav" aria-expanded="false" aria-label="Toggle navigation">
                <span class="navbar-toggler-icon"></span>
            </button>
            <div class="collapse navbar-collapse" id="navbarNav">
                <ul class="navbar-nav ms-auto align-items-lg-center">
                    <li class="nav-item">
                        <a class="nav-link active" href="admin_dashboard.php">Home</a>
                    </li>
                    <li class="nav-item">
                        <a href="logout.php" class="nav-link btn-logout">Logout</a>
                    </li>
                </ul>
            </div>
        </div>
    </nav>

    <!-- Main Content -->
    <div class="container py-5">
        <h2 class="page-title">Manage Users</h2>
        <p class="page-sub">View everyone registered on the device and sync new users.</p>

        <!-- Action Boxes -->
        <div class="row mb-4 g-4">
            <div class="col-md-4">
                <div class="dashboard-box box-users">
                    <h3>Total users</h3>
                    <div class="big"><?php echo $totalUsers; ?></div>
                    <span class="dashboard-icon">👥</span>
                </div>
            </div>
            <div class="col-md-4">
                <div class="dashboard-box box-admins">
                    <h3>Admins</h3>
                    <div class="big"><?php echo $totalAdmins; ?></div>
                    <span class="dashboard-icon">💎</span>
                </div>
            </div>
            <div class="col-md-4">
                <div class="dashboard-box box-sync">
                    <h3>Sync users</h3>
                    <button class="btn btn-sync" id="syncUsersBtn">Sync from Device</button>
                    <span class="dashboard-icon">🔄</span>
                </div>
            </div>
        </div>

        <!-- Users Table -->
        <div class="table-card">
            <div class="table-toolbar">
                <h5>All users</h5>
                <div class="toolbar-actions">
                    <a class="btn btn-scan" href="emp_card_scanner.php">📷 Scan QR</a>
                    <input type="text" id="searchBox" class="form-control search-input" placeholder="Search by name, email or department">
                </div>
            </div>
            <div class="table-responsive">
                <table class="table table-hover" id="usersTable">
                    <thead>
                        <tr>
                            <th>ID</th>
                            <th>Device User ID</th>
                            <th>Name</th>
                            <th>Email</th>
                            <th>Department</th>
                            <th>Role</th>
                            <th>QR Code</th>
                            <th>Card</th>
                        </tr>
                    </thead>
                    <tbody>
                        <?php foreach ($users as $row) : ?>
                            <tr>
                                <td class="muted"><?php echo (int)$row['id']; ?></td>
                                <td>
                                    <?php if ($row['device_user_id']) : ?>
                                        <span class="id-pill"><?php echo htmlspecialchars((string)($row['device_user_id'] ?? '')); ?></span>
                                    <?php else : ?>
                                        <span class="muted">N/A</span>
                                    <?php endif; ?>
                                </td>
                                <td>
                                    <div class="user-cell">
                                        <span class="avatar"><?php echo htmlspecialchars(strtoupper(mb_substr(trim((string)($row['name'] ?? '')), 0, 1)) ?: '?'); ?></span>
                                        <?php echo htmlspecialchars((string)($row['name'] ?? '')); ?>
                                    </div>
                                </td>
                                <td class="muted"><?php echo htmlspecialchars((string)($row['email'] ?? '')); ?></td>
                                <td><?php echo htmlspecialchars((string)($row['department'] ?? '')); ?></td>
                                <td>
                                    <span class="badge-role <?php echo ($row['role'] == 'admin') ? 'badge-admin' : 'badge-user'; ?>">
                                        <?php echo htmlspecialchars(ucfirst((string)($row['role'] ?? ''))); ?>
                                    </span>
                                </td>
                                <td class="qr-cell" data-qr="<?php echo htmlspecialchars(($row['device_user_id'] !== null && $row['device_user_id'] !== '') ? qr_status_url($row['device_user_id']) : '', ENT_QUOTES, 'UTF-8'); ?>"></td>
                                <td>
                                    <?php if ($row['device_user_id'] !== null && $row['device_user_id'] !== '') : ?>
                                        <a class="btn-card" target="_blank"
                                           href="employee_card.php?id=<?php echo urlencode($row['device_user_id']); ?>">🪪 Generate Card</a>
                                    <?php else : ?>
                                        <span class="muted">N/A</span>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; ?>
                    </tbody>
                </table>
            </div>
            <div class="no-results" id="noResults">No users match your search.</div>
        </div>
    </div>

    <!-- QR enlarge + data -->
    <div class="qr-overlay" id="qrOverlay" onclick="if(event.target===this) closeQR()">
        <div class="qr-box">
            <img id="qrBigImg" alt="QR Code">
            <button class="btn btn-scan" type="button" onclick="closeQR()">Close</button>
        </div>
    </div>

    <!-- QR scanner -->
    <div class="qr-overlay" id="scanOverlay">
        <div class="qr-box">
            <h5 class="mb-3">Scan QR Code</h5>
            <div id="scanReader"></div>
            <pre id="scanResult"></pre>
            <a id="scanLink" class="btn btn-scan" style="display:none;text-decoration:none;margin-bottom:.6rem" target="_blank">Open Attendance Details</a>
            <button class="btn btn-scan" type="button" onclick="stopScanner(false)">Close</button>
        </div>
    </div>

    <script>
        // ---------- Show QR + its data ----------
        function showQR(src) {
            document.getElementById('qrBigImg').src = src;
            document.getElementById('qrOverlay').classList.add('open');
        }
        function closeQR() { document.getElementById('qrOverlay').classList.remove('open'); }

        // ---------- Built-in QR scanner (camera) ----------
        let scanner = null;
        function openScanner() {
            document.getElementById('scanResult').textContent = '';
            document.getElementById('scanLink').style.display = 'none';
            document.getElementById('scanOverlay').classList.add('open');
            scanner = new Html5Qrcode('scanReader');
            scanner.start(
                { facingMode: 'environment' },
                { fps: 10, qrbox: 250 },
                function (decodedText) {
                    document.getElementById('scanResult').textContent = decodedText;
                    var link = document.getElementById('scanLink');
                    if (/^https?:\/\//i.test(decodedText)) { link.href = decodedText; link.style.display = 'inline-block'; }
                    else { link.style.display = 'none'; }
                    stopScanner(true);
                },
                function () {}
            ).catch(function (err) {
                document.getElementById('scanResult').textContent =
                    'Camera start nahi hua. Page HTTPS ya localhost par kholein aur camera permission dein.\n' + err;
            });
        }
        function stopScanner(keepOpen) {
            const done = function () {
                if (scanner) { try { scanner.clear(); } catch (e) {} scanner = null; }
                if (!keepOpen) document.getElementById('scanOverlay').classList.remove('open');
            };
            if (scanner) { scanner.stop().then(done).catch(done); } else { done(); }
        }

        // ---------- QR code generation ----------
        const qrCache = {};

        function makeQR(text) {
            if (qrCache[text]) return qrCache[text];
            const holder = document.createElement('div');
            try {
                new QRCode(holder, {
                    text: text,      // qrcodejs encodes UTF-8 itself
                    width: 400,
                    height: 400,
                    correctLevel: QRCode.CorrectLevel.M
                });
                const canvas = holder.querySelector('canvas');
                qrCache[text] = canvas ? canvas.toDataURL('image/png') : '';
            } catch (e) {
                console.error('QR error', e);
                qrCache[text] = '';
            }
            return qrCache[text];
        }

        function renderQR(cell) {
            if (cell.dataset.done) return;
            const text = cell.dataset.qr;
            if (!text) { cell.textContent = 'N/A'; cell.dataset.done = 1; return; }

            const src = makeQR(text);
            if (src) {
                const img = document.createElement('img');
                img.src = src;
                img.alt = 'QR Code';
                img.title = 'Click to enlarge';
                img.onclick = function () { showQR(src); };
                cell.appendChild(img);
            } else {
                cell.textContent = 'Too large';
            }
            cell.dataset.done = 1;
        }

        document.addEventListener('DOMContentLoaded', function () {
            const cells = document.querySelectorAll('td.qr-cell');
            if ('IntersectionObserver' in window) {
                const obs = new IntersectionObserver(function (entries) {
                    entries.forEach(function (en) {
                        if (en.isIntersecting) { renderQR(en.target); obs.unobserve(en.target); }
                    });
                }, { rootMargin: '300px' });
                cells.forEach(function (c) { obs.observe(c); });
            } else {
                cells.forEach(renderQR);
            }
        });
    </script>

    <script>
        $(document).ready(function () {
            // Sync users from device
            $("#syncUsersBtn").click(function () {
                if (confirm("Are you sure you want to sync users from the device?")) {
                    $.ajax({
                        url: "sync_users.php",
                        type: "POST",
                        success: function (response) {
                            alert(response);
                            location.reload();
                        }
                    });
                }
            });

            // Live search
            $("#searchBox").on("input", function () {
                var q = $(this).val().toLowerCase();
                var visible = 0;
                $("#usersTable tbody tr").each(function () {
                    var match = $(this).text().toLowerCase().indexOf(q) > -1;
                    $(this).toggle(match);
                    if (match) visible++;
                });
                $("#noResults").toggle(visible === 0);
            });
        });
    </script>

    <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
</body>
</html>
