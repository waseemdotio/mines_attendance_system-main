<?php
// emp_card_scanner.php - scan an employee card on the COMPUTER.
// After the scan the employee's full attendance page opens automatically.
// Works with: (1) the computer's camera / webcam, (2) a USB barcode-QR scanner, (3) typing the User ID.
session_start();

if (!isset($_SESSION['device_user_id']) || ($_SESSION['role'] ?? '') !== 'admin') {
    header("Location: login.php");
    exit;
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Scan Employee Card</title>
    <script src="https://cdnjs.cloudflare.com/ajax/libs/html5-qrcode/2.3.8/html5-qrcode.min.js"></script>
    <style>
        :root { --obsidian:#221f1c; --charcoal:#34302b; --copper:#b5703a; --gold:#e0a93b; --sand:#f4eee3; --line:#e8dfcd; --stone:#7a7166; --green:#2f8068; --red:#b4492d; }
        * { box-sizing: border-box; }
        body { margin: 0; font-family: 'Segoe UI', Tahoma, Arial, sans-serif; background: var(--sand); color: var(--obsidian); }
        .top { background: linear-gradient(100deg, var(--obsidian), var(--charcoal)); color: #fff; text-align: center; padding: 1.1rem 1rem; border-bottom: 4px solid var(--gold); }
        .top b { display: block; color: var(--gold); font-size: 1.1rem; }
        .wrap { max-width: 640px; margin: 0 auto; padding: 1rem; }
        .card { background: #fffdf9; border: 1px solid var(--line); border-radius: 16px; padding: 1.1rem; margin-bottom: 1rem; box-shadow: 0 8px 20px rgba(34,31,28,.08); }
        h3 { margin: 0 0 .6rem; color: #8c4f22; font-size: 1.05rem; }
        p.hint { margin: 0 0 .7rem; color: var(--stone); font-size: .9rem; }
        .btn { border: 0; border-radius: 999px; padding: .65rem 1.4rem; font-weight: 700; cursor: pointer; background: var(--copper); color: #fff; font-size: 1rem; text-decoration: none; display: inline-block; }
        .btn.dark { background: var(--charcoal); }
        textarea, input[type=text] { width: 100%; padding: .6rem .8rem; border: 2px dashed var(--copper); border-radius: 10px; font-size: .95rem; background: #fff; }
        textarea { height: 70px; resize: none; }
        #reader { width: 100%; margin-top: .8rem; }
        #status { text-align: center; font-weight: 700; min-height: 1.5rem; margin: .5rem 0; }
        #status.ok { color: var(--green); }
        #status.err { color: var(--red); }
        .row { display: flex; gap: .5rem; }
        .row input { flex: 1; border-style: solid; border-color: var(--line); }
    </style>
</head>
<body>
<div class="top">
    <b>MINES &amp; MINERALS DEPARTMENT</b>
    <small>Scan Employee Card</small>
</div>

<div class="wrap">
    <div id="status">Ready. Scan a card...</div>
    <p class="hint" style="text-align:center">Keep this page open: when someone scans a card with a phone, the attendance page opens here automatically.</p>

    <!-- 1. USB scanner -->
    <div class="card">
        <h3>1. USB QR / Barcode Scanner</h3>
        <p class="hint">Click inside the box and scan the card. The attendance page opens automatically.</p>
        <textarea id="usbBox" placeholder="Scanner input appears here..." autofocus></textarea>
    </div>

    <!-- 2. Camera -->
    <div class="card">
        <h3>2. Computer Camera</h3>
        <p class="hint">Show the card QR to the webcam.</p>
        <button class="btn" id="camBtn" type="button">📷 Start Camera</button>
        <div id="reader"></div>
    </div>

    <!-- 3. Manual -->
    <div class="card">
        <h3>3. Type Device User ID</h3>
        <div class="row">
            <input type="text" id="manualId" placeholder="e.g. 1001">
            <button class="btn" id="manualBtn" type="button">Open</button>
        </div>
    </div>

    <div style="text-align:center"><a class="btn dark" href="device_users.php">← Back</a></div>
</div>

<script>
    var statusEl = document.getElementById('status');
    var opened = false;

    function setStatus(msg, cls) { statusEl.textContent = msg; statusEl.className = cls || ''; }

    // find the Device User ID inside the scanned text
    function extractId(text) {
        var m = text.match(/Device User Id\s*:\s*([^\s]+)/i);
        if (m) return m[1];
        m = text.match(/[?&]id=([^&\s]+)/i);          // QR that contains a link
        return m ? decodeURIComponent(m[1]) : null;
    }

    function openAttendance(id) {
        if (opened) return;
        opened = true;
        setStatus('Employee ' + id + ' found. Opening attendance page...', 'ok');
        window.location.href = 'emp_attendance_page.php?id=' + encodeURIComponent(id);
    }

    function handleScan(text) {
        var id = extractId(text);
        if (id) { openAttendance(id); return true; }
        setStatus('This QR code is not an employee card.', 'err');
        return false;
    }

    // ---- 1. USB scanner (types the QR text like a keyboard) ----
    var usb = document.getElementById('usbBox');
    var timer = null;
    usb.addEventListener('input', function () {
        clearTimeout(timer);
        timer = setTimeout(function () {
            var ok = handleScan(usb.value);
            if (!ok) usb.value = '';
        }, 600);
    });
    usb.focus();
    document.addEventListener('click', function (e) {
        if (e.target.tagName !== 'INPUT' && e.target.tagName !== 'BUTTON' && e.target.tagName !== 'A') usb.focus();
    });

    // ---- 2. Camera ----
    var scanner = null;
    document.getElementById('camBtn').addEventListener('click', function () {
        var btn = this;
        if (scanner) return;
        btn.disabled = true;
        scanner = new Html5Qrcode('reader');
        scanner.start({ facingMode: 'environment' }, { fps: 10, qrbox: 250 },
            function (text) { handleScan(text); },
            function () {}
        ).catch(function (err) {
            setStatus('Camera could not start. Allow camera permission (page must be opened as localhost or https).', 'err');
            scanner = null; btn.disabled = false;
        });
    });

    // ---- Phone scans: open the same employee automatically ----
    (function () {
        var base = -1;
        function poll() {
            fetch('scan_events.php', { cache: 'no-store' })
                .then(function (r) { return r.json(); })
                .then(function (d) {
                    if (base < 0) { base = d.seq; return; }
                    if (d.seq > base && d.id && d.id !== 'daily') {
                        opened = true;
                        setStatus('Phone scan received. Opening attendance page...', 'ok');
                        location.href = 'employee_status.php?id=' + encodeURIComponent(d.id) + '&s=' + d.seq;
                    }
                })
                .catch(function () {});
        }
        poll();
        setInterval(poll, 1500);
    })();

    // ---- 3. Manual ----
    function manualOpen() {
        var v = document.getElementById('manualId').value.trim();
        if (v) openAttendance(v);
    }
    document.getElementById('manualBtn').addEventListener('click', manualOpen);
    document.getElementById('manualId').addEventListener('keydown', function (e) { if (e.key === 'Enter') manualOpen(); });
</script>
</body>
</html>
