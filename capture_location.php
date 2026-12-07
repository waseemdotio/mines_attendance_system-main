<?php
/**
 * capture_location.php
 * Page khulte hi user ki location khud le kar office_distance.php?action=save ke zariye
 * `user_locations` table mein save kar deta hai.
 *
 * 1) Dashboards (login user): login ke baad ek dafa.
 *      <?php include __DIR__ . '/capture_location.php'; ?>
 * 2) employee_status.php (QR scan page, bina login): har dafa page khulne par (1 minute ke andar dobara nahi),
 *    location us card wale employee ke naam par save hoti hai.
 *      <?php $AUTO_LOC_ID = $isAdmin ? null : $id; include __DIR__ . '/capture_location.php'; ?>
 * 3) leaves_record.php / new_daily.php: admin ho to admin ke naam par; bina login QR scan ho to
 *    $AUTO_LOC_LABEL (jaise 'QR Scan - Leaves Record') ke naam par.
 *      <?php $AUTO_LOC_ID = '<admin id ya khali>'; $AUTO_LOC_LABEL = '<label>'; include __DIR__ . '/capture_location.php'; ?>
 */
if (session_status() !== PHP_SESSION_ACTIVE) { session_start(); }

$scanId    = isset($AUTO_LOC_ID) ? trim((string)$AUTO_LOC_ID) : '';
$scanLabel = isset($AUTO_LOC_LABEL) ? trim((string)$AUTO_LOC_LABEL) : '';
$scanToken = '';

if ($scanId !== '' || $scanLabel !== '') {
    // QR scan page: bar bar reload par spam na ho (60 second ka waqfa)
    if (!empty($_SESSION['scan_loc_last']) && (time() - (int)$_SESSION['scan_loc_last']) < 60) { return; }
    $scanToken = bin2hex(random_bytes(16));
    $_SESSION['scan_loc'] = ['id' => $scanId, 'label' => $scanLabel, 'token' => $scanToken];
} else {
    // Dashboard: sirf login user ke liye, aur sirf tab jab is login mein abhi tak location save na hui ho
    if (empty($_SESSION['device_user_id']) || !empty($_SESSION['loc_saved'])) { return; }
}

if (empty($_SESSION['csrf'])) { $_SESSION['csrf'] = bin2hex(random_bytes(16)); }

// office_distance.php ka sahi raasta: file ki asal jagah se nikalta hai, is liye page ka address
// encrypted / rewrite ho tab bhi theek rehta hai
$docRoot = rtrim(str_replace('\\', '/', (string)realpath((string)($_SERVER['DOCUMENT_ROOT'] ?? ''))), '/');
$thisDir = str_replace('\\', '/', __DIR__);
if ($docRoot !== '' && strpos($thisDir, $docRoot) === 0) {
    $webDir = substr($thisDir, strlen($docRoot));
} else {
    $webDir = rtrim(str_replace('\\', '/', dirname($_SERVER['SCRIPT_NAME'] ?? '')), '/');
}
$locEndpoint = rtrim($webDir, '/') . '/office_distance.php?action=save';
?>
<div id="autoLocToast" style="display:none;position:fixed;right:18px;bottom:18px;z-index:9999;max-width:340px;padding:12px 16px;border-radius:12px;font:14px/1.5 system-ui,Arial,sans-serif;color:#fff;box-shadow:0 10px 28px rgba(0,0,0,.4)"></div>
<script>
(function () {
  var CSRF  = <?= json_encode($_SESSION['csrf']) ?>;
  var SCAN  = <?= json_encode($scanToken) ?>;
  var URL_SAVE = <?= json_encode($locEndpoint) ?>;
  var toast = document.getElementById('autoLocToast');
  var RETRY = '<a href="#" id="autoLocRetry" style="color:#fff;font-weight:700">Dobara try</a>';

  function note(html, ok, keep) {
    toast.style.background = ok ? '#2e9d4f' : '#c62828';
    toast.innerHTML = html;
    toast.style.display = 'block';
    if (!keep) { setTimeout(function () { toast.style.display = 'none'; }, 7000); }
  }

  function bindRetry() {
    var a = document.getElementById('autoLocRetry');
    if (a) { a.addEventListener('click', function (e) { e.preventDefault(); saveLocation(); }); }
  }

  // Server ko bhejna (GPS ke lat/lng ya ip_fallback)
  function post(extra, okMsg) {
    var body = {csrf: CSRF, scan_token: SCAN};
    for (var k in extra) { body[k] = extra[k]; }
    return fetch(URL_SAVE, {
      method: 'POST',
      credentials: 'same-origin',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(body)
    })
    .then(function (r) {
      return r.text().then(function (t) {
        try { return JSON.parse(t); }
        catch (e) {
          console.error('Location save: JSON nahi mila', r.status, URL_SAVE, t.slice(0, 300));
          throw new Error('HTTP ' + r.status + (r.status === 404 ? ' - office_distance.php file nahi mili' : ' - server ne sahi jawab nahi diya'));
        }
      });
    })
    .then(function (d) {
      if (d.ok) { note(d.approx ? '📍 GPS nahi mila, andazan location save ho gayi ✔' : okMsg, true); }
      else { note('Location save nahi hui: ' + (d.error || 'error') + ' ' + RETRY, false, true); bindRetry(); }
    })
    .catch(function (e) {
      note('Location save nahi hui (' + (e && e.message ? e.message : 'network') + '). ' + RETRY, false, true);
      bindRetry();
    });
  }

  // GPS use na ho sake (HTTPS nahi / signal nahi / time out) to network ke andaze se location
  function viaNetwork(reason) {
    note('📍 ' + reason + ' Network se andazan location li ja rahi hai...', true, true);
    post({ip_fallback: true}, '📍 Andazan location save ho gayi ✔');
  }

  function saveLocation() {
    // Phone par GPS sirf HTTPS (secure) page par milta hai
    if (!window.isSecureContext || !navigator.geolocation) {
      viaNetwork('Is page par GPS available nahi (HTTPS chahiye).');
      return;
    }
    note('📍 Location li ja rahi hai...', true, true);

    function ok(pos) {
      note('📍 Location save ho rahi hai...', true, true);
      post({lat: pos.coords.latitude, lng: pos.coords.longitude, accuracy: pos.coords.accuracy}, '📍 Aap ki location save ho gayi ✔');
    }

    function denied(err) {
      if (err.code === 1) {
        // User ne khud mana kiya: iska ehtiram, koi andazan location nahi bheji jati
        note('Location ki ijazat nahi di gayi. Browser ke location icon se <b>Allow</b> karein. ' + RETRY, false, true);
        bindRetry();
      } else {
        viaNetwork(err.code === 3 ? 'GPS mein der lag rahi hai.' : 'GPS location nahi mili.');
      }
    }

    navigator.geolocation.getCurrentPosition(ok, function (err) {
      if (err.code === 1) { denied(err); return; }
      // Pehli koshish (high accuracy) fail: phone ke network/Wi-Fi se halki koshish
      navigator.geolocation.getCurrentPosition(ok, denied, {enableHighAccuracy: false, timeout: 15000, maximumAge: 60000});
    }, {enableHighAccuracy: true, timeout: 12000, maximumAge: 0});
  }

  window.addEventListener('load', saveLocation);
})();
</script>
