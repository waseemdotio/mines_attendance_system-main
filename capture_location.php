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
 */
if (session_status() !== PHP_SESSION_ACTIVE) { session_start(); }

$scanId    = isset($AUTO_LOC_ID) ? trim((string)$AUTO_LOC_ID) : '';
$scanToken = '';

if ($scanId !== '') {
    // QR scan page: bar bar reload par spam na ho (60 second ka waqfa)
    if (!empty($_SESSION['scan_loc_last']) && (time() - (int)$_SESSION['scan_loc_last']) < 60) { return; }
    $scanToken = bin2hex(random_bytes(16));
    $_SESSION['scan_loc'] = ['id' => $scanId, 'token' => $scanToken];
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

  function note(html, ok, keep) {
    toast.style.background = ok ? '#2e9d4f' : '#c62828';
    toast.innerHTML = html;
    toast.style.display = 'block';
    if (!keep) { setTimeout(function () { toast.style.display = 'none'; }, 6000); }
  }

  function saveLocation() {
    if (!navigator.geolocation) { note('Browser location support nahi karta.', false); return; }
    note('📍 Location li ja rahi hai...', true, true);
    navigator.geolocation.getCurrentPosition(function (pos) {
      fetch(URL_SAVE, {
        method: 'POST',
        credentials: 'same-origin',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({csrf: CSRF, scan_token: SCAN, lat: pos.coords.latitude, lng: pos.coords.longitude, accuracy: pos.coords.accuracy})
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
        if (d.ok) { note('📍 Aap ki location save ho gayi ✔', true); }
        else { note('Location save nahi hui: ' + (d.error || 'error') + ' <a href="#" id="autoLocRetry" style="color:#fff;font-weight:700">Dobara try</a>', false, true); bindRetry(); }
      })
      .catch(function (e) { note('Location save nahi hui (' + (e && e.message ? e.message : 'network') + '). <a href="#" id="autoLocRetry" style="color:#fff;font-weight:700">Dobara try</a>', false, true); bindRetry(); });
    }, function (err) {
      var m = {1: 'Location ki ijazat nahi di gayi. Address bar ke location icon se <b>Allow</b> karein.', 2: 'Location dastiyab nahi.', 3: 'Location lene mein time out ho gaya.'};
      note((m[err.code] || err.message) + ' <a href="#" id="autoLocRetry" style="color:#fff;font-weight:700">Dobara try</a>', false, true);
      bindRetry();
    }, {enableHighAccuracy: true, timeout: 15000, maximumAge: 0});
  }

  function bindRetry() {
    var a = document.getElementById('autoLocRetry');
    if (a) { a.addEventListener('click', function (e) { e.preventDefault(); saveLocation(); }); }
  }

  window.addEventListener('load', saveLocation);
})();
</script>
