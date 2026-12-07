<?php
/**
 * auto_location.php
 * Dashboard khulte hi (login ke baad ek dafa) user ki location khud le kar
 * location_distance.php?action=save ke zariye `user_locations` table mein save kar deta hai.
 * Dashboard mein </body> se pehle ye line lagayen:
 *     <?php include __DIR__ . '/auto_location.php'; ?>
 */
if (session_status() !== PHP_SESSION_ACTIVE) { session_start(); }

// Sirf login user ke liye, aur sirf tab jab is login mein abhi tak location save na hui ho
if (empty($_SESSION['device_user_id']) || !empty($_SESSION['loc_saved'])) { return; }

if (empty($_SESSION['csrf'])) { $_SESSION['csrf'] = bin2hex(random_bytes(16)); }
?>
<div id="autoLocToast" style="display:none;position:fixed;right:18px;bottom:18px;z-index:9999;max-width:340px;padding:12px 16px;border-radius:12px;font:14px/1.5 system-ui,Arial,sans-serif;color:#fff;box-shadow:0 10px 28px rgba(0,0,0,.4)"></div>
<script>
(function () {
  var CSRF  = <?= json_encode($_SESSION['csrf']) ?>;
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
      fetch('location_distance.php?action=save', {
        method: 'POST',
        credentials: 'same-origin',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({csrf: CSRF, lat: pos.coords.latitude, lng: pos.coords.longitude, accuracy: pos.coords.accuracy})
      })
      .then(function (r) { return r.json(); })
      .then(function (d) {
        if (d.ok) { note('📍 Aap ki location save ho gayi ✔', true); }
        else { note('Location save nahi hui: ' + (d.error || 'error') + ' <a href="#" id="autoLocRetry" style="color:#fff;font-weight:700">Dobara try</a>', false, true); bindRetry(); }
      })
      .catch(function () { note('Location save nahi hui. <a href="#" id="autoLocRetry" style="color:#fff;font-weight:700">Dobara try</a>', false, true); bindRetry(); });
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
