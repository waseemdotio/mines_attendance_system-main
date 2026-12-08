<?php
/**
 * capture_location.php
 * Page khulte hi user ki location khud le kar office_distance.php?action=save ke zariye
 * `user_locations` table mein save kar deta hai.
 *
 * 1) Dashboards (login user): login ke baad ek dafa.
 *      <?php include __DIR__ . '/capture_location.php'; ?>
 * 2) employee_status.php (QR scan page, bina login): har dafa page khulne par (30 second ke andar dobara nahi),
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

// ---- HTTPS relay: sirf tab kaam aata hai jab page HTTP par khula ho (jaise http://192.168.x.x) ----
// Phone ka browser HTTP page ko GPS nahi deta. Is liye loc_relay.html kisi bhi HTTPS jagah (GitHub Pages, Railway,
// koi hosting) par rakh kar uska poora address yahan likhein, jaise 'https://aap-ka-domain/loc_relay.html'.
// Khali chhorein to relay istemal nahi hota.
$locRelayUrl = 'https://CHANGE-ME.example.com/loc_relay.html';   // <-- yahan apni HTTPS jagah ka address likhein
if (isset($LOC_RELAY_URL)) { $locRelayUrl = trim((string)$LOC_RELAY_URL); }   // (chahein to page se bhi de sakte hain)
if ($locRelayUrl === '' || stripos($locRelayUrl, 'CHANGE-ME') !== false) { $locRelayUrl = ''; }   // abhi set nahi to relay band

// ---- Localhost / LAN (XAMPP) ke liye: HTTP par khulne wale phone ko khud HTTPS wale address par bhej do ----
// XAMPP mein HTTPS chalane ke baad (https://192.168.x.x/... khulta ho) isay true kar dein.
// Jab tak HTTPS na chal raha ho, isay false hi rakhein, warna phone ko khula page nahi milega.
$locAutoHttps = false;

if ($scanId !== '' || $scanLabel !== '') {
    // QR scan page: bar bar reload par spam na ho (30 second ka waqfa). Is dauran user ko saaf message dikhta hai.
    if (!empty($_SESSION['scan_loc_last']) && (time() - (int)$_SESSION['scan_loc_last']) < 30) {
        ?>
<div id="autoLocToast" style="position:fixed;right:18px;bottom:18px;z-index:9999;max-width:340px;padding:12px 16px;border-radius:12px;font:14px/1.5 system-ui,Arial,sans-serif;color:#fff;background:#2e9d4f;box-shadow:0 10px 28px rgba(0,0,0,.4)">📍 Aap ki location abhi save ho chuki hai ✔</div>
<script>setTimeout(function () { var t = document.getElementById('autoLocToast'); if (t) t.style.display = 'none'; }, 5000);</script>
        <?php
        return;
    }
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
  var RELAY = <?= json_encode($locRelayUrl) ?>;
  var AUTO_HTTPS = <?= $locAutoHttps ? 'true' : 'false' ?>;
  var toast = document.getElementById('autoLocToast');
  var RETRY = '<a href="#" id="autoLocRetry" style="color:#fff;font-weight:700;text-decoration:underline">Dobara try</a>';

  var GOOD_M      = 25;      // itni accuracy (meter) mil jaye to foran save
  var ENOUGH_M    = 100;     // 8 second baad itni accuracy ho to bhi save
  var SOFT_WAIT   = 8000;
  var MAX_WAIT    = 25000;   // zyada se zyada itna intezar, phir sab se behtareen reading

  var busy = false, needRetry = false;

  function note(html, ok, keep) {
    toast.style.background = ok ? '#2e9d4f' : '#c62828';
    toast.innerHTML = html;
    toast.style.display = 'block';
    if (!keep) { setTimeout(function () { toast.style.display = 'none'; }, 6000); }
  }
  function bindRetry() {
    var a = document.getElementById('autoLocRetry');
    if (a) { a.addEventListener('click', function (e) { e.preventDefault(); try { sessionStorage.removeItem('locRelayAt'); } catch (x) {} saveLocation(); }); }
  }
  function fail(html) { needRetry = true; busy = false; note(html + ' ' + RETRY, false, true); bindRetry(); }

  /* ---- 1) Asal GPS fix: jab tak accuracy achi na ho intezar, phir sab se behtareen reading ---- */
  // Intezar ki ghari tab shuru hoti hai jab browser ki ijazat mil chuki ho (user prompt par soch raha ho to jaldi nahi)
  function getBestFix() {
    return new Promise(function (resolve, reject) {
      var best = null, done = false, wid = null, started = false, lastErr = null;
      var tMax = null, tSoft = null, tAbs = null;

      function finish(err) {
        if (done) return;
        done = true;
        if (wid !== null) navigator.geolocation.clearWatch(wid);
        clearTimeout(tMax); clearTimeout(tSoft); clearTimeout(tAbs);
        if (best) resolve(best); else reject(err || lastErr || {code: 3});
      }

      function startTimers() {
        if (started || done) return;
        started = true;
        tSoft = setTimeout(function () { if (best && best.coords.accuracy <= ENOUGH_M) finish(); }, SOFT_WAIT);
        tMax  = setTimeout(function () { finish({code: 3}); }, MAX_WAIT);
      }

      // user ne prompt ka jawab hi nahi diya (2 minute)
      tAbs = setTimeout(function () { finish({code: started ? 3 : 1}); }, 120000);

      if (navigator.permissions && navigator.permissions.query) {
        navigator.permissions.query({name: 'geolocation'}).then(function (st) {
          if (st.state === 'granted') startTimers();
          st.onchange = function () { if (st.state === 'granted') startTimers(); };
        }).catch(function () {});
      }

      wid = navigator.geolocation.watchPosition(function (pos) {
        startTimers();
        if (!best || pos.coords.accuracy < best.coords.accuracy) best = pos;
        note('📍 Exact location li ja rahi hai... (±' + Math.round(best.coords.accuracy) + ' m)', true, true);
        if (best.coords.accuracy <= GOOD_M) finish();
      }, function (err) {
        lastErr = err;
        if (err.code === 1) { finish(err); }   // ijazat nahi di
        else { startTimers(); }                // code 2/3: intezar jari, waqt poora hone par faisla
      }, {enableHighAccuracy: true, maximumAge: 0, timeout: 30000});
    });
  }

  /* ---- 2) Address: phone ke apne internet se (server na nikal sake to bhi address mile) ---- */
  function getJson(url, ms) {
    var ctrl = new AbortController();
    var t = setTimeout(function () { ctrl.abort(); }, ms);
    return fetch(url, {signal: ctrl.signal, headers: {'Accept': 'application/json'}})
      .then(function (r) { clearTimeout(t); if (!r.ok) throw new Error('http'); return r.json(); });
  }
  function reverse(lat, lng) {
    return getJson('https://nominatim.openstreetmap.org/reverse?format=jsonv2&zoom=18&addressdetails=1&lat=' + lat + '&lon=' + lng, 7000)
      .then(function (d) { return d && d.display_name ? d.display_name : null; })
      .catch(function () { return null; })
      .then(function (a) {
        if (a) return a;
        return getJson('https://api.bigdatacloud.net/data/reverse-geocode-client?localityLanguage=en&latitude=' + lat + '&longitude=' + lng, 7000)
          .then(function (d) {
            var parts = [];
            ['locality', 'city', 'principalSubdivision', 'countryName'].forEach(function (k) {
              var v = d && d[k] ? String(d[k]).trim() : '';
              if (v && parts.indexOf(v) < 0) parts.push(v);
            });
            return parts.length ? parts.join(', ') : null;
          })
          .catch(function () { return null; });
      });
  }

  /* ---- 3) Server ko bhejna ---- */
  function post(payload) {
    payload.csrf = CSRF; payload.scan_token = SCAN;
    return fetch(URL_SAVE, {
      method: 'POST', credentials: 'same-origin',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify(payload)
    }).then(function (r) {
      return r.text().then(function (t) {
        try { return JSON.parse(t); }
        catch (e) {
          console.error('Location save: JSON nahi mila', r.status, URL_SAVE, t.slice(0, 300));
          throw new Error('HTTP ' + r.status + (r.status === 404 ? ' - office_distance.php file nahi mili' : ''));
        }
      });
    });
  }

  // Page HTTP par khula hai: browser GPS nahi deta. Ek tap mein HTTPS wale address par jane ka button.
  function insecureHelp() {
    toast.style.background = '#c62828';
    toast.innerHTML = '';
    var t = document.createElement('div');
    t.innerHTML = 'Exact location ke liye page <b>HTTPS</b> par hona chahiye.';
    toast.appendChild(t);
    if (location.protocol === 'http:') {
      var a = document.createElement('a');
      a.href = 'https://' + location.hostname + location.pathname + location.search;
      a.textContent = '🔒 Secure (HTTPS) page kholein';
      a.style.cssText = 'display:inline-block;margin-top:8px;padding:6px 12px;border-radius:8px;background:#fff;color:#c62828;font-weight:700;text-decoration:none';
      toast.appendChild(a);
      var n = document.createElement('div');
      n.style.cssText = 'font-size:12px;opacity:.92;margin-top:6px';
      n.textContent = "Pehli dafa browser warning de to 'Advanced' -> 'Proceed' dabayein.";
      toast.appendChild(n);
    }
    toast.style.display = 'block';
  }

  /* ---- HTTPS relay: HTTP page se secure page par ja kar GPS lena, phir wapas aa kar save karna ---- */
  function canRelay() {
    try { return Date.now() - (+sessionStorage.getItem('locRelayAt') || 0) > 20000; } catch (e) { return false; }
  }
  function goRelay() {
    try { sessionStorage.setItem('locRelayAt', String(Date.now())); } catch (e) {}
    note('📍 Secure page se location li ja rahi hai...', true, true);
    var back = location.href.split('#')[0];
    location.replace(RELAY + (RELAY.indexOf('?') < 0 ? '?' : '&') + 'return=' + encodeURIComponent(back));
  }
  function readRelayResult() {
    var h = location.hash || '';
    var clean = function () { try { history.replaceState(null, '', location.pathname + location.search); } catch (e) {} };
    if (h.indexOf('#__loc=') === 0) {
      try { var d = JSON.parse(decodeURIComponent(h.slice(7))); clean(); if (d && isFinite(d.lat) && isFinite(d.lng)) return {ok: d}; } catch (e) {}
      clean(); return {err: 3};
    }
    if (h.indexOf('#__locerr=') === 0) { var c = parseInt(h.slice(10), 10) || 3; clean(); return {err: c}; }
    return null;
  }

  function send(lat, lng, acc, address) {
    return post({lat: lat, lng: lng, accuracy: acc, address: address || ''}).then(function (d) {
      busy = false;
      if (d.ok) { note('📍 Aap ki exact location save ho gayi ✔' + (acc ? ' (±' + Math.round(acc) + ' m)' : ''), true); }
      else { fail('Location save nahi hui: ' + (d.error || 'error') + '.'); }
    });
  }

  function explain(err) {
    if (err && err.code === 1) {
      fail('Location ki ijazat dein: address bar ke taale / location icon par tap karke <b>Location → Allow</b> karein.');
    } else if (err && err.code === 2) {
      fail('Phone ki <b>Location (GPS) On</b> karein.');
    } else if (err && err.code === 3) {
      fail('GPS signal nahi mila. Khuli jagah par jayen.');
    } else {
      fail('Location save nahi hui (' + (err && err.message ? err.message : 'network') + ').');
    }
  }

  function saveLocation() {
    if (busy) return;
    busy = true; needRetry = false;

    // 1) HTTPS relay se wapas aaye hue nateeje
    var back = readRelayResult();
    if (back) {
      if (back.ok) {
        note('📍 Location save ho rahi hai...', true, true);
        send(+back.ok.lat, +back.ok.lng, +back.ok.acc || 0, String(back.ok.address || '')).catch(explain);
      } else { explain({code: back.err}); }
      return;
    }

    // 2) Page HTTP par hai: browser yahan GPS nahi deta
    if (!window.isSecureContext || !navigator.geolocation) {
      // 2a) Isi server ka HTTPS address (XAMPP SSL): khud wahan chale jao (20 second mein ek hi dafa, loop se bachne ke liye)
      if (AUTO_HTTPS && location.protocol === 'http:') {
        var okHttps = false;
        try { okHttps = Date.now() - (+sessionStorage.getItem('locHttpsAt') || 0) > 20000; sessionStorage.setItem('locHttpsAt', String(Date.now())); } catch (e) {}
        if (okHttps) {
          note('🔒 Secure page par ja rahe hain...', true, true);
          location.replace('https://' + location.hostname + location.pathname + location.search);
          return;
        }
      }
      // 2b) Ya alag HTTPS relay page (agar set ho)
      if (RELAY && location.protocol === 'http:' && canRelay()) { goRelay(); return; }
      busy = false; needRetry = false;
      insecureHelp();
      return;
    }

    note('📍 Location li ja rahi hai... Browser poochay to <b>Allow</b> dabayein.', true, true);

    getBestFix().then(function (pos) {
      var lat = pos.coords.latitude, lng = pos.coords.longitude, acc = pos.coords.accuracy;
      note('📍 Address nikala ja raha hai...', true, true);
      return reverse(lat, lng).then(function (address) { return send(lat, lng, acc, address); });
    }).catch(explain);
  }

  // Phone ki Location On kar ke wapas page par aayen to khud dobara koshish
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden && needRetry && !busy) saveLocation();
  });
  window.addEventListener('load', saveLocation);
})();
</script>
