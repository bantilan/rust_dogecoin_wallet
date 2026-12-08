/* Dogecoin PQ Wallet frontend (vanilla JS, no dependencies).
 * Session cookie is HttpOnly; the CSRF token lives only in this module's
 * memory and is sent as X-CSRF-Token on mutating calls. */
(function () {
"use strict";

var S = { csrf: null, wallet: null, network: "testnet", pqKeys: [], bench: null, status: null };

function esc(s) {
  return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
    return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
  });
}

function $(id) { return document.getElementById(id); }

// Sub-path deployments (nginx strip_prefix): the server injects
// <base href="/dogecoin/"> into index.html; API calls resolve against it.
// Without a base tag this is "" (root serving).
var BASE = (function () {
  var b = document.querySelector("base");
  var href = b ? b.getAttribute("href") : "/";
  return href.endsWith("/") ? href.slice(0, -1) : href;
})();

async function api(method, path, body) {
  var headers = {};
  if (body !== undefined) headers["Content-Type"] = "application/json";
  if (S.csrf && method !== "GET") headers["X-CSRF-Token"] = S.csrf;
  var res = await fetch(BASE + path, {
    method: method,
    headers: headers,
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  var text = await res.text();
  var data;
  try { data = JSON.parse(text); } catch (e) { data = { error: text }; }
  if (!res.ok) throw new Error((data && data.error) || ("HTTP " + res.status));
  return data;
}

function setMsg(id, html, cls) {
  var el = $(id);
  el.className = "msg" + (cls ? " " + cls : "");
  el.innerHTML = html;
}

function koinuToDoge(k) {
  if (k == null || isNaN(Number(k))) return "";
  return (Number(k) / 100000000).toFixed(8) + " DOGE";
}

// --- nav -----------------------------------------------------------------
document.querySelectorAll("#nav button").forEach(function (b) {
  b.addEventListener("click", function () {
    document.querySelectorAll("#nav button").forEach(function (x) { x.classList.remove("active"); });
    b.classList.add("active");
    document.querySelectorAll(".page").forEach(function (p) { p.classList.remove("active"); });
    $("page-" + b.dataset.page).classList.add("active");
    if (b.dataset.page === "send") refreshFeeHint(true);
    if (b.dataset.page === "sweep") loadSweepAddrs();
    if (b.dataset.page === "receive") loadReceive();
    if (b.dataset.page === "pqkeys") loadPqKeys();
    if (b.dataset.page === "pairs") loadPqPending();
    if (b.dataset.page === "explorer") loadTxList();
    if (b.dataset.page === "settings") loadSettings();
    if (b.dataset.page === "dashboard") loadDashboard();
  });
});

// --- boot ----------------------------------------------------------------
async function boot() {
  try {
    S.status = await api("GET", "/api/status");
    $("honesty").textContent = S.status.honesty || "";
    $("version").textContent = S.status.version ? ("v" + S.status.version) : "";
    S.network = S.status.network || "testnet";
    var badge = $("netbadge");
    badge.textContent = S.network;
    badge.classList.toggle("mainnet", S.network === "mainnet");
    $("bc-net").textContent = S.network;
    $("sweep-bc-net").textContent = S.network;
    $("pair-bc-net").textContent = S.network;
    // Recipient hint follows the active network (validation is server-side).
    $("send-to").placeholder = S.network === "mainnet" ? "mainnet address (D…)" :
      S.network === "regtest" ? "regtest address" : "testnet address (m/n…)";
    // Hardened servers disable the settings surface; the API 403s regardless.
    if (S.status.settings_disabled) {
      var sbtn = document.querySelector("button[data-page='settings']");
      if (sbtn) sbtn.style.display = "none";
      $("page-settings").innerHTML =
        "<h2>Settings</h2><p class='bad'>Disabled by server policy (disable_settings).</p>";
    }
  } catch (e) {
    $("honesty").textContent = "Cannot reach the wallet server: " + e.message;
    return;
  }
  try {
    var st = await api("GET", "/api/auth/status");
    if (st.logged_in) {
      S.wallet = st.wallet;
      S.csrf = st.csrf_token || null;
    }
  } catch (e) { /* logged out */ }
  renderAuth();
  await refreshWalletList();
  loadDashboard();
  loadAlgos();
  if (S.wallet) { refreshPqSelects(); loadUtxos(); }
}

function renderAuth() {
  var box = $("authbox");
  if (S.wallet) {
    box.innerHTML = "wallet <b>" + esc(S.wallet) + "</b> <button id='logout-btn'>Log out</button>";
    $("logout-btn").addEventListener("click", async function () {
      try { await api("POST", "/api/auth/logout"); } catch (e) {}
      S.wallet = null; S.csrf = null; S.pqKeys = [];
      renderAuth();
      $("loginform").style.display = "";
      loadDashboard();
    });
    $("loginform").style.display = "none";
  } else {
    box.textContent = "not logged in";
    $("loginform").style.display = "";
  }
}

function loginWalletName() {
  return $("login-wallet-text").style.display === "none" ?
    $("login-wallet").value : $("login-wallet-text").value.trim();
}

function setLoginWalletName(name) {
  $("login-wallet").value = name;
  $("login-wallet-text").value = name;
}

async function refreshWalletList() {
  try {
    var d = await api("GET", "/api/wallet/list");
    var sel = $("login-wallet");
    sel.innerHTML = "";
    (d.wallets || []).forEach(function (w) {
      var o = document.createElement("option");
      o.value = w; o.textContent = w;
      sel.appendChild(o);
    });
    sel.style.display = "";
    $("login-wallet-text").style.display = "none";
  } catch (e) {
    // Locked-down servers hide the wallet list: type the name instead.
    // (A down server looks the same here; boot already reported that.)
    $("login-wallet").style.display = "none";
    $("login-wallet-text").style.display = "";
  }
}

$("login-btn").addEventListener("click", async function () {
  setMsg("login-msg", "Logging in…");
  try {
    var d = await api("POST", "/api/auth/login", {
      wallet: loginWalletName(),
      password: $("login-password").value,
    });
    $("login-password").value = "";
    S.wallet = d.wallet;
    S.csrf = d.csrf_token;
    renderAuth();
    setMsg("login-msg", "Logged in as " + esc(d.wallet) + ".", "ok");
    loadDashboard();
    refreshPqSelects();
    loadUtxos();
  } catch (e) {
    setMsg("login-msg", "Login failed: " + esc(e.message), "bad");
  }
});

$("create-btn").addEventListener("click", async function () {
  setMsg("login-msg", "Creating…");
  try {
    var d = await api("POST", "/api/wallet/create", {
      name: $("create-name").value.trim(),
      password: $("create-password").value,
      derivation: $("create-derivation").value,
    });
    $("create-password").value = "";
    setMsg("login-msg", "Created wallet '" + esc(d.name) + "' (" + esc(d.derivation) + "), address0 " + esc(d.address0) + ". Now log in.", "ok");
    await refreshWalletList();
    setLoginWalletName(d.name);
  } catch (e) {
    setMsg("login-msg", "Create failed: " + esc(e.message), "bad");
  }
});

// --- dashboard -------------------------------------------------------------
async function loadDashboard() {
  var cards = $("dashcards");
  if (!S.wallet) {
    cards.innerHTML = "<div class='card'><p class='hint'>Log in to see balances and chain state.</p></div>";
    return;
  }
  try {
    var d = await api("GET", "/api/dashboard");
    var recent = (d.recent_txs || []).map(function (t) {
      return "<div><span class='mono'>" + esc(t.txid.slice(0, 16)) + "…</span> " + esc(t.mode) +
        " (" + esc(t.confirmations) + " conf)</div>";
    }).join("") || "<span class='hint'>none yet</span>";
    cards.innerHTML =
      "<div class='card'><h3>Network</h3><div class='kv'><dt>network</dt><dd>" + esc(d.network) +
      "</dd><dt>backend</dt><dd>" + esc(d.backend) + "</dd><dt>height</dt><dd>" +
      esc(d.height == null ? "—" : d.height) + "</dd></div><p class='hint'>" + esc(d.height_note || "") + "</p></div>" +
      "<div class='card'><h3>Funds (tracked)</h3><div class='kv'><dt>balance</dt><dd>" +
      esc(d.balance_koinu) + " koinu (" + esc(koinuToDoge(d.balance_koinu)) + ")</dd><dt>utxos</dt><dd>" +
      esc(d.utxo_count) + "</dd><dt>txs</dt><dd>" + esc(d.tx_count) + "</dd></div></div>" +
      "<div class='card'><h3>Recent txs</h3>" + recent + "</div>";
    $("dash-updated").textContent = "Updated " + new Date().toLocaleTimeString();
    loadExposure();
  } catch (e) {
    cards.innerHTML = "<div class='card bad'>Dashboard failed: " + esc(e.message) + "</div>";
  }
}

$("dash-refresh").addEventListener("click", loadDashboard);

async function loadExposure() {
  try {
    var x = await api("GET", "/api/exposure/summary");
    $("exposure-view").innerHTML = "<div class='kv'>" +
      "<dt>total</dt><dd>" + esc(x.total_balance_koinu) + " koinu</dd>" +
      "<dt><span class='ok'>hidden</span></dt><dd>" + esc(x.hidden_balance_koinu) + " koinu (" + esc(x.hidden_addresses) + " addrs)</dd>" +
      "<dt><span class='bad'>exposed</span></dt><dd>" + esc(x.exposed_balance_koinu) + " koinu (" + esc(x.exposed_pct) + "% of balance, " + esc(x.exposed_addresses) + " addrs)</dd>" +
      "<dt><span class='gray'>unknown</span></dt><dd>" + esc(x.unknown_balance_koinu) + " koinu (" + esc(x.unknown_addresses) + " addrs)</dd>" +
      "<dt>fresh / change</dt><dd>" + esc(x.fresh_addresses) + " / " + esc(x.change_addresses) + "</dd>" +
      "<dt>PQ-verified pairs</dt><dd>" + esc(x.pq_verified_pairs) + "</dd></div>" +
      "<p class='hint'>" + esc(x.note) + "</p>";
  } catch (e) {
    $("exposure-view").innerHTML = "<span class='bad'>" + esc(e.message) + "</span>";
  }
}

$("dash-syncall").addEventListener("click", async function () {
  setMsg("dash-msg", "Syncing receive addresses via Electrum…");
  try {
    var d = await api("POST", "/api/utxo/sync-all", {});
    setMsg("dash-msg", "Checked " + esc(d.checked) + " address(es): " +
      esc(d.funded_addresses) + " funded, " + esc(d.synced_utxos) + " UTXO(s), total " +
      esc(d.tracked_total_koinu) + " koinu" +
      (d.stopped_early_gap_limit ? " (stopped at gap limit)" : "") + ".", "ok");
    loadDashboard();
    loadUtxos();
  } catch (e) {
    setMsg("dash-msg", "Sync-all failed: " + esc(e.message), "bad");
  }
});

// Auto-refresh the dashboard every 30s while logged in and visible.
setInterval(function () {
  if (S.wallet && $("page-dashboard").classList.contains("active")) loadDashboard();
}, 30000);

async function loadAlgos() {
  try {
    var d = await api("GET", "/api/algos");
    var rows = (d.algorithms || []).map(function (a) {
      return "<tr><td>" + esc(a.name) + "</td><td class='mono'>" + esc(a.backend) + "</td><td>" +
        (a.available ? "<span class='ok'>yes</span>" : "<span class='bad'>no</span>") + "</td><td>" +
        esc(a.pk_len) + " / " + esc(a.sk_len) + " / " +
        (a.sig_exact == null ? "≤" + esc(a.sig_max) : esc(a.sig_exact)) + "</td><td class='mono'>" +
        esc(a.commit_tag || "—") + "</td><td>" + esc(a.parts == null ? "—" : a.parts) +
        "</td></tr>";
    }).join("");
    $("algos-table").innerHTML = "<table><tr><th>algo</th><th>backend</th><th>available</th>" +
      "<th>pk / sk / sig bytes</th><th>commit tag</th><th>parts</th></tr>" + rows + "</table>";
  } catch (e) {
    $("algos-table").innerHTML = "<span class='bad'>" + esc(e.message) + "</span>";
  }
}

// --- send ------------------------------------------------------------------
function sendMode() {
  var algo = $("send-algo").value;
  if (algo === "standard") return "standard";
  return algo + "-" + $("send-shape").value;
}

$("send-amount").addEventListener("input", function () {
  $("send-amount-doge").textContent = "= " + koinuToDoge($("send-amount").value);
});

// Fee auto-estimate: whenever the algorithm or shape changes, fetch the
// live recommendation and fill the fee box — until the user types their
// own fee, which is then respected until the next choice change.
S.feeManual = false;

async function refreshFeeHint(autofill) {
  try {
    var e = await api("POST", "/api/estimate", { mode: sendMode() });
    S.recFee = e.tx_c_fee_floor_koinu;
    if (autofill && !S.feeManual) $("send-fee").value = e.tx_c_fee_floor_koinu;
    var typed = Number($("send-fee").value);
    var base = (S.feeManual && isFinite(typed) && typed > 0) ? typed : e.tx_c_fee_floor_koinu;
    var t = "TX_C fee " + base + " koinu" + (S.feeManual ? " (yours)" : " (auto)");
    if (e.tx_r_fee_max_koinu > 0) {
      var lo = base + e.tx_r_fee_min_koinu;
      var hi = base + e.tx_r_fee_max_koinu;
      t += "; reveal adds TX_R ≈ " + e.tx_r_fee_min_koinu + "–" +
        e.tx_r_fee_max_koinu + " koinu + carriers " + e.carrier_total_min_koinu +
        "–" + e.carrier_total_max_koinu + " koinu (refundable)" +
        "; est. total ≈ " + lo + "–" + hi + " koinu";
    }
    $("send-fee-hint").textContent = t;
  } catch (err) { /* server unreachable; leave hint blank */ }
}

$("send-fee-rec").addEventListener("click", async function () {
  S.feeManual = false;
  refreshFeeHint(true);
});

$("send-fee").addEventListener("input", function () { S.feeManual = true; });
$("send-fee").addEventListener("change", function () { refreshFeeHint(false); });

["send-algo", "send-shape"].forEach(function (id) {
  $(id).addEventListener("change", function () {
    S.feeManual = false;
    refreshFeeHint(true);
  });
});

async function refreshPqSelects() {
  if (!S.wallet) return;
  try {
    var d = await api("GET", "/api/pq/keys");
    S.pqKeys = d.keys || [];
  } catch (e) { S.pqKeys = []; }
  ["send-pqkey", "recv-pqkey"].forEach(function (id) {
    var sel = $(id);
    if (!sel) return;
    var cur = sel.value;
    sel.innerHTML = "";
    S.pqKeys.forEach(function (k) {
      var o = document.createElement("option");
      o.value = k.id;
      o.textContent = k.id + " (" + k.algorithm + ", fp " + k.fingerprint.slice(0, 12) + "…)";
      sel.appendChild(o);
    });
    if (cur) sel.value = cur;
  });
}

$("send-genkey").addEventListener("click", async function () {
  var algo = $("send-algo").value;
  if (algo === "standard") { setMsg("send-preview", "Standard mode needs no PQ key.", ""); return; }
  try {
    var k = await api("POST", "/api/pq/keygen", { algorithm: algo });
    await refreshPqSelects();
    $("send-pqkey").value = k.id;
    setMsg("send-preview", "Generated " + esc(k.id) + " (" + esc(k.algorithm) +
      ", pk " + esc(k.pk_len) + "B). Secret stays server-side.", "ok");
  } catch (e) {
    setMsg("send-preview", "Keygen failed: " + esc(e.message), "bad");
  }
});

function collectSend() {
  return {
    to: $("send-to").value.trim(),
    amount_koinu: Number($("send-amount").value),
    fee_koinu: $("send-fee").value.trim() === "" ? null : Number($("send-fee").value),
    change: $("send-change").value.trim() === "" ? null : $("send-change").value.trim(),
    mode: sendMode(),
    pq_key_id: $("send-pqkey").value || null,
  };
}

$("send-preview-btn").addEventListener("click", async function () {
  setMsg("send-preview", "Estimating…");
  try {
    var req = collectSend();
    var d = await api("POST", "/api/send/preview", req);
    var ins = d.selection.inputs.map(function (i) {
      return "<div class='mono'>" + esc(i.outpoint) + " = " + esc(i.value_koinu) + " koinu</div>";
    }).join("");
    var e = d.estimate;
    setMsg("send-preview",
      "<b>mode</b> " + esc(d.mode) + " (available: " + esc(d.available) + ")<br>" +
      "<b>inputs</b> total " + esc(d.selection.total_koinu) + " koinu<br>" + ins +
      "<b>to</b> " + esc(d.to) + " = " + esc(d.amount_koinu) + " koinu<br>" +
      "<b>change</b> " + esc(d.change_koinu) + " koinu" +
      (d.change_address ? " → <span class='mono'>" + esc(d.change_address) + "</span>" +
        (d.change_auto ? " (fresh auto)" : " (manual)") : " (none)") +
      ", <b>fee</b> " + esc(d.fee_koinu) + " koinu" +
      (d.dust_to_fee_koinu ? " + dust " + esc(d.dust_to_fee_koinu) + " = " + esc(d.effective_fee_koinu) : "") + "<br>" +
      "<b>carrier reserve (max)</b> " + esc(d.carrier_reserve_max_koinu) + " koinu<br>" +
      "<b>parts</b> " + esc(e.parts_min) + "–" + esc(e.parts_max) +
      ", <b>TX_R fee est</b> " + esc(e.tx_r_fee_min_koinu) + "–" + esc(e.tx_r_fee_max_koinu) + " koinu<br>" +
      "<b>unsigned template id</b> <span class='mono'>" + esc(d.unsigned_template_id) + "</span> (NOT final)<br>" +
      "<b>warnings</b>: " + esc((d.warnings || []).join(" | ")), "");
  } catch (e) {
    setMsg("send-preview", "Preview failed: " + esc(e.message), "bad");
  }
});

$("send-build-btn").addEventListener("click", async function () {
  if (!$("send-confirm").checked) {
    setMsg("send-built", "Tick the confirmation checkbox first.", "bad");
    return;
  }
  setMsg("send-built", "Building & signing…");
  try {
    var req = collectSend();
    if (req.fee_koinu == null) delete req.fee_koinu;
    if (!req.change) delete req.change;
    if (req.mode === "standard") delete req.pq_key_id;
    var d = await api("POST", "/api/send/build", req);
    var html = "<b class='ok'>Built " + esc(d.mode) + " (NOT broadcast).</b><br>" +
      "<b>TX_C</b> <span class='mono'>" + esc(d.txc_txid) + "</span><br>" +
      "<span class='mono'>" + esc((d.txc_hex || "").slice(0, 120)) + "…</span>";
    if (d.reveal) {
      html += "<br><b>TX_R</b> <span class='mono'>" + esc(d.reveal.txr_txid) + "</span>" +
        " (fee " + esc(d.reveal.fee_koinu) + " koinu, " + esc(d.reveal.size_bytes) + " bytes)";
    }
    if (d.change_address) {
      html += "<br><b>change</b> <span class='mono'>" + esc(d.change_address) + "</span>" +
        (d.change_auto ? " (fresh auto, reserved)" : " (manual override)") +
        (d.reveal ? " — TX_R refunds return here" : "");
    }
    if (d.dust_to_fee_koinu) {
      html += "<br><b>dust</b> " + esc(d.dust_to_fee_koinu) + " koinu added to fee (effective " +
        esc(d.effective_fee_koinu) + ")";
    }
    if ((d.warnings || []).length) {
      html += "<br><b>warnings</b>: " + esc(d.warnings.join(" | "));
    }
    if (d.commitment_hex) {
      html += "<br><b>commitment</b> <span class='mono'>" + esc(d.commitment_hex) + "</span>" +
        " (" + esc(d.algorithm) + ", pk " + esc(d.pk_len) + "B, sig " + esc(d.sig_len) + "B, " +
        esc(d.parts) + " part(s), state " + esc(d.pair_state) + ")" +
        "<br><b>total fee</b> " + esc(d.total_fee_koinu) + " koinu (" + esc(koinuToDoge(d.total_fee_koinu)) + ")";
    }
    html += "<br><span class='hint'>" + esc(d.broadcast.hint) + "</span>";
    setMsg("send-built", html, "");
    $("bc-txid").value = d.txc_txid; // single-tx box; pairs go via PQ Pairs → Broadcast pair
    if ($("pair-txc")) $("pair-txc").value = d.txc_txid || "";
    loadDashboard();
  } catch (e) {
    setMsg("send-built", "Build failed: " + esc(e.message), "bad");
  }
});

$("bc-btn").addEventListener("click", async function () {
  if (!$("bc-confirm").checked) {
    setMsg("bc-msg", "Tick the broadcast confirmation first.", "bad");
    return;
  }
  setMsg("bc-msg", "Broadcasting…");
  try {
    var d = await api("POST", "/api/send/broadcast", { txid: $("bc-txid").value.trim(), confirm: true });
    var warns = (d.warnings || []).map(function (w) {
      return "<br><b class='bad'>Warning:</b> " + esc(w);
    }).join("");
    setMsg("bc-msg", "Broadcast accepted: <span class='mono'>" + esc(d.txid) + "</span> (" +
      esc(d.backend) + "). " + esc(d.note) + warns, "ok");
  } catch (e) {
    setMsg("bc-msg", "Broadcast refused/failed: " + esc(e.message), "bad");
  }
});

// --- pq pairs ---------------------------------------------------------------
function pairStateBadge(state) {
  var cls = (state === "pq_verified") ? "ok" :
    (state === "reveal_failed" || state === "commitment_mismatch" ||
     state === "pq_signature_invalid" || state === "carrier_spent_unexpectedly") ? "bad" : "";
  return "<span class='" + cls + "'>" + esc(state) + "</span>";
}

async function loadPqPending() {
  if (!S.wallet) {
    $("pairs-list").innerHTML = "<p class='hint'>Log in first.</p>";
    return;
  }
  setMsg("pairs-msg", "Loading…");
  try {
    var d = await api("GET", "/api/pq/pending");
    setMsg("pairs-msg", (d.count || 0) + " pending pair(s).");
    var rows = (d.pending || []).map(function (p) {
      return "<tr><td><a href='#' data-txc='" + esc(p.txc_txid) + "' class='pair-open mono'>" +
        esc(p.txc_txid.slice(0, 20)) + "…</a></td><td class='mono'>" +
        (p.txr_txid ? esc(p.txr_txid.slice(0, 20)) + "…" : "—") + "</td><td>" +
        esc(p.algorithm) + "</td><td>" + pairStateBadge(p.state) + "</td><td>" +
        esc(p.txc_confirmations) + " / " + esc(p.txr_confirmations) + "</td><td>" +
        esc(p.next_action) + "</td></tr>";
    }).join("");
    $("pairs-list").innerHTML = "<table><tr><th>TX_C</th><th>TX_R</th><th>algo</th>" +
      "<th>state</th><th>conf C/R</th><th>next action</th></tr>" + rows + "</table>";
    document.querySelectorAll(".pair-open").forEach(function (a) {
      a.addEventListener("click", function (ev) {
        ev.preventDefault();
        $("pair-txc").value = a.dataset.txc;
        $("pair-btn").click();
      });
    });
  } catch (e) {
    setMsg("pairs-msg", "Pending failed: " + esc(e.message), "bad");
  }
}

$("pairs-refresh").addEventListener("click", loadPqPending);

$("pair-btn").addEventListener("click", async function () {
  var txc = $("pair-txc").value.trim();
  if (!txc) { setMsg("pair-msg", "Enter a TX_C txid first.", "bad"); return; }
  setMsg("pair-msg", "Checking…");
  $("pair-detail").innerHTML = "";
  try {
    var q = "/api/pq/status?txc_txid=" + encodeURIComponent(txc) +
      "&refresh=" + ($("pair-refresh").checked ? "true" : "false") +
      "&external=" + ($("pair-external").checked ? "true" : "false");
    var d = await api("GET", q);
    setMsg("pair-msg", "");
    var doge = d.dogecoin_transaction || {};
    var pq = d.post_quantum || {};
    var local = pq.local || {};
    var fees = d.fees || {};
    var ext = d.external;
    var extHtml = "";
    if (ext && ext.available === true) {
      extHtml = "<div class='kv'><dt>external (Dogechain)</dt><dd>" + esc(ext.status) +
        " (commitment " + esc(ext.commitment_matched) + ", sig " + esc(ext.signature_verified) +
        ")" + ((ext.discrepancies || []).length ?
          "<br><b class='bad'>Discrepancies:</b> " + esc(ext.discrepancies.join(" | ")) : "") +
        "</dd></div>";
    } else if (ext && ext.available === false) {
      extHtml = "<div class='kv'><dt>external</dt><dd>unavailable: " + esc(ext.note) + "</dd></div>";
    }
    var step1 = (doge.txc_confirmations || 0) > 0 ? "Confirmed (" + esc(doge.txc_confirmations) + ")" : "Unconfirmed";
    var step2 = d.txr_txid ?
      ((doge.txr_confirmations || 0) > 0 ? "Confirmed (" + esc(doge.txr_confirmations) + ")" : "Unconfirmed") :
      "No TX_R stored";
    $("pair-detail").innerHTML = "<div class='card'><h3>" + pairStateBadge(d.state) + "</h3>" +
      "<div class='kv'><dt>mode</dt><dd>" + esc(d.mode) + "</dd>" +
      "<dt>algorithm</dt><dd>" + esc(d.algorithm) + "</dd>" +
      "<dt>TX_C</dt><dd><span class='mono'>" + esc(d.txc_txid) + "</span> " +
      "<a href='" + esc(d.txc_explorer) + "' target='_blank' rel='noreferrer'>explorer</a></dd>" +
      "<dt>TX_R</dt><dd>" + (d.txr_txid ? "<span class='mono'>" + esc(d.txr_txid) + "</span> " +
        "<a href='" + esc(d.txr_explorer) + "' target='_blank' rel='noreferrer'>explorer</a>" : "—") + "</dd>" +
      "<dt>Dogecoin TX_C</dt><dd>" + step1 + "</dd>" +
      "<dt>Step 1 — Commitment</dt><dd>" + step1 + "</dd>" +
      "<dt>Step 2 — Reveal</dt><dd>" + step2 + "</dd>" +
      "<dt>Commitment</dt><dd class='mono'>" + esc(pq.commitment_hex || "—") + "</dd>" +
      "<dt>Local PQ check</dt><dd>" + esc(local.local_status || "?") + " — " + esc(local.detail || "") + "</dd>" +
      "<dt>PQ sizes</dt><dd>pk " + esc(local.pk_len) + "B, sig " + esc(local.sig_len) + "B</dd>" +
      "<dt>Carriers</dt><dd>vouts " + esc(JSON.stringify(pq.carrier_vouts)) +
      " × " + esc(pq.carrier_each_koinu) + " koinu</dd>" +
      "<dt>Fees</dt><dd>TX_C " + esc(fees.txc_fee_koinu) + " + TX_R " + esc(fees.txr_fee_koinu) +
      " = " + esc(fees.total_fee_koinu) + " koinu (" + esc(koinuToDoge(fees.total_fee_koinu)) + ")</dd>" +
      "<dt>Attempts / error</dt><dd>" + esc(d.broadcast_attempts) +
      (d.last_error ? " — <span class='bad'>" + esc(d.last_error) + "</span>" : "") + "</dd></div>" +
      extHtml + "</div>";
  } catch (e) {
    setMsg("pair-msg", "Status failed: " + esc(e.message), "bad");
  }
});

function pairBroadcastCall(path) {
  var txc = $("pair-txc").value.trim();
  if (!txc) { setMsg("pair-bc-msg", "Enter the TX_C txid in Pair detail first.", "bad"); return; }
  if (!$("pair-bc-confirm").checked) {
    setMsg("pair-bc-msg", "Tick the confirmation checkbox first.", "bad");
    return;
  }
  setMsg("pair-bc-msg", "Broadcasting…");
  api("POST", path, { txc_txid: txc, confirm: true }).then(function (d) {
    var inner = d.broadcast || d;
    var warns = ((d.broadcast && d.broadcast.warnings) || d.warnings || []).map(function (w) {
      return "<br><b class='bad'>Warning:</b> " + esc(w);
    }).join("");
    setMsg("pair-bc-msg", (inner.ok === false ? "<b class='bad'>Partial/failed:</b> " + esc(inner.error) + "<br>" : "") +
      "state <b>" + esc(inner.state) + "</b><br>" +
      "TX_C " + esc(JSON.stringify(inner.txc || {})) + "<br>" +
      "TX_R " + esc(JSON.stringify(inner.txr || inner.txr_txid || null)) + warns,
      inner.ok === false ? "bad" : "ok");
    loadPqPending();
    loadDashboard();
  }).catch(function (e) {
    setMsg("pair-bc-msg", "Broadcast failed: " + esc(e.message), "bad");
  });
}

$("pair-bc-btn").addEventListener("click", function () { pairBroadcastCall("/api/send/broadcast-pair"); });
$("pair-retry-btn").addEventListener("click", function () { pairBroadcastCall("/api/pq/retry"); });

$("adopt-btn").addEventListener("click", async function () {
  var body = { txc_txid: $("adopt-txc").value.trim() };
  if ($("adopt-txr").value.trim()) body.txr_txid = $("adopt-txr").value.trim();
  if ($("adopt-spk").value.trim()) body.spk0_hex = $("adopt-spk").value.trim();
  if (!body.txc_txid) { setMsg("adopt-msg", "Enter a TX_C txid first.", "bad"); return; }
  setMsg("adopt-msg", "Adopting (offline)…");
  try {
    var d = await api("POST", "/api/pq/adopt", body);
    var warns = (d.warnings || []).map(function (w) {
      return "<br><span class='hint'>" + esc(w) + "</span>";
    }).join("");
    setMsg("adopt-msg", "Adopted as <b>" + esc(d.state) + "</b> (" + esc(d.algorithm) +
      ", pk " + esc(d.pk_len) + "B, sig " + esc(d.sig_len) + "B). Local: " +
      esc(d.local.local_status) + ".<br>Next: " + esc(d.next) + warns, "ok");
    $("pair-txc").value = d.txc_txid;
    loadPqPending();
  } catch (e) {
    setMsg("adopt-msg", "Adopt failed: " + esc(e.message), "bad");
  }
});

$("utxo-add-btn").addEventListener("click", async function () {
  setMsg("utxo-msg", "Adding…");
  try {
    await api("POST", "/api/utxo/add", {
      txid: $("utxo-txid").value.trim(),
      vout: Number($("utxo-vout").value),
      address: $("utxo-addr").value.trim(),
      value_koinu: Number($("utxo-value").value),
    });
    setMsg("utxo-msg", "UTXO tracked.", "ok");
    loadUtxos();
    loadDashboard();
  } catch (e) {
    setMsg("utxo-msg", "Add failed: " + esc(e.message), "bad");
  }
});

async function loadUtxos() {
  if (!S.wallet) return;
  try {
    var d = await api("GET", "/api/utxo/list");
    var rows = (d.utxos || []).map(function (u) {
      return "<tr><td class='mono'>" + esc(u.txid.slice(0, 16)) + "…:" + esc(u.vout) +
        "</td><td class='mono'>" + esc(u.address) + "</td><td>" + esc(u.value_koinu) +
        "</td><td><button data-txid='" + esc(u.txid) + "' data-vout='" + esc(u.vout) +
        "' class='utxo-rm'>remove</button></td></tr>";
    }).join("");
    $("utxo-list").innerHTML = "<table><tr><th>outpoint</th><th>address</th><th>koinu</th><th></th></tr>" +
      rows + "</table>";
    document.querySelectorAll(".utxo-rm").forEach(function (b) {
      b.addEventListener("click", async function () {
        try {
          await api("POST", "/api/utxo/remove", { txid: b.dataset.txid, vout: Number(b.dataset.vout) });
          loadUtxos();
          loadDashboard();
        } catch (e) {
          setMsg("utxo-msg", "Remove failed: " + esc(e.message), "bad");
        }
      });
    });
  } catch (e) {
    $("utxo-list").innerHTML = "<span class='bad'>" + esc(e.message) + "</span>";
  }
}

// --- receive ---------------------------------------------------------------
// QR payload format: "raw" (plain address, scans everywhere) or "uri"
// (dogecoin:… payment URI, needs a wallet app to handle it).
S.qrFormat = "raw";

function qrUrls(addr) {
  var url = BASE + "/api/qr?address=" + encodeURIComponent(addr) + "&format=" + S.qrFormat;
  var amt = $("qr-amount").value.trim();
  if (S.qrFormat === "uri" && amt !== "") url += "&amount=" + encodeURIComponent(amt);
  return { svg: url, png: url.replace("/api/qr?", "/api/qr.png?") };
}

function validQrAmount() {
  var amt = $("qr-amount").value.trim();
  if (S.qrFormat !== "uri" || amt === "") { setMsg("qr-msg", ""); return true; }
  if (/^\d+(\.\d{1,8})?$/.test(amt) && Number(amt) > 0) { setMsg("qr-msg", ""); return true; }
  setMsg("qr-msg", "Amount must look like 10 or 0.5 (up to 8 decimals).", "bad");
  return false;
}

// Size each QR to an exact multiple of its module count (read from the
// x-qr-modules header), so no fractional pixels blur the scan. Falls back
// to the CSS size when the header is missing.
async function fitQrImages() {
  var imgs = document.querySelectorAll("img.qr-img");
  for (var img of imgs) {
    try {
      var res = await fetch(img.src, { method: "HEAD" });
      var modules = parseInt(res.headers.get("x-qr-modules"), 10);
      if (modules > 0) {
        var k = Math.max(1, Math.floor(232 / modules));
        img.style.width = (modules * k) + "px";
        img.style.height = (modules * k) + "px";
      }
    } catch (e) { /* keep CSS fallback size */ }
  }
}

async function loadReceive() {
  await refreshPqSelects();
  if (!S.wallet) {
    $("recv-list").innerHTML = "<p class='hint'>Log in first.</p>";
    return;
  }
  try {
    var from = Number($("recv-from").value) || 0;
    var purpose = $("recv-purpose").value || "receive";
    var d = await api("GET", "/api/wallet/addresses?from=" + from + "&limit=5&purpose=" + purpose);
    if (!(d.addresses || []).length && purpose === "change") {
      $("recv-list").innerHTML = "<p class='hint'>No change addresses allocated yet — they appear here as sends reserve them.</p>";
      return;
    }
    $("recv-list").innerHTML = (d.addresses || []).map(function (a) {
      var urls = qrUrls(a.address);
      var expCls = a.exposure === "exposed" ? "bad" : (a.exposure === "hidden" ? "ok" : "gray");
      var created = a.created_at ? new Date(a.created_at * 1000).toLocaleString() : "pre-tracking";
      return "<div class='card recv-item'><img class='qr-img' src='" + urls.svg + "' alt='QR'>" +
        "<div><div class='kv'><dt>index</dt><dd>" + esc(a.index) + " (" + esc(a.purpose) + ")</dd>" +
        "<dt>address</dt><dd>" + esc(a.address) + "</dd>" +
        "<dt>pubkey</dt><dd>" + esc(a.pubkey_compressed) + "</dd>" +
        "<dt>balance</dt><dd>" + esc(a.balance_koinu) + " koinu (" + esc(a.utxo_count) + " UTXOs)</dd>" +
        "<dt>exposure</dt><dd><span class='" + expCls + "'>" + esc(a.exposure) + "</span>" +
        (a.used ? " · used" : " · unused") + "</dd>" +
        "<dt>created</dt><dd>" + esc(created) + "</dd></div>" +
        "<button data-addr='" + esc(a.address) + "' class='copy-btn'>Copy address</button>" +
        " <a class='qr-dl' href='" + urls.png + "' download='dogecoin-" +
        esc(a.address.slice(0, 8)) + ".png'>PNG</a></div></div>";
    }).join("");
    document.querySelectorAll(".copy-btn").forEach(function (b) {
      b.addEventListener("click", function () {
        if (navigator.clipboard) navigator.clipboard.writeText(b.dataset.addr);
      });
    });
    document.querySelectorAll("img.qr-img").forEach(function (img) {
      img.addEventListener("error", function () {
        var s = document.createElement("span");
        s.className = "bad";
        s.textContent = "QR unavailable (check address/amount)";
        img.replaceWith(s);
      }, { once: true });
    });
    fitQrImages();
  } catch (e) {
    $("recv-list").innerHTML = "<span class='bad'>" + esc(e.message) + "</span>";
  }
}

$("recv-reload").addEventListener("click", loadReceive);
$("recv-purpose").addEventListener("change", loadReceive);

$("qr-format").addEventListener("change", function () {
  S.qrFormat = $("qr-format").value;
  $("qr-amount").disabled = S.qrFormat !== "uri";
  if (validQrAmount()) loadReceive();
});

$("qr-amount").addEventListener("change", function () {
  if (validQrAmount()) loadReceive();
});

$("recv-pqkey").addEventListener("change", async function () {
  var id = $("recv-pqkey").value;
  if (!id) { setMsg("recv-pq", ""); return; }
  try {
    var k = S.pqKeys.filter(function (x) { return x.id === id; })[0] || {};
    setMsg("recv-pq", "fingerprint <span class='mono'>" + esc(k.fingerprint) + "</span><br>" +
      "pk prefix <span class='mono'>" + esc(k.pk_prefix) + "…</span> (" + esc(k.pk_len) + " bytes)");
  } catch (e) {
    setMsg("recv-pq", esc(e.message), "bad");
  }
});

// --- pq keys ---------------------------------------------------------------
async function loadPqKeys() {
  if (!S.wallet) {
    $("pqkeys-table").innerHTML = "<p class='hint'>Log in first.</p>";
    return;
  }
  try {
    var d = await api("GET", "/api/pq/keys");
    S.pqKeys = d.keys || [];
    var rows = S.pqKeys.map(function (k) {
      return "<tr><td class='mono'>" + esc(k.id) + "</td><td>" + esc(k.algorithm) +
        "</td><td>" + esc(k.pk_len) + " / " + esc(k.sk_len) + " / " +
        (k.sig_exact == null ? "≤" + esc(k.sig_max) : esc(k.sig_exact)) + "</td><td class='mono'>" +
        esc(k.pk_prefix) + "…</td><td class='mono'>" + esc(k.fingerprint.slice(0, 24)) +
        "…</td><td><button data-id='" + esc(k.id) + "' class='pq-export'>Export public</button></td></tr>";
    }).join("");
    $("pqkeys-table").innerHTML = "<table><tr><th>id</th><th>algo</th><th>pk/sk/sig</th>" +
      "<th>pk prefix</th><th>fingerprint</th><th></th></tr>" + rows + "</table>";
    document.querySelectorAll(".pq-export").forEach(function (b) {
      b.addEventListener("click", async function () {
        try {
          var data = await api("GET", "/api/pq/export?id=" + encodeURIComponent(b.dataset.id));
          download("pqkey-" + b.dataset.id + ".json", JSON.stringify(data, null, 2));
        } catch (e) {
          setMsg("pqgen-msg", "Export failed: " + esc(e.message), "bad");
        }
      });
    });
    refreshPqSelects();
  } catch (e) {
    $("pqkeys-table").innerHTML = "<span class='bad'>" + esc(e.message) + "</span>";
  }
}

$("pqgen-btn").addEventListener("click", async function () {
  setMsg("pqgen-msg", "Generating…");
  try {
    var k = await api("POST", "/api/pq/keygen", { algorithm: $("pqgen-algo").value });
    setMsg("pqgen-msg", "Generated " + esc(k.id) + " (" + esc(k.algorithm) + ").", "ok");
    loadPqKeys();
  } catch (e) {
    setMsg("pqgen-msg", "Keygen failed: " + esc(e.message), "bad");
  }
});

// --- explorer ----------------------------------------------------------------
function txLink(txid) {
  return "<span class='mono'>" + esc(txid) + "</span>";
}

$("ex-btn").addEventListener("click", async function () {
  setMsg("ex-msg", "Loading…");
  $("ex-detail").innerHTML = "";
  try {
    var q = "?";
    if ($("ex-raw").value.trim()) q += "raw=" + encodeURIComponent($("ex-raw").value.trim()) + "&";
    if ($("ex-spk0").value.trim()) q += "spk0=" + encodeURIComponent($("ex-spk0").value.trim());
    var txid = $("ex-txid").value.trim() || "pasted";
    var d = await api("GET", "/api/tx/" + encodeURIComponent(txid) + q);
    setMsg("ex-msg", "");
    var ins = (d.inputs || []).map(function (i) {
      var extra = "";
      if (i.carrier) extra = " <span class='mono'>" + esc(i.carrier.tag8) + " part " +
        esc(i.carrier.index + 1) + "/" + esc(i.carrier.total) + "</span>";
      return "<tr><td>" + esc(i.n) + "</td><td class='mono'>" + esc(i.prev_txid.slice(0, 16)) +
        "…:" + esc(i.vout) + "</td><td>" + esc(i.kind) + extra + "</td><td>" + esc(i.ecdsa) + "</td></tr>";
    }).join("");
    var outs = (d.outputs || []).map(function (o) {
      var s = o.script || {};
      var desc = esc(s.kind);
      if (s.address) desc += " <span class='mono'>" + esc(s.address) + "</span>";
      if (s.commit_hex) desc += " <span class='mono'>" + esc(s.algorithm) + ":" + esc(s.commit_hex.slice(0, 16)) + "…</span>";
      return "<tr><td>" + esc(o.n) + "</td><td>" + esc(o.value_koinu) + "</td><td>" + desc + "</td></tr>";
    }).join("");
    var rev = d.reveal ? ("<div class='kv'><dt>reveal</dt><dd>" + esc(JSON.stringify(d.reveal)) + "</dd></div>") : "";
    var op = d.opreturn ? ("<div class='kv'><dt>OP_RETURN</dt><dd>" + esc(d.opreturn.algorithm) +
      " " + esc(d.opreturn.commit_hex) + "</dd></div>") : "<p class='hint'>no PQ OP_RETURN</p>";
    $("ex-detail").innerHTML = "<div class='card'><h3>" + txLink(d.txid) + "</h3>" +
      "<div class='kv'><dt>source</dt><dd>" + esc(d.source) + "</dd><dt>size</dt><dd>" +
      esc(d.size_bytes) + " bytes</dd><dt>carriers</dt><dd>" + esc(d.carriers.count) +
      " (" + esc(d.carriers.total_koinu) + " koinu)</dd><dt>tracked</dt><dd>" +
      esc(d.local ? (d.local.tracked ? (d.local.mode + ", " + d.local.confirmations + " conf") : "no") : "hidden (log in)") +
      "</dd></div>" + op + rev +
      "<h4>Inputs</h4><table><tr><th>#</th><th>prev</th><th>kind</th><th>ecdsa</th></tr>" + ins + "</table>" +
      "<h4>Outputs</h4><table><tr><th>#</th><th>koinu</th><th>script</th></tr>" + outs + "</table></div>";
  } catch (e) {
    setMsg("ex-msg", "Inspect failed: " + esc(e.message), "bad");
  }
});

async function loadTxList() {
  try {
    var d = await api("GET", "/api/tx/list?limit=20");
    var rows = (d.txs || []).map(function (t) {
      return "<tr><td><a href='#' data-txid='" + esc(t.txid) + "' class='tx-open mono'>" +
        esc(t.txid.slice(0, 24)) + "…</a></td><td>" + esc(t.mode) + "</td><td>" +
        esc(t.confirmations) + "</td></tr>";
    }).join("");
    $("ex-list").innerHTML = "<table><tr><th>txid</th><th>mode</th><th>conf</th></tr>" + rows + "</table>";
    document.querySelectorAll(".tx-open").forEach(function (a) {
      a.addEventListener("click", function (ev) {
        ev.preventDefault();
        $("ex-txid").value = a.dataset.txid;
        $("ex-btn").click();
      });
    });
  } catch (e) {
    $("ex-list").innerHTML = "<span class='bad'>" + esc(e.message) + "</span>";
  }
}

// --- verify ------------------------------------------------------------------
$("vf-btn").addEventListener("click", async function () {
  setMsg("vf-result", "Verifying…");
  $("vf-ladder").innerHTML = "";
  try {
    var body = { txc_hex: $("vf-txc").value.trim(), algorithm: $("vf-algo").value };
    if ($("vf-txr").value.trim()) {
      body.txr_hex = $("vf-txr").value.trim();
      body.spk_hex = $("vf-spk").value.trim();
      body.carrier_total_koinu = Number($("vf-carrier").value) || 0;
    } else {
      body.pk_hex = $("vf-pk").value.trim();
      body.sig_hex = $("vf-sig").value.trim();
    }
    var d = await api("POST", "/api/verify", body);
    setMsg("vf-result", "<b class='" + (d.success ? "ok" : "bad") + "'>" + esc(d.status) +
      "</b> (code " + esc(d.code) + ")<br>" + esc(d.detail) +
      (d.sighash_hex ? "<br>sighash <span class='mono'>" + esc(d.sighash_hex) + "</span>" : ""), "");
    $("vf-ladder").innerHTML = "<div class='ladder'>" + (d.statuses || []).map(function (s) {
      return "<span class='" + (s.current ? "current" : "") + (s.success ? " success" : "") +
        "'>" + esc(s.code) + ":" + esc(s.name) + "</span>";
    }).join("") + "</div>";
  } catch (e) {
    setMsg("vf-result", "Verify failed: " + esc(e.message), "bad");
  }
});

// --- benchmark -----------------------------------------------------------------
$("bench-btn").addEventListener("click", async function () {
  setMsg("bench-msg", "Running (real timings, may take ~30s for PQ keygen)…");
  try {
    var d = await api("GET", "/api/benchmark");
    S.bench = d.samples || [];
    var rows = S.bench.map(function (s) {
      return "<tr><td>" + esc(s.algorithm) + "</td><td>" + esc(s.op) + "</td><td>" +
        esc(s.iters) + "</td><td>" + esc(Number(s.total_ms).toFixed(2)) + "</td><td>" +
        esc(Number(s.avg_us).toFixed(1)) + "</td><td>" +
        (s.available ? "<span class='ok'>measured</span>" : esc(s.note)) + "</td></tr>";
    }).join("");
    $("bench-table").innerHTML = "<table><tr><th>algo</th><th>op</th><th>iters</th>" +
      "<th>total ms</th><th>avg µs</th><th>status</th></tr>" + rows + "</table>";
    setMsg("bench-msg", "Done: " + S.bench.length + " samples.", "ok");
  } catch (e) {
    setMsg("bench-msg", "Benchmark failed: " + esc(e.message), "bad");
  }
});

function download(name, text) {
  var blob = new Blob([text], { type: "application/json" });
  var a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  setTimeout(function () { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

$("bench-json").addEventListener("click", async function () {
  try {
    var d = await api("GET", "/api/benchmark");
    download("benchmark.json", JSON.stringify(d, null, 2));
  } catch (e) {
    setMsg("bench-msg", "Download failed: " + esc(e.message), "bad");
  }
});

$("bench-csv").addEventListener("click", async function () {
  try {
    var res = await fetch(BASE + "/api/benchmark.csv");
    if (!res.ok) throw new Error("HTTP " + res.status);
    download("benchmark.csv", await res.text());
  } catch (e) {
    setMsg("bench-msg", "Download failed: " + esc(e.message), "bad");
  }
});

// --- settings ------------------------------------------------------------------
async function loadSettings() {
  if (!S.wallet) {
    $("settings-view").innerHTML = "<p class='hint'>Log in first.</p>";
    return;
  }
  try {
    var d = await api("GET", "/api/settings");
    var rows = [["network", d.network], ["mainnet_explicit", d.mainnet_explicit],
      ["bind/port", d.bind + ":" + d.port], ["db", d.db_path],
      ["TX_C min", d.fees.tx_c_min_koinu + " koinu"],
      ["TX_R per-KB", d.fees.tx_r_per_kb_koinu + " koinu"],
      ["carrier output", d.fees.carrier_output_koinu + " koinu"],
      ["dust threshold", d.fees.dust_threshold_koinu + " koinu"],
      ["automatic change", d.auto_change],
      ["argon2", d.argon2.m_cost_kib + " KiB / t" + d.argon2.t_cost + " / p" + d.argon2.p_cost],
      ["broadcast confirm", d.require_broadcast_confirm],
      ["mainnet broadcast", d.allow_mainnet_broadcast],
      ["default PQ algo", d.default_algorithm], ["backend", d.backend],
      ["core RPC", d.core_rpc_url + " user " + d.core_rpc_user],
      ["third-party", d.third_party_url || "—"],
      ["electrum", d.electrum_url || "—"],
      ["dogechain", d.dogechain_url || "default (https://dogechain.com)"]].map(function (r) {
        return "<dt>" + esc(r[0]) + "</dt><dd>" + esc(r[1]) + "</dd>";
      }).join("");
    $("settings-view").innerHTML = "<div class='kv'>" + rows + "</div><p class='hint'>" +
      esc(d.note) + "</p>";
    $("set-backend").value = d.backend;
    $("set-rpcurl").value = d.core_rpc_url;
    $("set-rpcuser").value = d.core_rpc_user;
    $("set-tpurl").value = d.third_party_url || "";
    $("set-elurl").value = d.electrum_url || "";
    $("set-dgurl").value = d.dogechain_url || "";
    $("set-txc").value = d.fees.tx_c_min_koinu;
    $("set-txr").value = d.fees.tx_r_per_kb_koinu;
    $("set-carrier").value = d.fees.carrier_output_koinu;
    $("set-dust").value = d.fees.dust_threshold_koinu;
    $("set-autochange").checked = !!d.auto_change;
    $("set-algo").value = d.default_algorithm;
  } catch (e) {
    $("settings-view").innerHTML = "<span class='bad'>" + esc(e.message) + "</span>";
  }
}

$("lookup-btn").addEventListener("click", async function () {
  var addr = $("lookup-addr").value.trim();
  if (!addr) { setMsg("lookup-msg", "Enter an address first.", "bad"); return; }
  setMsg("lookup-msg", "Querying Electrum…");
  $("lookup-list").innerHTML = "";
  try {
    var d = await api("GET", "/api/address/lookup?address=" + encodeURIComponent(addr));
    setMsg("lookup-msg", "Confirmed <b>" + esc(d.confirmed_koinu) + "</b> koinu (" +
      esc(koinuToDoge(d.confirmed_koinu)) + "), unconfirmed <b>" + esc(d.unconfirmed_koinu) +
      "</b> koinu, " + esc(d.utxo_count) + " UTXO(s)" +
      (d.height == null ? "" : " at height " + esc(d.height)) + ".", "ok");
    var rows = (d.utxos || []).map(function (u) {
      return "<tr><td class='mono'>" + esc(u.txid.slice(0, 16)) + "…:" + esc(u.vout) +
        "</td><td>" + esc(u.value_koinu) + "</td><td>" +
        (u.height === 0 ? "mempool" : esc(u.height)) + "</td></tr>";
    }).join("");
    $("lookup-list").innerHTML = rows ?
      "<table><tr><th>outpoint</th><th>koinu</th><th>height</th></tr>" + rows + "</table>" : "";
  } catch (e) {
    setMsg("lookup-msg", "Look up failed: " + esc(e.message), "bad");
  }
});

$("sync-btn").addEventListener("click", async function () {
  var addr = $("lookup-addr").value.trim();
  if (!addr) { setMsg("lookup-msg", "Enter an address first.", "bad"); return; }
  setMsg("lookup-msg", "Syncing owned address…");
  try {
    var d = await api("POST", "/api/utxo/sync", { address: addr });
    setMsg("lookup-msg", "Tracked " + esc(d.synced_utxos) + " UTXO(s), total " +
      esc(d.tracked_total_koinu) + " koinu.", "ok");
    loadUtxos();
    loadDashboard();
  } catch (e) {
    setMsg("lookup-msg", "Sync failed: " + esc(e.message), "bad");
  }
});

// --- sweep -----------------------------------------------------------------
async function loadSweepAddrs() {
  var sel = $("sweep-to");
  if (!S.wallet) { sel.innerHTML = ""; return; }
  try {
    var d = await api("GET", "/api/wallet/addresses?from=0&limit=20");
    var cur = sel.value;
    sel.innerHTML = "";
    (d.addresses || []).forEach(function (a) {
      var o = document.createElement("option");
      o.value = a.index;
      o.textContent = "index " + a.index + " — " + a.address;
      sel.appendChild(o);
    });
    if (cur) sel.value = cur;
  } catch (e) { /* addresses load after login; leave select as-is */ }
}

$("sweep-fee-rec").addEventListener("click", async function () {
  try {
    var e = await api("POST", "/api/estimate", { mode: "standard" });
    $("sweep-fee").value = e.tx_c_fee_floor_koinu;
  } catch (err) {
    setMsg("sweep-preview", "Fee lookup failed: " + esc(err.message), "bad");
  }
});

$("sweep-keyfmt").addEventListener("change", function () {
  $("sweep-key").value = "";
  $("sweep-key").placeholder = $("sweep-keyfmt").value === "hex" ?
    "64 hex chars (32-byte secret)" : "compressed WIF (Q…/c…)";
});

function collectSweep() {
  var req = {
    to_index: Number($("sweep-to").value || 0),
    fee_koinu: $("sweep-fee").value.trim() === "" ? null : Number($("sweep-fee").value),
  };
  if ($("sweep-keyfmt").value === "hex") req.secret_hex = $("sweep-key").value.trim();
  else req.wif = $("sweep-key").value.trim();
  return req;
}

$("sweep-preview-btn").addEventListener("click", async function () {
  setMsg("sweep-preview", "Fetching key funds…");
  try {
    var d = await api("POST", "/api/sweep/preview", collectSweep());
    var ins = (d.utxos || []).map(function (u) {
      return "<div class='mono'>" + esc(u.txid.slice(0, 16)) + "…:" + esc(u.vout) +
        " = " + esc(u.value_koinu) + " koinu</div>";
    }).join("");
    setMsg("sweep-preview",
      "<b>from</b> " + esc(d.from) + "<br>" +
      "<b>to</b> [index " + esc(d.to_index) + "] " + esc(d.to) + "<br>" +
      "<b>inputs</b> " + esc(d.utxo_count) + " (" + esc(d.total_koinu) + " koinu)<br>" + ins +
      "<b>sweep amount</b> " + esc(d.sweep_koinu) + " koinu, <b>fee</b> " +
      esc(d.fee_koinu) + " koinu<br>" +
      "<b>warnings</b>: " + esc((d.warnings || []).join(" | ")), "");
  } catch (e) {
    setMsg("sweep-preview", "Preview failed: " + esc(e.message), "bad");
  }
});

$("sweep-build-btn").addEventListener("click", async function () {
  if (!$("sweep-confirm").checked) {
    setMsg("sweep-built", "Tick the confirmation checkbox first.", "bad");
    return;
  }
  setMsg("sweep-built", "Building & signing…");
  try {
    var d = await api("POST", "/api/sweep/build", collectSweep());
    S.sweepTxid = d.txid;
    setMsg("sweep-built",
      "<b>sweep txid</b> <span class='mono'>" + esc(d.txid) + "</span><br>" +
      "<b>swept</b> " + esc(d.sweep_koinu) + " koinu to " + esc(d.to) +
      " (fee " + esc(d.fee_koinu) + ")<br>" +
      "NOT broadcast. Use Broadcast below.", "ok");
    $("sweep-key").value = "";
    loadDashboard();
  } catch (e) {
    setMsg("sweep-built", "Build failed: " + esc(e.message), "bad");
  }
});

$("sweep-bc-btn").addEventListener("click", async function () {
  if (!$("sweep-bc-confirm").checked) {
    setMsg("sweep-bc-msg", "Tick the confirmation checkbox first.", "bad");
    return;
  }
  if (!S.sweepTxid) {
    setMsg("sweep-bc-msg", "Build the sweep first.", "bad");
    return;
  }
  setMsg("sweep-bc-msg", "Broadcasting…");
  try {
    var d = await api("POST", "/api/send/broadcast", { txid: S.sweepTxid, confirm: true });
    setMsg("sweep-bc-msg", "Broadcast accepted: <span class='mono'>" + esc(d.txid) +
      "</span> via " + esc(d.backend) + ".", "ok");
    S.sweepTxid = null;
    loadDashboard();
  } catch (e) {
    setMsg("sweep-bc-msg", "Broadcast failed: " + esc(e.message), "bad");
  }
});

$("set-save").addEventListener("click", async function () {
  setMsg("set-msg", "Saving…");
  try {
    var d = await api("POST", "/api/settings/update", {
      backend: $("set-backend").value,
      core_rpc_url: $("set-rpcurl").value.trim(),
      core_rpc_user: $("set-rpcuser").value.trim(),
      third_party_url: $("set-tpurl").value.trim(),
      electrum_url: $("set-elurl").value.trim(),
      dogechain_url: $("set-dgurl").value.trim(),
      tx_c_min_koinu: Number($("set-txc").value),
      tx_r_per_kb_koinu: Number($("set-txr").value),
      carrier_output_koinu: Number($("set-carrier").value),
      dust_threshold_koinu: Number($("set-dust").value),
      auto_change: $("set-autochange").checked,
      default_algorithm: $("set-algo").value,
    });
    setMsg("set-msg", "Saved to " + esc(d.saved_to) + ".", "ok");
    loadSettings();
  } catch (e) {
    setMsg("set-msg", "Save failed: " + esc(e.message), "bad");
  }
});

$("bk-export").addEventListener("click", async function () {
  setMsg("bk-msg", "Exporting…");
  try {
    var d = await api("POST", "/api/backup/export", { envelope_password: $("bk-pw").value });
    $("bk-pw").value = "";
    download("wallet-backup.json", JSON.stringify(d.backup, null, 2));
    setMsg("bk-msg", "Exported " + esc(d.wallets) + " wallet(s)." + " " + esc(d.note), "ok");
  } catch (e) {
    setMsg("bk-msg", "Export failed: " + esc(e.message), "bad");
  }
});

$("bk-import").addEventListener("click", async function () {
  setMsg("bk-msg", "Importing…");
  try {
    var f = $("bk-file").files[0];
    if (!f) throw new Error("choose a backup JSON file first");
    var backup = JSON.parse(await f.text());
    var d = await api("POST", "/api/backup/import", {
      envelope_password: $("bk-pw").value, backup: backup,
    });
    $("bk-pw").value = "";
    setMsg("bk-msg", "Imported " + esc(d.imported) + "/" + esc(d.total) +
      " (skipped " + esc(d.skipped) + ").", "ok");
    refreshWalletList();
  } catch (e) {
    setMsg("bk-msg", "Import failed: " + esc(e.message), "bad");
  }
});

document.addEventListener("DOMContentLoaded", boot);

})();