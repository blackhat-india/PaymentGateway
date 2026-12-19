(function (window, document) {
  function renderDocs(container, opts) {
    if (!container) return;
    var o = opts || {};
    var origin = window.location.origin;
    var sampleKey = o.defaultKey || "ss_live_your_key_id";
    var inDash = !!o.inDashboard;

    var sdkHtml =
      '&lt;button id="pay-fee-btn"&gt;Pay ₹499 Now&lt;/button&gt;\n' +
      '&lt;div id="payment-status"&gt;&lt;/div&gt;\n\n' +
      '&lt;script src="' + origin + '/sdk/checkout.js"&gt;&lt;/script&gt;\n' +
      '&lt;script&gt;\n' +
      '  document.getElementById("pay-fee-btn").onclick = function () {\n' +
      '    const checkout = new SecureSankalp({\n' +
      '      key: "' + SS.esc(sampleKey) + '",\n' +
      '      amount: 499,\n' +
      '      note: "Admission Fee 2026",\n' +
      '      prefill: { name: "Aarav", email: "aarav@mail.com", phone: "9876543210" },\n' +
      '      onSuccess: function (res) {\n' +
      '        document.getElementById("payment-status").innerHTML =\n' +
      '          "Verified! Order: " + res.order_ref + " | UTR: " + res.utr;\n' +
      '      }\n' +
      '    });\n' +
      '    checkout.open();\n' +
      '  };\n' +
      '&lt;/script&gt;';

    var tgPy =
      'import base64, io, time, requests\n' +
      'import telebot\n\n' +
      'BOT_TOKEN = "YOUR_TELEGRAM_BOT_TOKEN"\n' +
      'SS_KEY_ID = "' + SS.esc(sampleKey) + '"\n' +
      'SS_SECRET = "your_key_secret"\n' +
      'GATEWAY = "' + origin + '"\n\n' +
      'bot = telebot.TeleBot(BOT_TOKEN)\n' +
      'HDRS = {"X-Key-Id": SS_KEY_ID, "X-Key-Secret": SS_SECRET}\n\n' +
      '@bot.message_handler(commands=["buy"])\n' +
      'def buy_premium(msg):\n' +
      '    r = requests.post(f"{GATEWAY}/api/v1/orders", headers=HDRS, json={\n' +
      '        "amount": 199,\n' +
      '        "note": f"TG User {msg.from_user.id}",\n' +
      '        "channel": "telegram_bot",\n' +
      '        "customer_name": msg.from_user.first_name\n' +
      '    }, timeout=10).json()\n\n' +
      '    img_bytes = base64.b64decode(r["qr_image"].split(",", 1)[1])\n' +
      '    bot.send_photo(msg.chat.id, io.BytesIO(img_bytes), caption=(\n' +
      '        f"Pay exact ₹{r[\'amount\']} via any UPI app.\\n"\n' +
      '        f"Order: {r[\'order_ref\']}\\n"\n' +
      '        f"Auto-detects in seconds, or reply: /utr {r[\'order_ref\']} YOUR_12_DIGIT_UTR"\n' +
      '    ))\n\n' +
      '@bot.message_handler(commands=["utr"])\n' +
      'def verify_utr_cmd(msg):\n' +
      '    parts = msg.text.split()\n' +
      '    if len(parts) < 3:\n' +
      '        return bot.reply_to(msg, "Usage: /utr ORD-XXXX 412345678901")\n' +
      '    order_ref, utr = parts[1], parts[2]\n' +
      '    res = requests.post(f"{GATEWAY}/api/v1/orders/{order_ref}/verify-utr",\n' +
      '        headers=HDRS, json={"utr": utr}, timeout=10).json()\n' +
      '    if res.get("matched"):\n' +
      '        bot.reply_to(msg, f"Payment Confirmed! UTR {res[\'utr\']} — Premium Unlocked!")\n' +
      '    else:\n' +
      '        bot.reply_to(msg, res.get("message", "Checking bank email... try again in 10s."))';

    var tgNode =
      'const axios = require("axios");\n' +
      'const HDRS = { "X-Key-Id": "' + SS.esc(sampleKey) + '", "X-Key-Secret": process.env.SS_SECRET };\n\n' +
      'async function startBotOrder(ctx) {\n' +
      '  const { data } = await axios.post("' + origin + '/api/v1/orders", {\n' +
      '    amount: 199,\n' +
      '    channel: "telegram_bot",\n' +
      '    note: "Telegram VIP Plan",\n' +
      '    exact_amount_only: false\n' +
      '  }, { headers: HDRS });\n' +
      '  const qrBuffer = Buffer.from(data.qr_image.split(",")[1], "base64");\n' +
      '  await ctx.replyWithPhoto({ source: qrBuffer }, {\n' +
      '    caption: `Pay ₹${data.amount} | Order: ${data.order_ref}\\nSend /utr ${data.order_ref} <12-digit-UTR> or wait for auto-confirm.`\n' +
      '  });\n' +
      '}\n\n' +
      'async function checkUtr(orderRef, utr) {\n' +
      '  const { data } = await axios.post(`' + origin + '/api/v1/orders/${orderRef}/verify-utr`, { utr }, { headers: HDRS });\n' +
      '  return data.matched;\n' +
      '}';

    var navLinks =
      '<h5>Getting Started</h5>' +
      '<a href="#doc-intro">Overview &amp; Modes</a>' +
      '<a href="#doc-domains">Website Domain Lock</a>' +
      '<a href="#doc-playground">Live Popup Playground</a>' +
      '<h5>Website Integration</h5>' +
      '<a href="#doc-sdk">5-Line Popup JS SDK</a>' +
      '<a href="#doc-server">Server REST + Popup</a>' +
      '<a href="#doc-utr">UTR + Amount Matching</a>' +
      '<h5>Telegram Bots</h5>' +
      '<a href="#doc-telegram">Telegram Bot Integration</a>' +
      '<h5>Webhooks &amp; Security</h5>' +
      '<a href="#doc-verify">HMAC Signature Verify</a>' +
      '<a href="#doc-rest">REST Endpoints</a>' +
      '<a href="#doc-webhooks">Signed Webhooks</a>';

    container.innerHTML =
      '<div class="' + (inDash ? 'dash-docs-grid' : 'docs-layout') + '">' +
        (inDash
          ? '<div class="dash-docs-pills">' +
              '<a href="#doc-intro">Overview</a>' +
              '<a href="#doc-domains">Domain Lock</a>' +
              '<a href="#doc-playground">Playground</a>' +
              '<a href="#doc-sdk">Website Popup SDK</a>' +
              '<a href="#doc-telegram">Telegram Bot Guide</a>' +
              '<a href="#doc-utr">UTR + Amount Verify</a>' +
              '<a href="#doc-rest">REST Endpoints</a>' +
              '<a href="#doc-webhooks">Webhooks</a>' +
            '</div>'
          : '<aside class="docs-nav">' + navLinks + '</aside>') +
        '<div class="docs-main">' +
          '<section class="doc-sec" id="doc-intro">' +
            '<span class="badge badge-VERIFIED" style="margin-bottom:10px">SecureSankalp Developer Docs</span>' +
            '<h1>Integrate Websites &amp; Telegram Bots</h1>' +
            '<p>Accept direct UPI payments on any website or Telegram bot with zero gateway commission. SecureSankalp verifies transfers automatically from bank credit alerts OR instantly when a customer submits their 12-digit UTR number.</p>' +
            '<div class="callout"><strong>Test vs Live Keys:</strong> Complete your quick profile inside the Console to receive a <code>ss_test_...</code> key pair immediately. Once Admin approves your Website Domain (or merchant account), generate <code>ss_live_...</code> keys for real bank reconciliation.</div>' +
          '</section>' +

          '<section class="doc-sec" id="doc-domains">' +
            '<h2>Authorized Domain Enforcement &amp; Key Radar</h2>' +
            '<p>Every website API key enforces strict domain whitelisting:</p>' +
            '<ul>' +
              '<li>Add your website domain under <strong>Website Domains</strong> in your Console. Once Admin approves it, your API key activates on that domain.</li>' +
              '<li>Any unauthorized website attempting to load your API Key or checkout popup is immediately blocked (<code>403</code>), logged in <strong>Key Usage Radar</strong>, and alerted to your email.</li>' +
              '<li>Server-to-server Telegram Bot calls work directly when <code>Allow Telegram Bot / Server API</code> is enabled on your key.</li>' +
            '</ul>' +
          '</section>' +

          '<section class="doc-sec" id="doc-playground">' +
            '<h2>Interactive Popup Playground</h2>' +
            '<p>Test how the centered popup modal opens on desktop (or bottom-sheet on Android) and updates the page live upon payment.</p>' +
            '<div class="play-grid">' +
              '<div class="card" style="margin:0">' +
                '<div class="field"><label>API Key ID <span>(leave blank for Sandbox Demo)</span></label><input id="pg-key" class="input mono" value="' + (o.defaultKey ? SS.esc(o.defaultKey) : '') + '" placeholder="ss_test_xxxxxxxx (optional)"></div>' +
                '<div class="field"><label>Amount (INR)</label><input id="pg-amt" class="input" type="number" value="249" min="1"></div>' +
                '<div class="field"><label>Customer Email <span>(optional · sends fee receipt)</span></label><input id="pg-email" class="input" type="email" placeholder="buyer@example.com"></div>' +
                '<button type="button" class="btn btn-emerald btn-block" id="btn-pg-open">Launch Centered Popup Modal</button>' +
              '</div>' +
              '<div class="code-block" style="margin:0;display:flex;flex-direction:column">' +
                '<div class="code-bar"><span>Live Website Callback Output (onSuccess)</span></div>' +
                '<pre id="pg-out" style="flex:1;min-height:210px">Click "Launch Centered Popup Modal" and complete (or simulate) payment to see live JSON here...</pre>' +
              '</div>' +
            '</div>' +
          '</section>' +

          '<section class="doc-sec" id="doc-sdk">' +
            '<h2>Option A · Website Centered Popup SDK (5 Lines)</h2>' +
            '<p>Embed <code>checkout.js</code> on any approved HTML, React, Next.js, PHP, or WordPress site. Desktop opens a centered modal; Android shows mobile UPI buttons automatically.</p>' +
            '<div class="code-block">' +
              '<div class="code-bar"><span>HTML + JS Popup Integration</span><button type="button" data-copy-id="dc-sdk">Copy</button></div>' +
              '<pre id="dc-sdk">' + sdkHtml + '</pre>' +
            '</div>' +
          '</section>' +

          '<section class="doc-sec" id="doc-server">' +
            '<h2>Option B · Server-Side Order Creation + Popup</h2>' +
            '<p>Create orders from your backend using headers <code>X-Key-Id</code> and <code>X-Key-Secret</code>, then pass <code>order_ref</code> to <code>new SecureSankalp({ key, order_ref }).open()</code>.</p>' +
            '<div class="lang-tabs">' +
              '<button type="button" class="lang-btn active" data-dlang="node">Node.js</button>' +
              '<button type="button" class="lang-btn" data-dlang="python">Python</button>' +
              '<button type="button" class="lang-btn" data-dlang="curl">cURL</button>' +
            '</div>' +
            '<div class="code-block dlang-pane" id="dlang-node"><div class="code-bar"><span>Node.js</span><button type="button" data-copy-id="dc-node">Copy</button></div><pre id="dc-node">const res = await fetch("' + origin + '/api/v1/orders", {\n  method: "POST",\n  headers: {\n    "Content-Type": "application/json",\n    "X-Key-Id": process.env.SS_KEY_ID,\n    "X-Key-Secret": process.env.SS_KEY_SECRET\n  },\n  body: JSON.stringify({\n    amount: 499,\n    note: "Pro Membership",\n    customer_email: "buyer@mysite.com",\n    webhook_url: "https://mysite.com/api/webhook"\n  })\n});\nconst order = await res.json();</pre></div>' +
            '<div class="code-block dlang-pane" id="dlang-python" style="display:none"><div class="code-bar"><span>Python</span><button type="button" data-copy-id="dc-py">Copy</button></div><pre id="dc-py">import requests\n\norder = requests.post("' + origin + '/api/v1/orders", headers={\n    "X-Key-Id": "' + SS.esc(sampleKey) + '",\n    "X-Key-Secret": "your_key_secret"\n}, json={"amount": 499, "note": "Pro Plan", "customer_email": "buyer@mail.com"}).json()</pre></div>' +
            '<div class="code-block dlang-pane" id="dlang-curl" style="display:none"><div class="code-bar"><span>cURL</span><button type="button" data-copy-id="dc-curl">Copy</button></div><pre id="dc-curl">curl -X POST "' + origin + '/api/v1/orders" \\\n  -H "Content-Type: application/json" \\\n  -H "X-Key-Id: ' + SS.esc(sampleKey) + '" \\\n  -H "X-Key-Secret: your_key_secret" \\\n  -d \'{"amount": 499, "note": "Order #101"}\'</pre></div>' +
          '</section>' +

          '<section class="doc-sec" id="doc-utr">' +
            '<h2>Dual Verification: Auto Bank Email + Instant UTR Match</h2>' +
            '<p>SecureSankalp supports both hands-free detection and customer UTR verification across Websites and Telegram Bots:</p>' +
            '<ul>' +
              '<li><strong>1. Automatic Amount Match (Default):</strong> Every live order gets a unique paise amount (e.g. <code>₹199.37</code>). As soon as the bank credit email arrives, the order marks <code>PAID</code> automatically.</li>' +
              '<li><strong>2. Customer UTR + Amount Match:</strong> Pass <code>"exact_amount_only": true</code> (if you want fixed ₹199.00 without extra paise) or keep unique paise. The user pays, enters their 12-digit UTR number on the Checkout QR page or in your Telegram Bot, and SecureSankalp matches <strong>UTR + Amount</strong> against bank email records to unlock immediately.</li>' +
            '</ul>' +
            '<div class="endpoint-bar"><span class="m-tag">POST</span><span>/api/v1/orders/{order_ref}/verify-utr</span></div>' +
            '<div class="code-block"><div class="code-bar"><span>Verify UTR + Amount Request &amp; Response</span><button type="button" data-copy-id="dc-utr">Copy</button></div><pre id="dc-utr">POST ' + origin + '/api/v1/orders/ORD-8F3A19BC40/verify-utr\nHeaders: X-Key-Id, X-Key-Secret\nBody: { "utr": "419283746512" }\n\nResponse (Matched):\n{\n  "matched": true,\n  "order_ref": "ORD-8F3A19BC40",\n  "status": "PAID",\n  "amount": "199.37",\n  "utr": "419283746512",\n  "signature": "9f86d081..."\n}</pre></div>' +
          '</section>' +

          '<section class="doc-sec" id="doc-telegram">' +
            '<h2>Telegram Bot Payment Integration (Auto + UTR)</h2>' +
            '<p>Use your API Key ID &amp; Key Secret directly inside any Python or Node.js Telegram Bot to sell subscriptions, digital files, or VIP channel access. Pass <code>"channel": "telegram_bot"</code> when creating an order, send the returned base64 QR image to the user, and confirm either by polling <code>GET /api/v1/orders/{order_ref}</code>, receiving a Webhook, or verifying their submitted UTR via <code>/verify-utr</code>.</p>' +
            '<div class="lang-tabs">' +
              '<button type="button" class="lang-btn active" data-tlang="py">Python Telegram Bot</button>' +
              '<button type="button" class="lang-btn" data-tlang="js">Node.js (Telegraf)</button>' +
            '</div>' +
            '<div class="code-block tlang-pane" id="tlang-py"><div class="code-bar"><span>bot.py — Dynamic QR + Auto &amp; UTR Verify</span><button type="button" data-copy-id="dc-tgpy">Copy</button></div><pre id="dc-tgpy">' + tgPy + '</pre></div>' +
            '<div class="code-block tlang-pane" id="tlang-js" style="display:none"><div class="code-bar"><span>bot.js — Dynamic QR + UTR Verify</span><button type="button" data-copy-id="dc-tgjs">Copy</button></div><pre id="dc-tgjs">' + tgNode + '</pre></div>' +
          '</section>' +

          '<section class="doc-sec" id="doc-verify">' +
            '<h2>HMAC-SHA256 Signature Verification</h2>' +
            '<p>Verify every paid callback using <code>signature = HMAC_SHA256(order_ref + "|" + utr, key_secret)</code> or call <code>POST /api/v1/verify</code>.</p>' +
            '<div class="code-block"><div class="code-bar"><span>Verify Signature (Node.js)</span><button type="button" data-copy-id="dc-sig">Copy</button></div><pre id="dc-sig">const crypto = require("crypto");\nconst expected = crypto\n  .createHmac("sha256", process.env.SS_KEY_SECRET)\n  .update(res.order_ref + "|" + res.utr)\n  .digest("hex");\nconst valid = expected === res.signature;</pre></div>' +
          '</section>' +

          '<section class="doc-sec" id="doc-rest">' +
            '<h2>REST API Endpoints Summary</h2>' +
            '<div class="endpoint-bar"><span class="m-tag">POST</span><span>/api/v1/orders</span></div><p>Create order (website or <code>"channel": "telegram_bot"</code>). Returns <code>order_ref</code>, <code>amount</code>, <code>qr_image</code>, <code>upi_uri</code>, <code>full_checkout_url</code>.</p>' +
            '<div class="endpoint-bar"><span class="m-tag get">GET</span><span>/api/v1/orders/{order_ref}</span></div><p>Poll status (<code>PENDING</code>, <code>PAID</code>, <code>EXPIRED</code>, <code>REFUNDED</code>), <code>utr</code>, <code>payer</code>, and <code>signature</code>.</p>' +
            '<div class="endpoint-bar"><span class="m-tag">POST</span><span>/api/v1/orders/{order_ref}/verify-utr</span></div><p>Verify customer-submitted 12-digit UTR + Amount against incoming bank alerts.</p>' +
            '<div class="endpoint-bar"><span class="m-tag">POST</span><span>/api/v1/verify</span></div><p>Server-side HMAC signature verification.</p>' +
          '</section>' +

          '<section class="doc-sec" id="doc-webhooks">' +
            '<h2>Signed Webhooks (<code>payment.captured</code>)</h2>' +
            '<p>Configure a Webhook URL on your API Key in the Console. Whenever a payment confirms (auto or via UTR), SecureSankalp POSTs JSON signed with header <code>X-SecureSankalp-Signature</code> (HMAC-SHA256 of raw body).</p>' +
            '<div class="code-block"><div class="code-bar"><span>Webhook Payload</span><button type="button" data-copy-id="dc-wh">Copy</button></div><pre id="dc-wh">{\n  "event": "payment.captured",\n  "order_ref": "ORD-8F3A19BC40",\n  "mode": "live",\n  "amount": "199.37",\n  "status": "PAID",\n  "utr": "419283746512",\n  "payer": "AARAV VERMA",\n  "source_domain": "telegram-bot",\n  "signature": "9f86d081..."\n}</pre></div>' +
          '</section>' +
        '</div>' +
      '</div>';

    container.querySelectorAll("[data-copy-id]").forEach(function (btn) {
      btn.onclick = function () {
        var el = container.querySelector("#" + btn.dataset.copyId);
        if (el) SS.copy(el.innerText, "Code snippet");
      };
    });

    container.querySelectorAll("[data-dlang]").forEach(function (btn) {
      btn.onclick = function () {
        container.querySelectorAll("[data-dlang]").forEach(function (x) { x.classList.remove("active"); });
        container.querySelectorAll(".dlang-pane").forEach(function (p) { p.style.display = "none"; });
        btn.classList.add("active");
        container.querySelector("#dlang-" + btn.dataset.dlang).style.display = "block";
      };
    });

    container.querySelectorAll("[data-tlang]").forEach(function (btn) {
      btn.onclick = function () {
        container.querySelectorAll("[data-tlang]").forEach(function (x) { x.classList.remove("active"); });
        container.querySelectorAll(".tlang-pane").forEach(function (p) { p.style.display = "none"; });
        btn.classList.add("active");
        container.querySelector("#tlang-" + btn.dataset.tlang).style.display = "block";
      };
    });

    var pgBtn = container.querySelector("#btn-pg-open");
    if (pgBtn) {
      pgBtn.onclick = function () {
        var key = container.querySelector("#pg-key").value.trim();
        var amt = parseFloat(container.querySelector("#pg-amt").value) || 249;
        var email = container.querySelector("#pg-email").value.trim();
        var out = container.querySelector("#pg-out");
        out.textContent = "Checkout popup opened... complete or simulate payment...";
        var popOpts = {
          amount: amt,
          note: "Playground Test",
          prefill: { email: email },
          onSuccess: function (res) {
            out.textContent = JSON.stringify(res, null, 2);
            SS.toast("Callback received! Page updated.", "success");
          },
          onDismiss: function () {
            out.textContent = "Popup closed before payment.";
          }
        };
        if (key) popOpts.key = key;
        else popOpts.demo = true;
        new SecureSankalp(popOpts).open();
      };
    }
  }

  window.SS_RENDER_DOCS = renderDocs;
})(window, document);
