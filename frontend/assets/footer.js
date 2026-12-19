(function () {
  var el = document.getElementById("site-footer");
  if (!el) return;
  var y = new Date().getFullYear();
  var brand = window.SS ? window.SS.brandHTML() : "<strong>SecureSankalp</strong>";
  var isLoggedIn = !!localStorage.getItem("ss_user_token");
  var path = window.location.pathname;
  var showGuestBanner = !isLoggedIn && (path === "/" || path === "/docs");

  var bannerHTML = showGuestBanner
    ? '<div class="footer-banner">' +
        '<div>' +
          '<h3>Ready to accept verified UPI payments on your website?</h3>' +
          '<p>Create your account in seconds, get your website domain approved, and integrate Websites or Telegram Bots.</p>' +
        '</div>' +
        '<div style="display:flex;gap:10px;flex-wrap:wrap">' +
          '<a href="/register" class="btn btn-emerald">Start Accepting Payments</a>' +
          '<a href="/docs" class="btn btn-outline">Read API Docs</a>' +
        '</div>' +
      '</div>'
    : '';

  el.innerHTML =
    '<div class="wrap">' +
      bannerHTML +
      '<div class="footer-top">' +
        '<div class="footer-brand">' +
          '<a href="/" class="brand-link">' + brand + '</a>' +
          '<p>Automated UPI payment infrastructure for modern Indian websites &amp; Telegram bots. Instant bank-alert detection, UTR + Amount matching, domain-locked popup checkout, and automated customer fee receipts.</p>' +
          '<div class="socials">' +
            '<a href="/docs" aria-label="API">API</a>' +
            '<a href="/#features" aria-label="Features">UPI</a>' +
            '<a href="/health" aria-label="Status">UP</a>' +
          '</div>' +
        '</div>' +
        '<div><h5>Products</h5><ul>' +
          '<li><a href="/#features">Popup Checkout SDK</a></li>' +
          '<li><a href="/#features">Dynamic UPI QR</a></li>' +
          '<li><a href="/#features">Hosted Payment Pages</a></li>' +
          '<li><a href="/#features">Automated Fee Receipts</a></li>' +
          '<li><a href="/#features">Authorized Domain Lock</a></li>' +
        '</ul></div>' +
        '<div><h5>Developers</h5><ul>' +
          '<li><a href="/docs">Integration Quickstart</a></li>' +
          '<li><a href="/docs#sdk">Popup JS SDK Guide</a></li>' +
          '<li><a href="/docs#rest">Orders REST API</a></li>' +
          '<li><a href="/docs#webhooks">Signed Webhooks</a></li>' +
          '<li><a href="/docs#playground">Live Popup Playground</a></li>' +
        '</ul></div>' +
        '<div><h5>Merchant Account</h5><ul>' +
          (isLoggedIn
            ? '<li><a href="/dashboard">Open Merchant Console</a></li>'
            : '<li><a href="/register">Create Account</a></li><li><a href="/login">Merchant Sign In</a></li>') +
          '<li><a href="/docs#domains">Website Domain Approval</a></li>' +
          '<li><a href="/docs#receipts">Email Receipt Delivery</a></li>' +
        '</ul></div>' +
        '<div><h5>Security &amp; Trust</h5><ul>' +
          '<li><a href="/docs#domains">Domain Whitelisting</a></li>' +
          '<li><a href="/docs#verify">HMAC-SHA256 Signatures</a></li>' +
          '<li><a href="/docs">Email OTP Protection</a></li>' +
          '<li><a href="/docs#telegram">Telegram Bot Integration</a></li>' +
          '<li><a href="/docs">30-Day Encrypted Recovery</a></li>' +
        '</ul></div>' +
      '</div>' +
      '<div class="footer-news">' +
        '<div><h4>Developer &amp; Release Notes</h4><p>Get notified when new SDK features and webhook events ship.</p></div>' +
        '<form id="ss-news-form">' +
          '<input class="input" type="email" id="ss-news-email" placeholder="developer@yourwebsite.com" required>' +
          '<button type="submit" class="btn btn-dark">Subscribe</button>' +
        '</form>' +
      '</div>' +
      '<div class="trust-row">' +
        '<span class="trust-badge"><i></i>Email OTP 2FA</span>' +
        '<span class="trust-badge"><i></i>Auto + UTR Verification</span>' +
        '<span class="trust-badge"><i></i>HMAC-SHA256 Signed Callbacks</span>' +
        '<span class="trust-badge"><i></i>Admin-Verified Domains</span>' +
        '<span class="trust-badge"><i></i>Android &amp; Desktop Ready</span>' +
      '</div>' +
      '<div class="footer-credits">' +
        '<span>&copy; ' + y + ' SecureSankalp Payment Gateway. All rights reserved.</span>' +
        '<div class="credit-pills">' +
          '<span class="credit-pill">Developed by <strong>Nitish Sharma</strong></span>' +
          '<span class="credit-pill">Powered By <strong>#TEAMENTHEM</strong></span>' +
        '</div>' +
      '</div>' +
    '</div>';

  var form = document.getElementById("ss-news-form");
  if (form) {
    form.onsubmit = function (e) {
      e.preventDefault();
      var val = document.getElementById("ss-news-email").value;
      form.innerHTML = '<span class="badge badge-PAID" style="padding:9px 14px;font-size:12.5px">Subscribed ' + (window.SS ? window.SS.esc(val) : '') + '</span>';
      if (window.SS) window.SS.toast("Subscribed to SecureSankalp updates", "success");
    };
  }
})();
