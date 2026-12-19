(function (window, document) {
  var LOGO_SVG = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 44 44" fill="none"><rect x="2" y="2" width="40" height="40" rx="11" fill="#121514"/><path d="M22 8L33 12.6V21.8C33 28.9 28.3 34.4 22 36.5C15.7 34.4 11 28.9 11 21.8V12.6L22 8Z" fill="#1B211E" stroke="#2C3530" stroke-width="1.4"/><path d="M25.8 16.2H19.4C17.9 16.2 16.8 17.2 16.8 18.5C16.8 19.7 17.7 20.5 19.2 20.8L24.4 21.9C26.6 22.4 28 23.8 28 25.9C28 28.3 26 30 23.2 30H16.6" stroke="#FFFFFF" stroke-width="2.5" stroke-linecap="round"/><circle cx="31.5" cy="12.5" r="4.5" fill="#0C8C52" stroke="#121514" stroke-width="1.6"/><path d="M29.7 12.5L31 13.8L33.5 11.2" stroke="#FFFFFF" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"/></svg>';

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function brandHTML(tagText) {
    return LOGO_SVG + '<span class="brand-word">Secure<span>Sankalp</span></span>' + (tagText ? '<span class="brand-tag">' + esc(tagText) + '</span>' : '');
  }

  function ensureStack() {
    var s = document.querySelector(".ui-toast-stack");
    if (!s) {
      s = document.createElement("div");
      s.className = "ui-toast-stack";
      document.body.appendChild(s);
    }
    return s;
  }

  function toast(message, kind) {
    var type = kind || "success";
    var icons = { success: "✓", error: "!", warn: "!", info: "i" };
    var stack = ensureStack();
    var el = document.createElement("div");
    el.className = "ui-toast " + type;
    el.innerHTML = '<span class="t-ic">' + (icons[type] || "✓") + '</span><span>' + esc(message) + '</span>';
    stack.appendChild(el);
    requestAnimationFrame(function () { el.classList.add("show"); });
    setTimeout(function () {
      el.classList.remove("show");
      setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 250);
    }, 2800);
  }

  function copy(text, label) {
    if (!text) return;
    var done = function () { toast((label || "Copied") + " to clipboard", "success"); };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(function () { fallbackCopy(text, done); });
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, cb) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); if (cb) cb(); } catch (e) {}
    document.body.removeChild(ta);
  }

  function modal(opts) {
    var back = document.createElement("div");
    back.className = "ui-modal-backdrop";
    var box = document.createElement("div");
    box.className = "ui-modal";
    if (opts.maxWidth) box.style.maxWidth = opts.maxWidth;

    var head = document.createElement("div");
    head.className = "ui-modal-head";
    head.innerHTML = '<div><h3>' + esc(opts.title || "") + '</h3>' + (opts.subtitle ? '<p>' + esc(opts.subtitle) + '</p>' : '') + '</div>';
    var x = document.createElement("button");
    x.type = "button";
    x.className = "ui-modal-x";
    x.innerHTML = "&#10005;";
    if (!opts.hideClose) head.appendChild(x);

    var body = document.createElement("div");
    body.className = "ui-modal-body";
    body.innerHTML = opts.html || "";

    box.appendChild(head);
    box.appendChild(body);
    back.appendChild(box);
    document.body.appendChild(back);
    requestAnimationFrame(function () { back.classList.add("open"); });

    function close() {
      back.classList.remove("open");
      document.removeEventListener("keydown", onKey);
      setTimeout(function () { if (back.parentNode) back.parentNode.removeChild(back); }, 230);
      if (typeof opts.onClose === "function") opts.onClose();
    }
    function onKey(e) {
      if (e.key === "Escape" && !opts.hideClose) close();
    }
    document.addEventListener("keydown", onKey);
    x.onclick = close;
    back.addEventListener("click", function (e) {
      if (e.target === back && !opts.persistent) close();
    });

    var ctrl = { el: box, body: body, close: close };
    if (typeof opts.onMount === "function") opts.onMount(ctrl);
    return ctrl;
  }

  function confirmDialog(opts) {
    return new Promise(function (resolve) {
      var settled = false;
      var finish = function (val, m) {
        if (settled) return;
        settled = true;
        m.close();
        resolve(val);
      };
      modal({
        title: opts.title || "Confirm action",
        subtitle: opts.subtitle || "",
        maxWidth: "430px",
        html: '<p style="color:var(--ink-2);font-size:14.5px;line-height:1.6">' + esc(opts.message || "") + '</p>' +
          '<div class="ui-modal-actions">' +
          '<button type="button" class="btn btn-outline" data-act="no">' + esc(opts.cancelText || "Cancel") + '</button>' +
          '<button type="button" class="btn ' + (opts.danger ? 'btn-danger' : 'btn-emerald') + '" data-act="yes">' + esc(opts.okText || "Confirm") + '</button>' +
          '</div>',
        onClose: function () {
          if (!settled) { settled = true; resolve(false); }
        },
        onMount: function (ctrl) {
          ctrl.body.querySelector('[data-act="no"]').onclick = function () { finish(false, ctrl); };
          ctrl.body.querySelector('[data-act="yes"]').onclick = function () { finish(true, ctrl); };
        }
      });
    });
  }

  function renderNav(targetId, active) {
    var nav = document.getElementById(targetId || "site-nav");
    if (!nav) return;
    var hasUser = !!localStorage.getItem("ss_user_token");
    var userName = localStorage.getItem("ss_user_name") || "Console";
    var ctaHTML = hasUser
      ? '<a href="/dashboard" class="btn btn-soft btn-sm"><span class="live-dot"></span>' + esc(userName.split(" ")[0]) + ' · Open Console</a>'
      : '<a href="/login" class="btn btn-outline btn-sm">Sign In</a><a href="/register" class="btn btn-emerald btn-sm">Create Account</a>';

    nav.innerHTML =
      '<div class="wrap topnav-inner">' +
        '<a href="/" class="brand-link">' + brandHTML() + '</a>' +
        '<div class="navlinks">' +
          '<a href="/#overview" class="' + (active === "home" ? "active" : "") + '">Overview</a>' +
          '<a href="/#features">Features</a>' +
          '<a href="/docs" class="' + (active === "docs" ? "active" : "") + '">API Docs</a>' +
        '</div>' +
        '<div class="nav-cta desktop-only">' + ctaHTML + '</div>' +
        '<button type="button" class="nav-burger" aria-label="Menu" id="ss-burger">&#9776;</button>' +
      '</div>' +
      '<div class="mobile-drawer" id="ss-drawer">' +
        '<a href="/#overview">Overview</a>' +
        '<a href="/#features">Features</a>' +
        '<a href="/docs">API Docs</a>' +
        '<div class="drawer-actions">' +
          (hasUser
            ? '<a href="/dashboard" class="btn btn-emerald btn-sm" style="grid-column:1/-1;border:0;color:#fff">Open Merchant Console</a>'
            : '<a href="/login" class="btn btn-outline btn-sm">Sign In</a><a href="/register" class="btn btn-emerald btn-sm" style="border:0;color:#fff">Create Account</a>') +
        '</div>' +
      '</div>';

    var burger = document.getElementById("ss-burger");
    var drawer = document.getElementById("ss-drawer");
    if (burger && drawer) {
      burger.onclick = function () { drawer.classList.toggle("open"); };
    }
  }

  function isMobileDevice() {
    var ua = navigator.userAgent || "";
    return /Android|iPhone|iPad|iPod|Mobile/i.test(ua) || (window.innerWidth <= 760 && "ontouchstart" in window);
  }

  function inr(v) {
    return "₹" + Number(v || 0).toLocaleString("en-IN", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    var s = /Z|[+-]\d\d:\d\d$/.test(iso) ? iso : iso + "Z";
    var d = new Date(s);
    if (isNaN(d.getTime())) return iso;
    return d.toLocaleString("en-IN", { day: "2-digit", month: "short", year: "numeric", hour: "2-digit", minute: "2-digit", hour12: true });
  }

  window.SS = {
    esc: esc,
    logoSVG: LOGO_SVG,
    brandHTML: brandHTML,
    toast: toast,
    copy: copy,
    modal: modal,
    confirm: confirmDialog,
    renderNav: renderNav,
    isMobileDevice: isMobileDevice,
    inr: inr,
    fmtDate: fmtDate
  };
  window.toast = toast;
})(window, document);
