(function (window, document) {
  var scriptEl = document.currentScript || (function () {
    var list = document.getElementsByTagName("script");
    for (var i = list.length - 1; i >= 0; i--) {
      if (list[i].src && (list[i].src.indexOf("/sdk/checkout.js") !== -1 || list[i].src.indexOf("/v1/checkout.js") !== -1)) {
        return list[i];
      }
    }
    return null;
  })();

  var gatewayOrigin = window.location.origin;
  if (scriptEl && scriptEl.src) {
    try {
      gatewayOrigin = new URL(scriptEl.src, window.location.href).origin;
    } catch (e) {}
  }

  var styleInjected = false;
  function ensureStyles() {
    if (styleInjected) return;
    styleInjected = true;
    var css = [
      ".ss-overlay{position:fixed;inset:0;z-index:2147483000;background:rgba(18,21,20,0.58);backdrop-filter:blur(4px);display:flex;align-items:center;justify-content:center;padding:18px;opacity:0;transition:opacity .24s ease;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;}",
      ".ss-overlay.ss-open{opacity:1;}",
      ".ss-modal{position:relative;width:100%;max-width:860px;height:min(620px,92vh);background:#ffffff;border-radius:20px;border:1px solid #dfe3df;box-shadow:0 28px 70px rgba(18,21,20,0.28);overflow:hidden;transform:translateY(16px) scale(0.97);transition:transform .28s cubic-bezier(.2,.85,.25,1);display:flex;flex-direction:column;}",
      ".ss-overlay.ss-open .ss-modal{transform:translateY(0) scale(1);}",
      ".ss-frame{width:100%;height:100%;border:0;background:#ffffff;display:block;flex:1;overflow:hidden;}",
      ".ss-close{position:absolute;top:12px;right:12px;z-index:5;width:32px;height:32px;border-radius:9px;border:1px solid #e2e6e3;background:#ffffff;color:#121514;font-size:15px;line-height:1;cursor:pointer;display:grid;place-items:center;transition:background .18s ease,transform .18s ease;}",
      ".ss-close:hover{background:#f3f5f3;transform:scale(1.04);}",
      ".ss-loader{position:absolute;inset:0;display:flex;flex-direction:column;align-items:center;justify-content:center;gap:14px;background:#ffffff;color:#3d4440;font-size:14px;font-weight:500;z-index:3;transition:opacity .22s ease;}",
      ".ss-spin{width:34px;height:34px;border-radius:50%;border:3px solid #e6eae7;border-top-color:#0c8c52;animation:ssSpin .75s linear infinite;}",
      ".ss-errbox{padding:32px 26px;text-align:center;max-width:420px;margin:auto;}",
      ".ss-errbox h3{margin:0 0 8px;color:#121514;font-size:18px;}",
      ".ss-errbox p{margin:0 0 18px;color:#68706c;font-size:14px;line-height:1.55;}",
      ".ss-errbtn{padding:10px 20px;border-radius:10px;border:0;background:#121514;color:#ffffff;font-weight:600;font-size:14px;cursor:pointer;}",
      "@keyframes ssSpin{to{transform:rotate(360deg);}}",
      "@media (max-width:680px){.ss-overlay{padding:0;align-items:flex-end;}.ss-modal{max-width:100%;height:93dvh;border-radius:22px 22px 0 0;transform:translateY(100%);}.ss-overlay.ss-open .ss-modal{transform:translateY(0);}}"
    ].join("");
    var tag = document.createElement("style");
    tag.id = "securesankalp-sdk-styles";
    tag.textContent = css;
    document.head.appendChild(tag);
  }

  function SecureSankalp(options) {
    if (!(this instanceof SecureSankalp)) {
      return new SecureSankalp(options);
    }
    this.options = options || {};
    this.baseUrl = (this.options.gateway_url || gatewayOrigin).replace(/\/+$/, "");
    this.overlay = null;
    this.paid = false;
    this._onMsg = this._handleMessage.bind(this);
  }

  SecureSankalp.prototype.open = function () {
    var self = this;
    ensureStyles();
    if (this.overlay) {
      this.close();
    }
    this.paid = false;

    var overlay = document.createElement("div");
    overlay.className = "ss-overlay";
    var modal = document.createElement("div");
    modal.className = "ss-modal";

    var closeBtn = document.createElement("button");
    closeBtn.type = "button";
    closeBtn.className = "ss-close";
    closeBtn.setAttribute("aria-label", "Close checkout");
    closeBtn.innerHTML = "&#10005;";
    closeBtn.onclick = function () {
      self.close(true);
    };

    var loader = document.createElement("div");
    loader.className = "ss-loader";
    loader.innerHTML = '<div class="ss-spin"></div><div>Opening SecureSankalp Checkout...</div>';

    modal.appendChild(closeBtn);
    modal.appendChild(loader);
    overlay.appendChild(modal);
    document.body.appendChild(overlay);
    document.documentElement.style.overflow = "hidden";

    requestAnimationFrame(function () {
      overlay.classList.add("ss-open");
    });

    this.overlay = overlay;
    this.modal = modal;
    this.loader = loader;
    window.addEventListener("message", this._onMsg);

    this._resolveOrder()
      .then(function (orderRef) {
        if (!self.overlay) return;
        var prefill = self.options.prefill || {};
        var url = new URL(self.baseUrl + "/checkout/" + encodeURIComponent(orderRef));
        url.searchParams.set("embed", "1");
        url.searchParams.set("parent_origin", window.location.origin);
        if (prefill.email) url.searchParams.set("email", prefill.email);
        if (prefill.phone) url.searchParams.set("phone", prefill.phone);

        var frame = document.createElement("iframe");
        frame.className = "ss-frame";
        frame.allow = "clipboard-write; web-share";
        frame.src = url.toString();
        frame.onload = function () {
          if (self.loader) {
            self.loader.style.opacity = "0";
            setTimeout(function () {
              if (self.loader && self.loader.parentNode) {
                self.loader.parentNode.removeChild(self.loader);
              }
            }, 220);
          }
        };
        self.modal.appendChild(frame);
      })
      .catch(function (err) {
        self._renderError(err && err.message ? err.message : "Could not initialize checkout");
        if (typeof self.options.onError === "function") {
          self.options.onError(err);
        }
      });
  };

  SecureSankalp.prototype._resolveOrder = function () {
    var opts = this.options;
    if (opts.order_ref) {
      return Promise.resolve(opts.order_ref);
    }
    var prefill = opts.prefill || {};
    var endpoint = opts.demo ? "/api/v1/orders/demo" : "/public/sdk/orders";
    var payload = opts.demo
      ? {
          amount: opts.amount || 199,
          note: opts.note || opts.description || "Sandbox Popup Test",
          customer_email: prefill.email || "",
          customer_phone: prefill.phone || ""
        }
      : {
          key: opts.key || "",
          amount: opts.amount,
          note: opts.note || opts.description || "",
          customer_email: prefill.email || "",
          customer_phone: prefill.phone || "",
          customer_name: prefill.name || "",
          callback_url: opts.callback_url || "",
          receipt: opts.receipt || ""
        };

    if (!opts.demo && !opts.key) {
      return Promise.reject(new Error("Pass your SecureSankalp API Key ID in options.key"));
    }
    if (!payload.amount || Number(payload.amount) <= 0) {
      return Promise.reject(new Error("Pass a valid payment amount in options.amount"));
    }

    return fetch(this.baseUrl + endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload)
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) {
          throw new Error(typeof data.detail === "string" ? data.detail : "Unable to create order");
        }
        return data.order_ref;
      });
    });
  };

  SecureSankalp.prototype._renderError = function (msg) {
    if (!this.loader) return;
    var self = this;
    this.loader.innerHTML = "";
    var box = document.createElement("div");
    box.className = "ss-errbox";
    var h = document.createElement("h3");
    h.textContent = "Checkout Unavailable";
    var p = document.createElement("p");
    p.textContent = msg;
    var b = document.createElement("button");
    b.className = "ss-errbtn";
    b.textContent = "Close";
    b.onclick = function () { self.close(true); };
    box.appendChild(h);
    box.appendChild(p);
    box.appendChild(b);
    this.loader.appendChild(box);
  };

  SecureSankalp.prototype._handleMessage = function (event) {
    if (event.origin !== this.baseUrl) return;
    var msg = event.data;
    if (!msg || typeof msg !== "object" || !msg.type) return;

    if (msg.type === "securesankalp:payment.success") {
      if (!this.paid) {
        this.paid = true;
        var cb = this.options.handler || this.options.onSuccess;
        if (typeof cb === "function") {
          cb(msg.payload);
        }
        if (this.options.autoClose) {
          var self = this;
          setTimeout(function () { self.close(false); }, 1800);
        }
      }
    } else if (msg.type === "securesankalp:download" && msg.dataUrl) {
      var dl = document.createElement("a");
      dl.download = msg.filename || "SecureSankalp-Receipt.png";
      dl.href = msg.dataUrl;
      document.body.appendChild(dl);
      dl.click();
      document.body.removeChild(dl);
    } else if (msg.type === "securesankalp:close") {
      this.close(!this.paid);
    }
  };

  SecureSankalp.prototype.close = function (triggerDismiss) {
    window.removeEventListener("message", this._onMsg);
    document.documentElement.style.overflow = "";
    if (this.overlay) {
      var el = this.overlay;
      this.overlay = null;
      el.classList.remove("ss-open");
      setTimeout(function () {
        if (el.parentNode) el.parentNode.removeChild(el);
      }, 240);
    }
    if (triggerDismiss && !this.paid && typeof this.options.onDismiss === "function") {
      this.options.onDismiss();
    }
  };

  window.SecureSankalp = SecureSankalp;
})(window, document);
