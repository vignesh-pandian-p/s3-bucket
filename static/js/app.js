/* Tarcin Cloud — minimal progressive-enhancement JavaScript (zero secrets in browser storage) */
(function () {
  "use strict";

  var html = document.documentElement;
  html.setAttribute("data-theme", "light");
  localStorage.removeItem("tarcin_theme");

  // Sidebar collapse state (pure UI preference)
  if (window.innerWidth > 960 && localStorage.getItem("tarcin_sidebar_collapsed") === "1") {
    document.body.classList.add("sidebar-collapsed");
  }

  // Inject CSRF token on every HTMX request from <meta name="csrf-token">
  document.addEventListener("htmx:configRequest", function (evt) {
    var meta = document.querySelector('meta[name="csrf-token"]');
    if (meta && meta.content) {
      evt.detail.headers["X-CSRF-Token"] = meta.content;
    }
  });

  // Auto-hide toasts inserted by HTMX
  function scheduleToastHide(root) {
    var toasts = (root || document).querySelectorAll('.toast[data-autohide="true"]');
    toasts.forEach(function (t) {
      if (t.dataset.timerSet) return;
      t.dataset.timerSet = "1";
      setTimeout(function () {
        if (t.parentNode) t.parentNode.removeChild(t);
      }, 6000);
    });
  }
  document.addEventListener("htmx:afterSwap", function (evt) {
    scheduleToastHide(evt.target);
  });
  scheduleToastHide(document);

  // Confirm dialogs for destructive HTMX / form actions
  document.addEventListener("htmx:confirm", function (evt) {
    if (!evt.detail.question) return;
    evt.preventDefault();
    showConfirmDialog(evt.detail.question, function () {
      evt.detail.issueRequest(true);
    });
  });

  function showConfirmDialog(message, onConfirm) {
    var backdrop = document.createElement("div");
    backdrop.className = "modal-backdrop";
    backdrop.innerHTML =
      '<div class="modal-dialog" role="dialog" aria-modal="true">' +
      '  <div class="modal-header"><h3>Confirm Action</h3></div>' +
      '  <div class="modal-body"><p id="confirm-msg" style="margin:0"></p></div>' +
      '  <div class="modal-footer">' +
      '    <button type="button" class="btn btn-secondary" data-cancel>Cancel</button>' +
      '    <button type="button" class="btn btn-danger" data-ok>Confirm</button>' +
      '  </div>' +
      '</div>';
    backdrop.querySelector("#confirm-msg").textContent = message;
    document.body.appendChild(backdrop);

    function close() {
      if (backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
    }
    backdrop.querySelector("[data-cancel]").addEventListener("click", close);
    backdrop.querySelector("[data-ok]").addEventListener("click", function () {
      close();
      onConfirm();
    });
    backdrop.addEventListener("click", function (e) {
      if (e.target === backdrop) close();
    });
  }

  // Global delegated click handlers
  document.addEventListener("click", function (evt) {
    var sidebarBtn = evt.target.closest("[data-toggle-sidebar]");
    if (sidebarBtn) {
      if (window.innerWidth <= 960) {
        document.body.classList.toggle("sidebar-open");
      } else {
        document.body.classList.toggle("sidebar-collapsed");
        localStorage.setItem(
          "tarcin_sidebar_collapsed",
          document.body.classList.contains("sidebar-collapsed") ? "1" : "0"
        );
      }
      return;
    }

    if (evt.target.classList && evt.target.classList.contains("mobile-overlay")) {
      document.body.classList.remove("sidebar-open");
      return;
    }

    var dismissToast = evt.target.closest("[data-dismiss-toast]");
    if (dismissToast) {
      var toast = dismissToast.closest(".toast");
      if (toast && toast.parentNode) toast.parentNode.removeChild(toast);
      return;
    }

    var closeModal = evt.target.closest("[data-close-modal]");
    if (closeModal) {
      var backdrop = closeModal.closest(".modal-backdrop");
      if (backdrop && backdrop.parentNode) backdrop.parentNode.removeChild(backdrop);
      return;
    }

    var copyBtn = evt.target.closest("[data-copy-target]");
    if (copyBtn) {
      var target = document.querySelector(copyBtn.getAttribute("data-copy-target"));
      if (target) {
        var text = target.textContent || target.value || "";
        if (navigator.clipboard && navigator.clipboard.writeText) {
          navigator.clipboard.writeText(text).then(function () {
            flashCopied(copyBtn);
          });
        }
      }
      return;
    }

    var copyTextBtn = evt.target.closest("[data-copy-text]");
    if (copyTextBtn) {
      var val = copyTextBtn.getAttribute("data-copy-text") || "";
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(val).then(function () {
          flashCopied(copyTextBtn);
        });
      }
      return;
    }
  });

  function flashCopied(btn) {
    var orig = btn.textContent;
    btn.textContent = "Copied!";
    setTimeout(function () { btn.textContent = orig; }, 1600);
  }

  // Keep bucket detail key-permission form action aligned with selected key
  document.addEventListener("change", function (evt) {
    var sel = evt.target.closest("#gk-key");
    if (sel && sel.value) {
      var form = document.getElementById("grant-key-form");
      if (form) {
        form.setAttribute("action", "/credentials/" + encodeURIComponent(sel.value) + "/permissions");
      }
    }
  });

  // Developer Docs slider tab switching (with #hash deep-link support)
  function activateDocTab(tabId) {
    var tabs = document.querySelectorAll("[data-doc-tab]");
    var panels = document.querySelectorAll("[data-doc-panel]");
    if (!tabs.length) return;
    var found = false;
    tabs.forEach(function (t) {
      var active = t.getAttribute("data-doc-tab") === tabId;
      t.classList.toggle("active", active);
      t.setAttribute("aria-selected", active ? "true" : "false");
      if (active) found = true;
    });
    if (!found) return;
    panels.forEach(function (p) {
      p.classList.toggle("active", p.getAttribute("data-doc-panel") === tabId);
    });
    if (history.replaceState) {
      history.replaceState(null, "", "#" + tabId);
    }
  }
  document.addEventListener("click", function (evt) {
    var tab = evt.target.closest("[data-doc-tab]");
    if (!tab) return;
    activateDocTab(tab.getAttribute("data-doc-tab"));
  });
  var initialHash = (window.location.hash || "").replace(/^#/, "");
  if (initialHash) {
    activateDocTab(initialHash);
  }
})();
