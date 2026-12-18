/* Shared Light / Dark Theme Sync (stores only non-tracking UI theme preference) */
(function () {
  var STORAGE_KEY = "innovexa-theme";

  function readSavedTheme() {
    try {
      return window.localStorage.getItem(STORAGE_KEY) === "dark";
    } catch (_err) {
      return false;
    }
  }

  function saveTheme(isDark) {
    try {
      window.localStorage.setItem(STORAGE_KEY, isDark ? "dark" : "light");
    } catch (_err) {
      // Ignore storage errors (e.g., restricted browser modes)
    }
  }

  function updateToggleUI(isDark) {
    var btn = document.getElementById("theme-toggle-btn");
    var moon = document.getElementById("theme-icon-moon");
    var sun = document.getElementById("theme-icon-sun");
    if (btn) {
      btn.setAttribute("aria-pressed", String(isDark));
      btn.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
    }
    if (moon) moon.classList.toggle("hidden", isDark);
    if (sun) sun.classList.toggle("hidden", !isDark);
  }

  function applyTheme(isDark, persist) {
    document.documentElement.setAttribute("data-theme", isDark ? "dark" : "light");
    if (persist) saveTheme(isDark);
    updateToggleUI(isDark);
  }

  // Apply immediately when loaded in <head> to prevent light/dark flash
  applyTheme(readSavedTheme(), false);

  function bindToggle() {
    updateToggleUI(document.documentElement.getAttribute("data-theme") === "dark");
    var btn = document.getElementById("theme-toggle-btn");
    if (!btn || btn.dataset.themeBound === "true") return;
    btn.dataset.themeBound = "true";
    btn.addEventListener("click", function () {
      var isCurrentlyDark = document.documentElement.getAttribute("data-theme") === "dark";
      applyTheme(!isCurrentlyDark, true);
    });
  }

  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", bindToggle);
  } else {
    bindToggle();
  }

  // Sync theme if changed in another open tab
  window.addEventListener("storage", function (e) {
    if (e.key === STORAGE_KEY) {
      applyTheme(e.newValue === "dark", false);
    }
  });
})();
