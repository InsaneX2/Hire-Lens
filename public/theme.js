/* Shared Light / Dark icon-only toggle for legal pages (in-memory, zero cookies/storage) */
(function () {
  const btn = document.getElementById("theme-toggle-btn");
  const moon = document.getElementById("theme-icon-moon");
  const sun = document.getElementById("theme-icon-sun");
  if (!btn) return;

  function applyTheme(isDark) {
    document.documentElement.setAttribute("data-theme", isDark ? "dark" : "light");
    btn.setAttribute("aria-pressed", String(isDark));
    btn.setAttribute("aria-label", isDark ? "Switch to light mode" : "Switch to dark mode");
    if (moon) moon.classList.toggle("hidden", isDark);
    if (sun) sun.classList.toggle("hidden", !isDark);
  }

  btn.addEventListener("click", () => {
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    applyTheme(!isDark);
  });
})();
