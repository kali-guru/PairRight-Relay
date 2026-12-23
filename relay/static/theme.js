// Runs before the first paint so a saved theme never flashes. No other code here.
(() => {
  let saved = "system";
  try {
    saved = localStorage.getItem("pairright.theme") || "system";
  } catch {}
  if (saved === "light" || saved === "dark") document.documentElement.dataset.theme = saved;
})();
