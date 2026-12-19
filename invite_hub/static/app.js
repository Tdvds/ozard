// Copy-to-clipboard for elements with data-copy="<id of element holding the text>".
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-copy]");
  if (!b) return;
  const text = document.getElementById(b.dataset.copy).textContent;
  navigator.clipboard.writeText(text).then(() => {
    const s = document.getElementById(b.dataset.copy + "-status");
    if (s) s.hidden = false;
  });
});
