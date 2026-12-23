// Copy-to-clipboard for elements with data-copy="<id of element holding the text>".
document.addEventListener("click", (e) => {
  const b = e.target.closest("[data-copy]");
  if (!b) return;
  const text = document.getElementById(b.dataset.copy).textContent;
  const done = () => {
    const s = document.getElementById(b.dataset.copy + "-status");
    if (s) s.hidden = false;
  };
  if (navigator.clipboard) return navigator.clipboard.writeText(text).then(done);
  // Browsers hide navigator.clipboard on plain http, except on localhost.
  getSelection().selectAllChildren(document.getElementById(b.dataset.copy));
  if (document.execCommand("copy")) done();
});

// An eye button in every password field.
const EYE = '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/><path class="slash" d="M4 4l16 16"/></svg>';
document.querySelectorAll("input[type=password]").forEach((input) => {
  const wrap = document.createElement("span");
  wrap.className = "pw";
  const focused = document.activeElement === input;
  input.replaceWith(wrap);
  const eye = document.createElement("button");
  eye.type = "button";
  eye.innerHTML = EYE;
  eye.setAttribute("aria-label", document.body.dataset.showPassword);
  const show = (on) => {
    input.type = on ? "text" : "password";
    eye.setAttribute("aria-pressed", String(on));
  };
  show(false);
  eye.addEventListener("click", () => show(input.type === "password"));
  wrap.append(input, eye);
  if (focused) input.focus();
  // Hide it again on submit, so the browser saves it as a password and not as ordinary form text.
  if (input.form) input.form.addEventListener("submit", () => show(false));
});
