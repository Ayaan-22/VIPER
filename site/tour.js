(() => {
  const tour = document.getElementById("vision");
  const stage = tour.querySelector(".preview-stage");
  const screen = stage.querySelector(".screen");
  const choices = [...tour.querySelectorAll(".views button")];
  const dialog = document.getElementById("dashboard-preview");
  const viewport = dialog.querySelector(".viewport");
  const zoom = document.getElementById("zoom");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  let selected = 0;
  let displayed = 0;
  let request = 0;

  function setZoom(enlarged) {
    viewport.classList.toggle("zoomed", enlarged);
    zoom.setAttribute("aria-label", enlarged ? "Zoom out" : "Zoom in");
    zoom.querySelector("use").setAttribute("href", "icons.svg#zoom-" + (enlarged ? "out" : "in"));
    viewport.scrollTo(0, 0);
  }

  function showImage(container, image, direction) {
    const slides = container.querySelector(".slides");
    const old = slides.lastElementChild;
    slides.replaceChildren(image);
    container.querySelector(".preview-name").textContent = choices[displayed].querySelector("b").textContent;
    if (!direction || reduced.matches || !old.naturalWidth) return;

    // Keep the old frame behind the new one until the crossfade finishes.
    old.setAttribute("aria-hidden", "true");
    old.classList.add("outgoing");
    slides.prepend(old);
    const timing = { duration: 480, easing: "cubic-bezier(.22,.75,.28,1)" };
    old.animate([
      { opacity: 1, transform: "none" },
      { opacity: 0, transform: `translateX(${-direction * 7}%) scale(.94)` },
    ], { ...timing, fill: "forwards" }).onfinish = () => old.remove();
    image.animate([
      { opacity: 0, transform: `translateX(${direction * 12}%) rotateY(${direction * 12}deg) scale(.95)` },
      { opacity: 1, transform: "none" },
    ], timing);
  }

  function markSelected(index) {
    selected = index;
    choices.forEach((choice, i) => choice.setAttribute("aria-pressed", i === index));
    tour.style.setProperty("--view", index);
  }

  async function select(index, direction) {
    const ticket = ++request;
    markSelected(index);
    const choice = choices[index];
    const suffix = document.documentElement.dataset.theme === "light" ? "" : "-dark";
    const image = new Image();
    image.alt = choice.querySelector("b").textContent + " with simulated data";
    image.src = choice.dataset.view + suffix + ".jpg";
    const status = document.querySelectorAll(".preview-error");
    status.forEach(message => { message.textContent = ""; });
    screen.setAttribute("aria-busy", "true");
    try {
      await image.decode();
    } catch {
      if (ticket !== request) return;
      markSelected(displayed);
      status.forEach(message => { message.textContent = "Preview unavailable. Select the view again to retry."; });
      return;
    } finally {
      if (ticket === request) screen.removeAttribute("aria-busy");
    }
    if (ticket !== request) return;
    displayed = index;
    showImage(screen, image, direction);
    if (dialog.open) {
      setZoom(false);
      showImage(dialog, image.cloneNode(), direction);
    }
  }

  function move(step) {
    select((selected + step + choices.length) % choices.length, step);
  }
  choices.forEach((choice, index) => {
    choice.onclick = () => select(index, Math.sign(index - selected));
  });
  for (const container of [tour, dialog]) {
    container.querySelectorAll("[data-step]").forEach(button => {
      button.onclick = () => move(Number(button.dataset.step));
    });
    container.addEventListener("keydown", event => {
      if (event.key !== "ArrowLeft" && event.key !== "ArrowRight") return;
      event.preventDefault();
      move(event.key === "ArrowLeft" ? -1 : 1);
      if (choices.includes(event.target)) choices[selected].focus({ preventScroll: true });
    });
  }
  const themes = new MutationObserver(() => select(selected, 0));
  const nearTour = new IntersectionObserver(([entry]) => {
    if (!entry.isIntersecting) return;
    nearTour.disconnect();
    themes.observe(document.documentElement, {attributeFilter: ["data-theme"]});
    if (document.documentElement.dataset.theme === "light") select(selected, 0);
  }, {rootMargin: "500px"});
  nearTour.observe(tour);

  function resetTilt() {
    stage.removeAttribute("style");
  }
  stage.onpointermove = event => {
    if (event.pointerType !== "mouse" || reduced.matches) return;
    const rect = stage.getBoundingClientRect();
    const x = (event.clientX - rect.left) / rect.width;
    const y = (event.clientY - rect.top) / rect.height;
    stage.style.setProperty("--yaw", (x - .5) * 12 + "deg");
    stage.style.setProperty("--pitch", (.5 - y) * 10 + "deg");
    stage.style.setProperty("--shine-x", x * 100 + "%");
    stage.style.setProperty("--shine-y", y * 100 + "%");
  };
  stage.onpointerleave = resetTilt;
  reduced.addEventListener("change", resetTilt);

  for (const surface of [tour, dialog]) {
    let start;
    surface.addEventListener("touchstart", event => {
      start = event.touches.length === 1 ? event.touches[0] : null;
    }, { passive: true });
    surface.addEventListener("touchend", event => {
      if (!start) return;
      const dx = event.changedTouches[0].clientX - start.clientX;
      const dy = event.changedTouches[0].clientY - start.clientY;
      start = null;
      const button = event.target.closest("button");
      if (button && Math.hypot(dx, dy) < 10 && event.cancelable) {
        // Treat a short tap independently of the preceding swipe's click suppression.
        event.preventDefault();
        button.click();
      } else if (event.target.closest(".screen, .viewport") && !viewport.classList.contains("zoomed")
          && Math.abs(dx) > Math.max(42, Math.abs(dy) * 1.5)) {
        move(dx < 0 ? 1 : -1);
      }
    }, { passive: false });
  }
  screen.onclick = () => {
    resetTilt();
    showImage(dialog, screen.querySelector(".slides").lastElementChild.cloneNode(), 0);
    dialog.showModal();
  };
  zoom.onclick = () => setZoom(!viewport.classList.contains("zoomed"));
  document.getElementById("close-preview").onclick = () => dialog.close();
  dialog.onclick = event => {
    if (event.target === dialog) dialog.close();
  };
  dialog.onclose = () => setZoom(false);
})();
