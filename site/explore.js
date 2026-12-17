(() => {
  const header = document.querySelector("header");
  const explore = document.getElementById("explore");
  const menu = document.getElementById("sections");
  const mobile = matchMedia("(max-width: 1120px)");
  const links = [...menu.querySelectorAll(".section-links a")];
  const targets = links.map(link => document.querySelector(link.hash));
  const currentSection = document.getElementById("current-section");
  const indicator = menu.querySelector(".indicator");

  function setMenu(open) {
    header.classList.toggle("menu-open", open);
    menu.inert = mobile.matches && !open;
    explore.setAttribute("aria-expanded", open);
    explore.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
  }
  explore.onclick = () => setMenu(menu.inert);
  document.addEventListener("click", event => {
    if (header.classList.contains("menu-open") && !event.target.closest("#explore, #theme")) setMenu(false);
  });
  document.addEventListener("focusin", event => {
    if (header.classList.contains("menu-open") && !header.contains(event.target)) setMenu(false);
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && header.classList.contains("menu-open")) {
      setMenu(false);
      explore.focus();
    }
  });
  mobile.addEventListener("change", () => setMenu(false));
  setMenu(false);

  // Measure again when panels, disclosures or loaded previews move the sections.
  let active;
  function updateSection() {
    const line = header.offsetHeight + Math.min(120, innerHeight * .18);
    const atEnd = scrollY + innerHeight >= document.documentElement.scrollHeight - 2;
    const index = atEnd ? links.length - 1 : targets.findLastIndex(target => target.getBoundingClientRect().top <= line);
    const link = links[Math.max(0, index)];
    if (link !== active) {
      active?.removeAttribute("aria-current");
      link.setAttribute("aria-current", "location");
      currentSection.textContent = link.textContent;
      active = link;
    }
    if (!mobile.matches) {
      indicator.style.width = link.offsetWidth + "px";
      indicator.style.transform = "translateX(" + link.offsetLeft + "px)";
    }
    header.classList.toggle("scrolled", scrollY > 8);
  }
  let scheduled = false;
  function scheduleUpdate() {
    if (scheduled) return;
    scheduled = true;
    requestAnimationFrame(() => {
      scheduled = false;
      updateSection();
    });
  }
  window.addEventListener("scroll", scheduleUpdate, { passive: true });
  window.addEventListener("resize", scheduleUpdate);
  const sizes = new ResizeObserver(scheduleUpdate);
  sizes.observe(document.querySelector(".section-links"));
  sizes.observe(document.querySelector("main"));
  updateSection();

  const journey = document.querySelector(".journey");
  const flow = journey.querySelector(".stages");
  const stages = [...flow.querySelectorAll("button")];
  const next = document.getElementById("next-stage");
  const previous = document.getElementById("prev-stage");
  const play = document.getElementById("play-tour");
  const motion = document.getElementById("motion-toggle");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const last = stages.length - 1;
  let current = 0;
  let timer;

  function setControl(button, text, icon) {
    button.querySelector("span").textContent = text;
    button.querySelector("use").setAttribute("href", "icons.svg#" + icon);
  }

  function showStage(index) {
    journey.style.setProperty("--direction", index < current ? -1 : 1);
    journey.style.setProperty("--progress", index / last);
    current = index;
    stages.forEach((button, i) => {
      button.setAttribute("aria-pressed", i === index);
      button.classList.toggle("complete", i < index);
      document.getElementById(button.getAttribute("aria-controls")).inert = i !== index;
    });
    document.getElementById("stage-count").textContent = "Stage " + (index + 1) + " of " + stages.length;
    previous.disabled = index === 0;
    if (index === last) setControl(next, "Start again", "rotate-ccw");
    else setControl(next, "Next stage", "arrow-right");
  }

  function stopTour() {
    clearInterval(timer);
    timer = undefined;
    setControl(play, "Play walkthrough", "play");
  }
  function selectStage(index) {
    stopTour();
    showStage(index);
  }
  play.onclick = () => {
    if (timer) return stopTour();
    if (current === last) showStage(0);
    setControl(play, "Pause walkthrough", "pause");
    timer = setInterval(() => {
      showStage(current + 1);
      if (current === last) stopTour();
    }, 7500);
  };
  previous.onclick = () => selectStage(current - 1);
  next.onclick = () => selectStage(current === last ? 0 : current + 1);
  stages.forEach((button, index) => {
    button.onclick = () => selectStage(index);
    button.onkeydown = event => {
      const keys = {
        ArrowLeft: Math.max(0, index - 1),
        ArrowRight: Math.min(last, index + 1),
        Home: 0,
        End: last,
      };
      const target = keys[event.key];
      if (target === undefined) return;
      event.preventDefault();
      selectStage(target);
      stages[target].focus({ preventScroll: true });
    };
  });

  function resetTilt() {
    flow.style.removeProperty("--tilt");
    flow.style.removeProperty("--turn");
  }
  flow.onpointermove = event => {
    if (event.pointerType !== "mouse" || reduced.matches || flow.classList.contains("paused")) return;
    const rect = flow.getBoundingClientRect();
    flow.style.setProperty("--turn", ((event.clientX - rect.left) / rect.width - .5) * 32 + "deg");
    flow.style.setProperty("--tilt", (.5 - (event.clientY - rect.top) / rect.height) * 20 + "deg");
  };
  flow.onpointerleave = resetTilt;
  motion.onclick = () => {
    const paused = flow.classList.toggle("paused");
    resetTilt();
    if (paused) setControl(motion, "Resume flow", "play");
    else setControl(motion, "Pause flow", "pause");
  };
  reduced.addEventListener("change", resetTilt);
  new IntersectionObserver(([entry]) => {
    flow.classList.toggle("offscreen", !entry.isIntersecting);
    if (!entry.isIntersecting) stopTour();
  }).observe(journey);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) stopTour();
  });

  const examples = [
    {
      label: "Distinct destination ports", units: "ports in 10 seconds", max: 30, initial: 12,
      boundary: "15 or more", severity: n => n >= 15 ? "High" : "",
      explanation: "VIPER counts distinct ports reached by TCP SYN packets from one source to one host. A separate rule checks for one service across many hosts."
    },
    {
      label: "UDP packet rate", units: "packets per second", max: 250, initial: 140,
      boundary: "100 high · 200 critical", severity: n => n >= 200 ? "Critical" : n >= 100 ? "High" : "",
      explanation: "Each source has a one-second window. VIPER measures UDP, ICMP and TCP SYN rates separately. At twice the configured threshold the severity becomes critical."
    },
    {
      label: "Distinct connection attempts", units: "attempts in 30 seconds", max: 20, initial: 10,
      boundary: "10 or more", severity: n => n >= 10 ? "High" : "",
      explanation: "VIPER groups attempts by source, destination and monitored service. It filters out retransmissions. Check the host logs to confirm authentication outcomes."
    },
    {
      label: "Packet size deviation", units: "standard deviations", max: 6, step: 0.1, initial: 3.5,
      boundary: "Above 3", severity: n => n > 3 ? "Medium" : "",
      explanation: "After at least 20 trusted samples, VIPER compares packet size with the source’s rolling 60-second baseline. Flagged outliers stay out of the baseline."
    }
  ];
  const choices = document.querySelectorAll(".rules button");
  const slider = document.getElementById("sample");
  const experiment = document.querySelector(".experiment");
  const severity = document.getElementById("severity");
  let example;
  function updateMeter() {
    const value = slider.valueAsNumber;
    const level = example.severity(value);
    experiment.dataset.level = level;
    experiment.style.setProperty("--fill", value / example.max);
    document.getElementById("count").textContent = value;
    severity.textContent = level ? level + " severity" : "No alert";
    slider.setAttribute("aria-valuetext", value + " " + example.units + ", " + severity.textContent);
  }
  function selectExample(index) {
    example = examples[index];
    choices.forEach((button, i) => button.setAttribute("aria-pressed", i === index));
    slider.max = example.max;
    slider.step = example.step || 1;
    slider.value = example.initial;
    experiment.querySelector("label").textContent = example.label;
    document.getElementById("units").textContent = example.units;
    document.getElementById("boundary").textContent = example.boundary;
    document.getElementById("maximum").textContent = example.max;
    document.getElementById("explanation").textContent = example.explanation;
    updateMeter();
  }
  choices.forEach((button, i) => {
    button.onclick = () => selectExample(i);
  });
  slider.oninput = updateMeter;
  selectExample(0);

  for (const toggle of document.querySelectorAll(".disclosure button")) {
    const answer = toggle.nextElementSibling;
    toggle.onclick = () => {
      answer.inert = !answer.inert;
      toggle.setAttribute("aria-expanded", !answer.inert);
    };
  }
})();
