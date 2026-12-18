(() => {
  const header = document.querySelector("header");
  const explore = document.getElementById("explore");
  const menu = document.getElementById("sections");
  const mobile = matchMedia("(max-width: 1120px)");
  const links = [...menu.querySelectorAll(".section-links a")];
  const quick = header.querySelector(".quick-download");
  const theme = document.getElementById("theme");
  const groups = [...menu.querySelectorAll(".nav-group")];
  const downloads = menu.querySelector('a[href="#downloads"]');
  if (/Mac|iPhone|iPad/.test(navigator.platform)) menu.querySelector("kbd").textContent = "⌘ K";
  const targets = links.map(link => document.querySelector(link.hash));
  const currentSection = document.getElementById("current-section");
  const indicator = menu.querySelector(".indicator");
  const progress = header.querySelector(".scroll-progress");
  const returnTop = document.getElementById("return-top");
  const loader = document.querySelector(".loader");
  const introEvents = new AbortController();
  function finishIntro(event) {
    if (event?.type !== "animationend") document.documentElement.classList.remove("intro");
    loader.remove();
    introEvents.abort();
  }
  if (getComputedStyle(loader).display === "none" || getComputedStyle(loader).visibility === "hidden" || scrollY > 0) {
    finishIntro();
  } else {
    loader.onanimationend = event => {
      if (event.target === loader && event.animationName === "clear-intro") finishIntro(event);
    };
    loader.onanimationcancel = event => {
      if (event.animationName === "clear-intro") finishIntro(event);
    };
    for (const type of ["scroll", "pointerdown", "keydown", "pagehide"]) {
      window.addEventListener(type, finishIntro, { passive: true, signal: introEvents.signal });
    }
  }

  function setMenu(open) {
    header.classList.toggle("menu-open", open);
    menu.inert = mobile.matches && !open;
    explore.setAttribute("aria-expanded", open);
    explore.setAttribute("aria-label", open ? "Close navigation" : "Open navigation");
  }
  explore.onclick = () => setMenu(menu.inert);
  let expandedGroup;
  function openGroup(group) {
    expandedGroup = group;
    for (const item of groups) {
      item.querySelector("button").setAttribute("aria-expanded", item === group);
      item.querySelector(".nav-panel").inert = !mobile.matches && item !== group;
    }
  }
  for (const group of groups) {
    const trigger = group.querySelector("button");
    const items = [...group.querySelectorAll("a")];
    trigger.onclick = () => openGroup(trigger.getAttribute("aria-expanded") === "true" ? null : group);
    group.onkeydown = event => {
      if (mobile.matches) return;
      if (event.key === "Escape") {
        openGroup(null);
        trigger.focus();
      }
      if (!["ArrowUp", "ArrowDown"].includes(event.key)) return;
      event.preventDefault();
      openGroup(group);
      const i = items.indexOf(event.target);
      const next = event.key === "ArrowDown" ? (i + 1) % items.length : (i <= 0 ? items.length : i) - 1;
      items[next].focus();
    };
  }
  document.addEventListener("click", event => {
    if (expandedGroup && !event.target.closest(".nav-group > button")) openGroup(null);
    if (header.classList.contains("menu-open") && !event.target.closest("#explore, #theme")) setMenu(false);
  });
  document.addEventListener("focusin", event => {
    if (expandedGroup && !expandedGroup.contains(event.target)) openGroup(null);
    if (header.classList.contains("menu-open") && !header.contains(event.target)) setMenu(false);
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && header.classList.contains("menu-open")) {
      setMenu(false);
      explore.focus();
    }
  });
  function adaptMenu() {
    // Keep keyboard traversal in the same order as the visible controls.
    if (mobile.matches) explore.before(quick, theme);
    else menu.after(theme, quick);
    setMenu(false);
    openGroup(null);
    scheduleUpdate();
  }

  // Measure again when panels, disclosures or loaded previews move the sections.
  let active;
  function updateSection() {
    const line = header.offsetHeight + Math.min(120, innerHeight * .18);
    const distance = document.documentElement.scrollHeight - innerHeight;
    const atEnd = scrollY >= distance - 2;
    const fraction = atEnd ? 1 : Math.max(0, scrollY / distance);
    const index = atEnd ? links.length - 1 : targets.findLastIndex(target => target.getBoundingClientRect().top <= line);
    const section = links[Math.max(0, index)];
    const link = !mobile.matches && section === downloads ? quick : section;
    if (link !== active) {
      active?.removeAttribute("aria-current");
      link.setAttribute("aria-current", "location");
      currentSection.textContent = ({ "#architecture": "Architecture", "#config": "Config", "#docs": "Docs", "#releases": "Releases" })[section.hash] || section.textContent;
      active = link;
    }
    if (!mobile.matches) {
      const anchor = link.closest(".nav-group") || link;
      indicator.style.opacity = link === quick ? "0" : "1";
      if (link !== quick) {
        indicator.style.width = anchor.offsetWidth + "px";
        indicator.style.transform = "translateX(" + anchor.offsetLeft + "px)";
      }
    }
    header.classList.toggle("scrolled", scrollY > 8);
    progress.style.transform = "scaleX(" + fraction + ")";
    returnTop.hidden = scrollY < innerHeight || atEnd;
    returnTop.style.setProperty("--read", Math.round(fraction * 360) + "deg");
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
  mobile.addEventListener("change", adaptMenu);
  adaptMenu();
  const sizes = new ResizeObserver(scheduleUpdate);
  sizes.observe(document.querySelector(".section-links"));
  sizes.observe(document.querySelector("main"));
  sizes.observe(document.querySelector("footer"));
  window.addEventListener("pageshow", scheduleUpdate);
  updateSection();

  const journey = document.querySelector(".journey");
  const flow = journey.querySelector(".stages");
  const stages = [...flow.querySelectorAll("button")];
  const next = document.getElementById("next-stage");
  const previous = document.getElementById("prev-stage");
  const play = document.getElementById("play-tour");
  const motion = document.getElementById("motion-toggle");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  // Keep content visible by default. Stagger only elements entering together.
  if (!reduced.matches && "IntersectionObserver" in window) {
    function clearEntrance(event) {
      if (event.animationName !== "settle") return;
      event.target.classList.remove("arriving");
      event.target.style.removeProperty("--stagger");
    }
    document.addEventListener("animationend", clearEntrance);
    document.addEventListener("animationcancel", clearEntrance);
    const entrances = new IntersectionObserver(entries => {
      let delay = 0;
      for (const entry of entries) {
        if (!entry.isIntersecting) continue;
        entrances.unobserve(entry.target);
        if (entry.boundingClientRect.top < header.offsetHeight || reduced.matches) continue;
        entry.target.style.setProperty("--stagger", Math.min(delay, 180) + "ms");
        entry.target.classList.add("arriving");
        delay += 60;
      }
    });
    document.querySelectorAll(`
      .section-title, .packages, #verify, .tour > .eyebrow, .tour-heading,
      .views, .preview-stage, .sandbox, .learn > .eyebrow, .learn > h2, .learn > p,
      .flow-heading, .journey, .lab, .builder, .feature-card, .history-heading, .archive,
      .guides, .faq-heading, .faq-layout, .footer-head, .link-group, .footer-base
    `).forEach(element => entrances.observe(element));
  }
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
      label: "Distinct destination ports", units: "ports in 10 seconds", max: 30, thresholds: [15],
      series: [13, 14, 15, 17, 20, 23, 24, 19, 14, 10, 7, 5, 4, 7, 8, 6, 5, 7, 9, 11, 8, 9, 11, 12],
      boundary: "15 or more", severity: n => n >= 15 ? "High" : "",
      explanation: "VIPER counts distinct ports reached by TCP SYN packets from one source to one host. A separate rule checks for one service across many hosts."
    },
    {
      label: "UDP packet rate", units: "packets per second", max: 250, thresholds: [100, 200],
      series: [165, 187, 205, 231, 216, 158, 72, 41, 28, 34, 47, 55, 45, 31, 56, 72, 78, 69, 75, 91, 112, 135, 125, 140],
      boundary: "100 high · 200 critical", severity: n => n >= 200 ? "Critical" : n >= 100 ? "High" : "",
      explanation: "Each source has a one-second window. VIPER measures UDP, ICMP and TCP SYN rates separately. At twice the configured threshold the severity becomes critical."
    },
    {
      label: "Distinct connection attempts", units: "attempts in 30 seconds", max: 20, thresholds: [10],
      series: [11, 12, 13, 14, 14, 15, 14, 13, 12, 10, 9, 8, 8, 6, 4, 3, 2, 3, 4, 5, 6, 8, 9, 10],
      boundary: "10 or more", severity: n => n >= 10 ? "High" : "",
      explanation: "VIPER groups attempts by source, destination and monitored service. It filters out retransmissions. Check the host logs to confirm authentication outcomes."
    },
    {
      label: "Packet size deviation", units: "standard deviations", max: 6, step: 0.1, thresholds: [3],
      series: [1.1, .6, 3, 4.8, .8, 1.4, .4, .9, 1.5, 1.2, .7, 2, 5.2, .7, .2, 1.6, .8, .4, 1.3, 2, .6, 1.1, 2.3, 3.5],
      boundary: "Above 3", severity: n => n > 3 ? "Medium" : "",
      explanation: "After at least 20 trusted samples, VIPER compares packet size with the source’s rolling 60-second baseline. Flagged outliers stay out of the baseline."
    }
  ];
  const choices = document.querySelectorAll(".rules button");
  const slider = document.getElementById("sample");
  const experiment = document.querySelector(".experiment");
  const severity = document.getElementById("severity");
  let example;
  const lab = document.querySelector(".lab");
  const plot = lab.querySelector("canvas");
  const context = plot.getContext("2d");
  const run = document.getElementById("run-signal");
  const reset = document.getElementById("reset-signal");
  const rows = 24;
  let samples = [];
  let heights = Array(rows).fill(0);
  let position = 0;
  let playback;
  let drawFrame;
  let angle = 0;
  let targetAngle = 0;
  let inspected = -1;
  let width, height;
  let palette;

  // Project each sample as a column with a shared vertical scale.
  function face(points, color, opacity) {
    context.globalAlpha = opacity;
    context.fillStyle = color;
    context.beginPath();
    for (const [x, y] of points) context.lineTo(x, y);
    context.fill();
  }

  function draw() {
    drawFrame = undefined;
    if (!context || !width || !height) return;
    const ease = reduced.matches ? 1 : .18;
    angle += (targetAngle - angle) * ease;
    let moving = Math.abs(targetAngle - angle) > .002;
    const unit = (width - 56) / rows;
    const dx = unit * (.45 + angle * .25);
    const dy = unit * (.48 - angle * .1);
    const floor = height - 22;
    const range = floor - 32 - dy;
    context.clearRect(0, 0, width, height);
    context.globalAlpha = 1;
    context.lineWidth = 1;
    context.strokeStyle = palette.line;
    context.beginPath();
    for (let i = 0; i <= rows; i++) {
      const x = 12 + i * unit;
      context.moveTo(x - dx, floor + dy);
      context.lineTo(x + dx * 2, floor - dy * 2);
    }
    for (let i = 0; i <= 4; i++) {
      const y = floor - dy - range * i / 4;
      context.moveTo(12 + dx, y);
      context.lineTo(width - 44 + dx, y);
    }
    context.stroke();

    for (let i = 0; i < rows; i++) {
      const value = samples[i];
      const target = value / example.max;
      heights[i] += (target - heights[i]) * ease;
      if (Math.abs(heights[i] - target) > .0005) moving = true;
      const x = 12 + i * unit;
      const right = x + unit * .64;
      const y = floor - heights[i] * range;
      const color = palette[example.severity(value) || "Normal"];
      const focus = inspected === i || (inspected < 0 && i === rows - 1);
      const fill = context.createLinearGradient(0, y, 0, floor + 1);
      fill.addColorStop(0, color);
      fill.addColorStop(1, color + "35");
      face([[x,y],[right,y],[right,floor],[x,floor]], fill, focus ? 1 : .76);
      face([[right,y],[right+dx,y-dy],[right+dx,floor-dy],[right,floor]], color, focus ? .7 : .27);
      face([[x,y],[x+dx,y-dy],[right+dx,y-dy],[right,y]], color, 1);
    }

    context.globalAlpha = 1;
    context.font = "600 12px Consolas, monospace";
    context.strokeStyle = context.fillStyle = palette.label;
    context.setLineDash([4, 5]);
    for (const threshold of example.thresholds) {
      const y = floor - range * threshold / example.max;
      context.beginPath();
      context.moveTo(9, y);
      context.lineTo(width - 37, y);
      context.stroke();
      context.fillText(threshold, width - 31, y + 4);
    }
    context.setLineDash([]);
    if (inspected >= 0) {
      const x = 12 + (inspected + .32) * unit;
      const y = floor - heights[inspected] * range - dy - 6;
      context.textAlign = "center";
      context.fillText(samples[inspected], Math.max(18, x), y);
      context.textAlign = "left";
    }
    if (moving) requestDraw();
  }
  function requestDraw() {
    if (drawFrame === undefined) drawFrame = requestAnimationFrame(draw);
  }
  function sizePlot() {
    if (!context) return;
    width = plot.clientWidth;
    height = plot.clientHeight;
    const ratio = Math.min(devicePixelRatio, 2);
    plot.width = Math.round(width * ratio);
    plot.height = Math.round(height * ratio);
    context.scale(ratio, ratio);
    const style = getComputedStyle(lab);
    palette = {};
    for (const key of ["Normal", "High", "Critical", "Medium", "line", "label"]) {
      palette[key] = style.getPropertyValue("--" + key).trim();
    }
    requestDraw();
  }
  new ResizeObserver(sizePlot).observe(plot);
  new MutationObserver(sizePlot).observe(document.documentElement, { attributeFilter: ["data-theme"] });
  plot.onpointermove = event => {
    const x = event.clientX - plot.getBoundingClientRect().left;
    targetAngle = reduced.matches ? 0 : (x / width - .5) * 2;
    inspected = Math.floor((x - 12) / (width - 56) * rows);
    if (inspected < 0 || inspected >= rows) inspected = -1;
    requestDraw();
  };
  plot.onpointerleave = () => {
    inspected = -1;
    targetAngle = 0;
    requestDraw();
  };

  function stopSimulation() {
    clearInterval(playback);
    playback = undefined;
    setControl(run, "Run simulation", "play");
  }
  function advance() {
    position = (position + 1) % example.series.length;
    samples.shift();
    slider.value = example.series[position];
    updateMeter();
  }
  run.onclick = () => {
    if (playback) return stopSimulation();
    setControl(run, "Pause", "pause");
    advance();
    playback = setInterval(advance, 950);
  };
  reset.onclick = () => {
    stopSimulation();
    selectExample(examples.indexOf(example));
  };
  new IntersectionObserver(([entry]) => {
    if (!entry.isIntersecting) stopSimulation();
  }).observe(lab);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) stopSimulation();
  });

  function updateMeter() {
    const value = slider.valueAsNumber;
    const level = example.severity(value);
    experiment.dataset.level = level;
    samples[rows - 1] = value;
    requestDraw();
    document.getElementById("count").textContent = value;
    const result = level ? level + " severity" : "No alert";
    if (severity.textContent !== result) severity.textContent = result;
    slider.setAttribute("aria-valuetext", value + " " + example.units + ", " + severity.textContent);
  }
  function selectExample(index) {
    const previousIndex = examples.indexOf(example);
    example = examples[index];
    samples = example.series.slice();
    position = samples.length - 1;
    inspected = -1;
    lab.style.setProperty("--rule", index);
    if (!reduced.matches && previousIndex !== index) {
      experiment.getAnimations().forEach(animation => animation.cancel());
      experiment.animate([
        { opacity: .35, transform: "perspective(800px) rotateY(" + (index > previousIndex ? 9 : -9) + "deg) translateY(8px)" },
        { opacity: 1, transform: "none" }
      ], { duration: 390, easing: "ease-out" });
    }
    choices.forEach((button, i) => button.setAttribute("aria-pressed", i === index));
    slider.max = example.max;
    slider.step = example.step || 1;
    slider.value = samples[position];
    experiment.querySelector("label").textContent = example.label;
    document.getElementById("units").textContent = example.units;
    document.getElementById("boundary").textContent = example.boundary;
    document.getElementById("maximum").textContent = example.max;
    document.getElementById("explanation").textContent = example.explanation;
    updateMeter();
  }
  choices.forEach((button, i) => {
    button.onclick = () => {
      if (example !== examples[i]) selectExample(i);
    };
    button.onkeydown = event => {
      const keys = { ArrowRight: 1, ArrowDown: 1, ArrowLeft: -1, ArrowUp: -1 };
      if (!Object.hasOwn(keys, event.key)) return;
      event.preventDefault();
      const target = (i + keys[event.key] + choices.length) % choices.length;
      choices[target].focus();
      selectExample(target);
    };
  });
  slider.oninput = () => {
    stopSimulation();
    updateMeter();
  };
  selectExample(0);

  function expand(toggle, open) {
    toggle.nextElementSibling.inert = !open;
    toggle.setAttribute("aria-expanded", open);
  }
  for (const toggle of document.querySelectorAll(".feature-card .disclosure button")) {
    toggle.onclick = () => expand(toggle, toggle.nextElementSibling.inert);
  }

  const search = document.getElementById("faq-query");
  const clearSearch = document.getElementById("faq-clear");
  const expandAll = document.getElementById("faq-expand");
  const filters = document.querySelectorAll(".faq-topics button");
  const questions = [...document.querySelectorAll(".faq .disclosure")].map(item => ({
    item,
    toggle: item.querySelector("button"),
    title: item.querySelector("button").textContent.toLowerCase(),
    text: item.textContent.toLowerCase(),
    expanded: false,
  }));
  let topic = "all";
  let results = questions;

  function updateExpandLabel() {
    const allOpen = results.every(({ toggle }) => !toggle.nextElementSibling.inert);
    expandAll.textContent = allOpen ? "Collapse all" : "Expand all";
  }
  function filterQuestions() {
    const terms = search.value.toLowerCase().trim().split(/\s+/).filter(Boolean);
    const matches = questions.filter(({ text }) => terms.every(term => text.includes(term)));
    for (const button of filters) {
      const key = button.dataset.topic;
      button.setAttribute("aria-pressed", key === topic);
      button.querySelector("span").textContent = key === "all" ? matches.length :
        matches.filter(({ item }) => item.dataset.topic === key).length;
    }
    results = matches.filter(({ item }) => topic === "all" || item.dataset.topic === topic);
    for (const entry of questions) {
      entry.item.hidden = !results.includes(entry);
      // Reveal matches in the answer while preserving manual choices when search clears.
      const answerMatch = terms.some(term => !entry.title.includes(term));
      expand(entry.toggle, entry.expanded || (!entry.item.hidden && answerMatch));
    }
    document.getElementById("faq-count").textContent = results.length
      ? results.length + (results.length === 1 ? " question" : " questions")
      : "No matching questions";
    document.querySelector(".faq-empty").hidden = results.length > 0;
    expandAll.hidden = !results.length;
    clearSearch.hidden = !search.value;
    updateExpandLabel();
  }
  function setExpanded(entry, open) {
    entry.expanded = open;
    expand(entry.toggle, open);
  }
  for (const entry of questions) {
    entry.toggle.onclick = () => {
      setExpanded(entry, entry.toggle.nextElementSibling.inert);
      updateExpandLabel();
    };
  }
  expandAll.onclick = () => {
    const open = results.some(({ toggle }) => toggle.nextElementSibling.inert);
    results.forEach(entry => setExpanded(entry, open));
    updateExpandLabel();
  };
  for (const button of filters) {
    button.onclick = () => {
      topic = button.dataset.topic;
      filterQuestions();
    };
  }
  search.oninput = filterQuestions;
  clearSearch.onclick = () => {
    search.value = "";
    filterQuestions();
    search.focus();
  };
  document.getElementById("faq-reset").onclick = () => {
    topic = "all";
    clearSearch.click();
  };
  filterQuestions();
})();
