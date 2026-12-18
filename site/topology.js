// The topology shares the Playground's sample clock and alert records. No discovery or network I/O.
window.createViperTopology = function (root, cases, inspect, pause) {
  const get = selector => root.querySelector(selector);
  const space = get("#map-space");
  const canvas = space.querySelector("canvas");
  const ctx = canvas.getContext("2d");
  const spin = get("#map-spin");
  const clear = get("#map-clear");
  const details = get("#map-details");
  const links = get("#map-links");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const targets = cases.map(item => item.target.split(":")[0]);
  const devices = [
    ["Gateway", "10.0.4.1", "layers", "Routes traffic between the client and server networks."],
    ["App server", targets[0], "database", "Application server with SSH access for administrators."],
    ["DNS", targets[1], "radio", "DNS resolver serving the internal network."],
    ["Client", "10.0.4.32", "inbox", "Office client using the application and DNS servers."],
    ["Scanner", cases[0].source, "settings-2", "Audit scanner with an approved maintenance window."],
    ["External", cases[1].source, "activity", "External host outside the managed inventory."],
    ["Finance", cases[2].source, "chart-no-axes-combined", "Finance workstation with no approved administrative role."]
  ].map(([name, ip, icon, description], i) => {
    const button = document.createElement("button");
    const svg = get("#map-left svg").cloneNode(true);
    svg.querySelector("use").setAttribute("href", "icons.svg#" + icon);
    const label = document.createElement("span");
    label.textContent = name;
    button.append(svg, label);
    button.title = name + " · " + ip;
    button.setAttribute("aria-label", button.title);
    button.onclick = () => {
      pause();
      selected = selected === i ? null : i;
      describe();
      draw();
    };
    space.append(button);
    return { name, ip, description, button };
  });
  const initial = -.42;
  let width, height, palette, active = -1, selected = null, observing = false;
  let angle = initial, goal = initial, rotating = !reduced.matches;
  let running = false, onscreen = false, speed = 1, phase = 0, rate = 0;
  let frame, previous = 0, drag;

  function describe() {
    const device = devices[selected];
    const alert = cases[active];
    const title = document.createElement("b");
    const address = document.createElement("code");
    const note = document.createElement("p");
    title.textContent = device?.name ?? (observing ? "Route under review" : alert?.name ?? "Routine traffic");
    address.textContent = device?.ip ?? (alert ? alert.source + " → " + alert.target : "7 devices · 6 links");
    note.textContent = device?.description ?? (observing ? alert.events[0][1] : alert?.rule ?? "Select a device to pause the replay and inspect its activity. Drag the map to rotate.");
    details.replaceChildren(title, address, note);
    clear.hidden = !device;
    links.replaceChildren();
    cases.forEach((item, i) => {
      if (device ? selected !== 0 && ![item.source, targets[i]].includes(device.ip) : i !== active) return;
      const link = document.createElement("button");
      link.textContent = "00:" + item.time + " · " + item.name + " →";
      link.onclick = () => inspect(i);
      links.append(link);
    });
    if (device && !links.children.length) links.textContent = "No alerts in this replay.";
    devices.forEach(({ button, ip }, i) => {
      button.setAttribute("aria-pressed", i === selected);
      const involved = alert && (ip === alert.source || ip === targets[active] || i === 0);
      button.dataset.risk = involved ? (observing ? "Observed" : alert.level) : "";
    });
    if (!reduced.matches) details.animate([{ opacity: .45, transform: "translateY(6px)" }, { opacity: 1, transform: "none" }], {duration: 260});
  }

  // Rotate the ground plane around the vertical axis, then project it through a tilted camera.
  function project(x, z) {
    const side = x * Math.cos(angle) - z * Math.sin(angle);
    const depth = z * Math.cos(angle) + x * Math.sin(angle);
    const scale = 1 / (1 - .12 * depth);
    return {
      x: width / 2 + side * (width * .5 - 51) * scale,
      y: height * .435 + depth * height * .327 * scale,
      scale
    };
  }

  function draw() {
    if (!width || !height) return;
    ctx.clearRect(0, 0, width, height);
    ctx.beginPath();
    for (let i = -8; i <= 8; i++) {
      const n = i / 5;
      for (const [a, b] of [[project(n,-1.6),project(n,1.6)], [project(-1.6,n),project(1.6,n)]]) {
        ctx.moveTo(a.x, a.y + 20);
        ctx.lineTo(b.x, b.y + 20);
      }
    }
    ctx.strokeStyle = palette.line;
    ctx.globalAlpha = .4;
    ctx.lineWidth = .8;
    ctx.stroke();
    ctx.globalAlpha = 1;
    const hub = project(0, 0);
    devices.forEach(({button}, i) => {
      const theta = (i - 1) * Math.PI / 3;
      const x = i ? Math.cos(theta) : 0;
      const z = i ? Math.sin(theta) : 0;
      const p = i ? project(x,z) : hub;
      button.style.transform = "translate(" + p.x + "px," + p.y + "px) translate(-50%,-22px) scale(" + p.scale + ")";
      const risk = button.dataset.risk;
      const color = palette[risk] || palette.normal;
      // Project both faces of a hexagonal base onto the same plane as the grid.
      const radius = Math.min(.28, 42 / (width * .5 - 51));
      ctx.strokeStyle = color;
      ctx.lineWidth = 1;
      for (const level of [22, 16]) {
        ctx.beginPath();
        for (let side = 0; side < 6; side++) {
          const a = side * Math.PI / 3;
          const v = project(x + Math.cos(a) * radius, z + Math.sin(a) * radius);
          ctx.lineTo(v.x, v.y + level * v.scale);
        }
        ctx.closePath();
        ctx.globalAlpha = .09;
        ctx.fillStyle = color;
        ctx.fill();
        ctx.globalAlpha = selected === i || risk ? .68 : .35;
        ctx.stroke();
      }
      ctx.globalAlpha = 1;
      if (!i) return;
      const inbound = i >= 3;
      const from = inbound ? p : hub;
      const to = inbound ? hub : p;
      const arc = Math.min(39, width * .055);
      const midX = (from.x + to.x) / 2;
      const midY = (from.y + to.y) / 2 - arc;
      ctx.beginPath();
      ctx.moveTo(from.x, from.y);
      ctx.quadraticCurveTo(midX, midY, to.x, to.y);
      ctx.strokeStyle = color;
      ctx.globalAlpha = risk ? .95 : .46;
      ctx.lineWidth = risk || selected === i ? 2.5 : 1.3;
      ctx.stroke();
      ctx.globalAlpha = 1;
      const count = risk ? (risk === "Critical" ? 9 : 5) : Math.min(3, 1 + Math.floor(rate / 105));
      ctx.fillStyle = color;
      for (let k = 0; k < count; k++) {
        const t = (phase * (risk ? .8 : .45) + k / count + i * .17) % 1;
        const x = from.x + (to.x - from.x) * t;
        const y = from.y + (to.y - from.y) * t - 2 * arc * t * (1 - t);
        ctx.beginPath();
        ctx.arc(x, y, risk ? 3.3 : 2.4, 0, Math.PI * 2);
        ctx.fill();
      }
    });
  }

  function tick(now) {
    frame = null;
    const dt = Math.min(.06, (now - previous) / 1000);
    previous = now;
    if (running && !reduced.matches) {
      phase += dt * speed;
      if (rotating && !drag && !space.querySelector("button:hover, button:focus-visible")) goal += dt * .12;
    }
    angle += (goal - angle) * (1 - Math.exp(-10 * dt));
    draw();
    schedule();
  }
  function schedule() {
    if (frame || !onscreen || reduced.matches || (!running && Math.abs(goal-angle) < .001)) return;
    frame = requestAnimationFrame(tick);
  }
  function rotate(auto, delta = 0) {
    rotating = auto;
    spin.setAttribute("aria-pressed", auto);
    goal += delta;
    if (reduced.matches) angle = goal;
    draw();
    schedule();
  }
  spin.onclick = () => rotate(!rotating);
  get("#map-left").onclick = () => rotate(false, -Math.PI / 6);
  get("#map-right").onclick = () => rotate(false, Math.PI / 6);
  clear.onclick = () => {
    devices[selected].button.focus({preventScroll:true});
    selected = null;
    describe();
    draw();
  };
  space.onpointerdown = e => {
    if (e.button || e.target.closest("button")) return;
    drag = { x: e.clientX, angle, id: e.pointerId };
    space.setPointerCapture(e.pointerId);
  };
  space.onpointermove = e => {
    if (drag?.id !== e.pointerId) return;
    goal = drag.angle + (e.clientX - drag.x) * Math.PI * 2 / width;
    angle = goal;
    rotate(false);
  };
  space.onlostpointercapture = () => drag = null;

  function resize() {
    width = space.clientWidth;
    height = space.clientHeight;
    const ratio = Math.min(devicePixelRatio, 2);
    canvas.width = width * ratio;
    canvas.height = height * ratio;
    ctx.setTransform(ratio, 0, 0, ratio, 0, 0);
    const css = getComputedStyle(space);
    palette = {normal:css.getPropertyValue("--accent"), Observed:css.getPropertyValue("--observed"), High:css.getPropertyValue("--warn"),
      Critical:css.getPropertyValue("--critical"), line:css.getPropertyValue("--line")};
    draw();
  }
  new ResizeObserver(resize).observe(space);
  new MutationObserver(resize).observe(document.documentElement, {attributes:true, attributeFilter:["data-theme"]});
  new IntersectionObserver(([entry]) => {
    onscreen = entry.isIntersecting;
    schedule();
  }).observe(space);
  reduced.addEventListener("change", () => rotate(!reduced.matches));
  resize();
  rotate(rotating);
  describe();
  return {
    overview() {
      if (selected === null) return;
      selected = null;
      describe();
    },
    update(t, sample, scenario, stage) {
      rate = sample.total;
      phase = t;
      const index = scenario < 0 ? cases.findIndex(item => t >= item.time && t < item.time + 4)
        : stage === 0 ? -1 : scenario;
      const beforeAlert = scenario >= 0 && stage === 1;
      if (active !== index || observing !== beforeAlert) {
        active = index;
        observing = beforeAlert;
        describe();
      }
      draw();
    },
    play(enabled, multiplier) {
      if (running && !enabled && rotating) goal = angle;
      running = enabled;
      speed = multiplier;
      schedule();
    },
    reset() {
      selected = null;
      goal = initial;
      rotate(!reduced.matches);
      describe();
    }
  };
};
