(() => {
  const root = document.getElementById("playground");
  const get = selector => root.querySelector(selector);
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const play = get("#replay-play");
  const speed = get("#replay-speed");
  const seek = get("#replay-seek");
  const plot = get(".replay-plot");
  const mix = root.querySelectorAll(".replay-mix div");
  const decisions = root.querySelectorAll(".case-actions button");
  const feedback = get("#case-feedback");
  const events = get("#case-events");
  const sequence = get("#case-sequence");
  const next = get("#case-next");
  const cases = [
    {
      time: 12, name: "Port scan", level: "High", source: "10.0.4.12", target: "10.0.8.20",
      rule: "TCP SYN packets reached 18 distinct ports in 10 seconds. The rule triggers at 15.",
      context: "Inventory identifies the source as the audit scanner. Its approved maintenance window covers this server and time.",
      events: [[2, "Scheduled audit starts for the server subnet."], [12, "The sensor records 18 distinct destination ports."], [16, "The scanner moves to the next approved host."]],
      escalate: false,
      reason: "The source, target and time match the approved scan. Document the match and keep monitoring for activity outside that scope."
    },
    {
      time: 31, name: "UDP flood", level: "Critical", source: "192.0.2.44", target: "10.0.8.53:53",
      rule: "One source sent 236 UDP packets in a second. The high threshold is 100 and the critical threshold is 200.",
      context: "The DNS server reports rising latency. No load test is scheduled and the source is unfamiliar.",
      events: [[28, "DNS health check completes in 16 ms."], [31, "236 packets arrive from the same source."], [33, "DNS health check takes 410 ms."]],
      escalate: true,
      reason: "The burst coincides with service degradation. Preserve the packet sample and ask network operations to check DNS health and source attribution."
    },
    {
      time: 49, name: "Repeated SSH attempts", level: "High", source: "10.0.4.87", target: "10.0.8.20:22",
      rule: "12 distinct connection attempts in 30 seconds crossed the threshold of 10. Retransmissions are excluded.",
      context: "The source is a finance workstation with no approved administrative role. Authentication results are unavailable.",
      events: [[20, "First SSH connection from the workstation."], [49, "The sensor groups 12 distinct attempts."], [53, "The host log collector reports a gap in coverage."]],
      escalate: true,
      reason: "The access pattern warrants investigation. Check SSH authentication logs and the workstation owner before drawing conclusions about login success."
    }
  ];
  const stamp = t => t === 60 ? "01:00" : "00:" + String(t).padStart(2, "0");
  // Fixed samples keep the chart, packet totals and evidence reproducible on every replay.
  const samples = Array.from({ length: 61 }, (_, t) => {
    const peak = (at, width, height) => Math.round(height * Math.max(0, 1 - Math.abs(t - at) / width));
    const counts = [
      39 + (t * 17 % 29) + peak(12, 4, 55) + peak(49, 5, 42),
      14 + (t * 7 % 13) + peak(31, 3, 236),
      2 + t * 3 % 8
    ];
    return { counts, total: counts.reduce((a, b) => a + b) };
  });
  const peak = Math.max(...samples.map(sample => sample.total));
  const y = t => 118 - samples[t].total * 108 / peak;
  const path = samples.map((_, t) => (t ? "L" : "M") + t * 10 + " " + y(t)).join(" ");
  get("#replay-line").setAttribute("d", path);
  get("#replay-area").setAttribute("d", path + " L600 120 H0 Z");

  let current = 0;
  let playing = !reduced.matches;
  let visible = false;
  let timer;
  const topology = window.createViperTopology?.(root, cases, inspect, () => {
    playing = false;
    sync();
  });
  const answers = new Map();
  const rows = cases.map((item, index) => {
    const row = document.createElement("button");
    row.className = item.level.toLowerCase();
    for (const [tag, text] of [["b", item.name], ["time", stamp(item.time)], ["span", item.source], ["em", item.level]]) {
      const node = document.createElement(tag);
      node.textContent = text;
      row.append(node);
    }
    const marker = document.createElement("button");
    marker.className = row.className;
    marker.style.left = item.time / 60 * 100 + "%";
    marker.style.top = y(item.time) / 120 * 100 + "%";
    marker.title = item.name + " · " + stamp(item.time);
    marker.setAttribute("aria-label", "Investigate " + marker.title);
    row.onclick = marker.onclick = () => inspect(index);
    plot.append(marker);
    get("#replay-alerts").append(row);
    return { row, marker };
  });

  function assessment() {
    const item = cases[current];
    const answer = answers.get(current);
    decisions.forEach((button, i) => button.setAttribute("aria-pressed", answer === Boolean(i)));
    rows.forEach(({row}, i) => {
      row.querySelector("em").textContent = answers.has(i) ? "Reviewed" : cases[i].level;
    });
    get("#review-count").textContent = answers.size + " / " + cases.length + " reviewed";
    feedback.textContent = answer === undefined ? "" :
      (answer === item.escalate ? "Supported by the evidence. " : "Reconsider this decision. ") + item.reason;
    next.hidden = answer === undefined;
    next.firstChild.textContent = answers.size === cases.length ? "Review again " : "Next alert ";
  }

  function showCase(index) {
    const item = cases[index];
    current = index;
    rows.forEach(({row, marker}, i) => {
      row.setAttribute("aria-pressed", i === index);
      marker.setAttribute("aria-pressed", i === index);
    });
    get("#case-time").textContent = item.level + " · " + stamp(item.time);
    get("#case-name").textContent = item.name;
    get("#case-route").textContent = item.source + " → " + item.target;
    get("#case-rule").textContent = item.rule;
    get("#case-context").textContent = item.context;
    events.setAttribute("aria-expanded", "false");
    sequence.inert = true;
    sequence.firstElementChild.replaceChildren(...item.events.map(([time, text]) => {
      const entry = document.createElement("li");
      const label = document.createElement("time");
      label.textContent = stamp(time);
      entry.append(label, text);
      return entry;
    }));
    assessment();
    if (!reduced.matches) get(".replay-case").animate([
      { opacity: .5, transform: "translateX(9px)" }, { opacity: 1, transform: "none" }
    ], {duration: 320, easing: "ease-out"});
  }

  function render(t) {
    topology?.update(t, samples[t]);
    seek.value = t;
    seek.setAttribute("aria-valuetext", t + " seconds");
    get("#replay-time").textContent = stamp(t) + " / 01:00";
    get("#replay-rate").textContent = samples[t].total + " pkt/s";
    get("#replay-clip rect").setAttribute("width", t * 10);
    get(".replay-cursor").style.left = t / 60 * 100 + "%";
    mix.forEach((bar, i) => {
      const count = samples[t].counts[i];
      bar.querySelector("b").textContent = count + " pkt/s";
      bar.querySelector("i").style.setProperty("--portion", count / samples[t].total);
    });
  }

  function sync() {
    clearInterval(timer);
    play.querySelector("span").textContent = playing ? "Pause" : "Play";
    play.querySelector("use").setAttribute("href", "icons.svg#" + (playing ? "pause" : "play"));
    const running = visible && playing && !document.hidden;
    topology?.play(running, Number(speed.value));
    if (!running) return;
    timer = setInterval(() => {
      const t = Number(seek.value) + 1;
      render(t);
      const index = cases.findIndex(item => item.time === t);
      if (index >= 0) showCase(index);
      if (t === 60) {
        playing = false;
        sync();
      }
    }, 1000 / Number(speed.value));
  }

  function inspect(index, viewRoute = false) {
    playing = false;
    sync();
    topology?.overview();
    render(cases[index].time);
    showCase(index);
    if (viewRoute) {
      get("#map-left").focus({ preventScroll: true });
      get(".network-map").scrollIntoView({ block: "start" });
      return;
    }
    get("#case-name").focus({ preventScroll: true });
    const bounds = get(".replay-case").getBoundingClientRect();
    if (bounds.bottom > innerHeight || bounds.top < 90) {
      get(".replay-case").scrollIntoView({ block: "nearest" });
    }
  }

  get("#case-route-view").onclick = () => inspect(current, true);
  events.onclick = () => {
    playing = false;
    sync();
    sequence.inert = !sequence.inert;
    events.setAttribute("aria-expanded", !sequence.inert);
  };
  decisions.forEach((button, i) => {
    button.onclick = () => {
      playing = false;
      sync();
      answers.set(current, Boolean(i));
      assessment();
    };
  });
  next.onclick = () => {
    if (answers.size === cases.length) answers.clear();
    inspect(cases.findIndex((_, i) => !answers.has(i)));
  };
  play.onclick = () => {
    if (seek.value === "60") {
      render(0);
      showCase(0);
    }
    playing = !playing;
    sync();
  };
  speed.onchange = sync;
  seek.oninput = () => {
    playing = false;
    sync();
    const t = Number(seek.value);
    render(t);
    const index = Math.max(0, cases.findLastIndex(item => item.time <= t));
    if (index !== current) showCase(index);
  };
  get("#replay-reset").onclick = () => {
    topology?.reset();
    answers.clear();
    playing = false;
    speed.value = "1";
    sync();
    render(0);
    showCase(0);
  };
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    sync();
  }).observe(get(".replay-visuals"));
  document.addEventListener("visibilitychange", sync);
  reduced.addEventListener("change", () => {
    if (reduced.matches) playing = false;
    sync();
  });
  render(cases[0].time);
  showCase(0);
  sync();
})();
