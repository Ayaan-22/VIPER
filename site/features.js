(() => {
  const features = document.getElementById("features");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const find = selector => features.querySelector(selector);

  // Measure the stationary wrapper so the rotation never feeds back into the pointer position.
  for (const card of features.querySelectorAll(".feature-card")) {
    const surface = card.querySelector(".feature-surface");
    card.onpointermove = event => {
      if (event.pointerType !== "mouse" || reduced.matches) return;
      const rect = card.getBoundingClientRect();
      const x = (event.clientX - rect.left) / rect.width;
      const y = (event.clientY - rect.top) / rect.height;
      surface.style.setProperty("--mx", x * 100 + "%");
      surface.style.setProperty("--my", y * 100 + "%");
      surface.style.setProperty("--turn", (x - .5) * 10 + "deg");
      surface.style.setProperty("--tilt", (.5 - y) * 9 + "deg");
    };
    card.onpointerleave = () => surface.removeAttribute("style");
  }

  function bars(parent, count) {
    return Array.from({ length: count }, () => parent.appendChild(document.createElement("i")));
  }

  const rates = [84, 90, 72, 105, 134, 110, 82, 76, 90, 71, 125, 148, 86, 73, 101, 118, 134, 104, 82, 70, 89, 122, 115, 98];
  const history = rates.slice();
  const chart = bars(find(".spark"), history.length);
  const feed = find("#feed");
  let timer;
  let position = 0;
  function renderTraffic() {
    const rate = history.at(-1);
    const lost = Math.max(0, rate - 200);
    find("#packet-rate").textContent = rate + " packets/s";
    find("#loss").textContent = lost + " dropped";
    find("#loss").classList.toggle("warn", lost > 0);
    chart.forEach((bar, index) => {
      bar.style.height = history[index] / 2.5 + "%";
      bar.classList.toggle("spike", history[index] > 200);
    });
  }
  function sample(value) {
    history.shift();
    history.push(value);
    renderTraffic();
  }
  function stop() {
    clearInterval(timer);
    timer = undefined;
    feed.querySelector("span").textContent = "Run feed";
    feed.querySelector("use").setAttribute("href", "icons.svg#play");
  }
  feed.onclick = () => {
    if (timer) return stop();
    feed.querySelector("span").textContent = "Pause";
    feed.querySelector("use").setAttribute("href", "icons.svg#pause");
    timer = setInterval(() => {
      sample(rates[position]);
      position = (position + 1) % rates.length;
    }, 850);
  };
  find("#burst").onclick = () => sample(236);
  document.addEventListener("visibilitychange", () => {
    if (document.hidden) stop();
  });
  new IntersectionObserver(([entry]) => {
    if (!entry.isIntersecting) stop();
  }).observe(feed);
  renderTraffic();

  const alerts = [
    ["Port scan", "High", "192.0.2.8", "192.0.2.40", "15 distinct ports in 10 seconds"],
    ["UDP flood", "Critical", "192.0.2.12", "192.0.2.36", "240 packets in one second"],
    ["Packet anomaly", "Medium", "192.0.2.25", "192.0.2.42", "Size deviation of 3.5 standard deviations"],
  ];
  let index = 0;
  function previewAlert(direction) {
    index = (index + direction + alerts.length) % alerts.length;
    const [title, level, source, target, evidence] = alerts[index];
    find("#event-name").textContent = title;
    find("#event-level").textContent = level;
    find("#event-level").dataset.level = level;
    find("#endpoints").textContent = source + " → " + target;
    find("#evidence").textContent = evidence;
    find("#event-index").textContent = (index + 1) + " / " + alerts.length;
    if (direction && !reduced.matches) {
      find(".case").animate([{ opacity: .25, transform: "translateX(" + direction * 12 + "px)" }, { opacity: 1, transform: "none" }], 320);
    }
  }
  find("#older").onclick = () => previewAlert(-1);
  find("#newer").onclick = () => previewAlert(1);
  previewAlert(0);

  function selectGroup(element, initial, render) {
    const buttons = element.querySelectorAll("button");
    function select(index) {
      buttons.forEach((button, i) => button.setAttribute("aria-pressed", i === index));
      render(index);
    }
    buttons.forEach((button, i) => { button.onclick = () => select(i); });
    select(initial);
  }

  const protocols = ["TCP", "UDP", "ICMP"];
  const distribution = find(".distribution");
  const rows = protocols.map(protocol => {
    const row = document.createElement("div");
    row.append(protocol, document.createElement("i"), document.createElement("b"));
    return distribution.appendChild(row);
  });
  selectGroup(distribution.nextElementSibling, 0, index => {
    const percentages = index === 0 ? [68, 24, 8] : [23, 61, 16];
    rows.forEach((row, i) => {
      row.querySelector("i").style.setProperty("--width", percentages[i] + "%");
      row.querySelector("b").textContent = percentages[i] + "%";
    });
  });

  const slots = bars(find(".slots"), 10);
  let megabytes = 490;
  function renderCaptures() {
    const file = Math.floor(megabytes / 50) + 1;
    const size = megabytes % 50;
    find("#capture-name").textContent = "capture-" + file + ".pcap";
    find("#capacity").textContent = size + " / 50 MB";
    slots.forEach((slot, i) => {
      const fill = i === slots.length - 1 ? size / 50 * 100 : 100;
      slot.style.setProperty("--width", fill + "%");
    });
    find("#retention").textContent = "Files " + (file - 9) + "–" + file + " retained";
  }
  find("#record").onclick = () => {
    megabytes += 10;
    renderCaptures();
  };
  find("#clear-files").onclick = () => {
    megabytes = 490;
    renderCaptures();
  };
  renderCaptures();

  const routes = find(".routes");
  selectGroup(routes.nextElementSibling, 1, index => {
    [...routes.children].forEach((channel, minimum) => {
      channel.setAttribute("role", "img");
      channel.dataset.enabled = index >= minimum;
      channel.setAttribute("aria-label", channel.textContent + (index >= minimum ? " receives alert" : " skipped"));
    });
  });

  const reports = [
    ["14:00–14:05", 29400, 7, 4],
    ["14:05–14:10", 38220, 12, 6],
    ["14:10–14:15", 25740, 3, 2],
  ];
  const labels = ["Packets", "Alerts", "Sources"];
  let period = 0;
  function renderReport() {
    const [range, ...values] = reports[period];
    find("#period").textContent = range;
    const totals = find(".totals");
    totals.replaceChildren();
    labels.forEach((label, i) => {
      const group = document.createElement("div");
      group.appendChild(document.createElement("dt")).textContent = label;
      group.appendChild(document.createElement("dd")).textContent = values[i].toLocaleString("en-US");
      totals.append(group);
    });
  }
  find("#interval").onclick = () => {
    period = (period + 1) % reports.length;
    renderReport();
  };
  find("#report").onclick = () => {
    const [range, ...values] = reports[period];
    const summary = labels.map((label, i) => `<tr><th>${label}</th><td>${values[i]}</td></tr>`).join("");
    const html = `<!doctype html><html lang="en"><meta charset="utf-8"><title>VIPER sample report</title>
      <style>body{margin:8%;font:16px system-ui;background:#080b10;color:#eef2f8}h1{color:#34d399}table{width:min(100%,480px);border-collapse:collapse}td,th{padding:16px;border:1px solid #253041}th{text-align:left}td{text-align:right}</style>
      <h1>VIPER Vision</h1><p>Simulated traffic summary · ${range}</p><table>${summary}</table></html>`;
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([html], { type: "text/html" }));
    link.download = "VIPER-sample-" + range.replaceAll(":", "") + ".html";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  };
  renderReport();
})();
