(() => {
  const root = document.getElementById("config");
  const get = selector => root.querySelector(selector);
  const tabs = [...root.querySelectorAll(".builder-tabs button")];
  const panels = [...get("#builder-fields").children];
  const rules = get("#builder-rule");
  const preview = get("#builder-yaml");
  const status = get("#builder-status");
  const fix = get("#builder-fix");
  const download = get("#builder-download");
  const copy = get("#builder-copy");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const fields = new Map();
  const detectors = [];
  let yaml, timer, firstError;

  // Limits match src/utils/config_loader.py with the default 8192 events per key.
  const windowField = (value) => ["window_seconds", "Window (seconds)", value, .001, 86400, "any"];
  const enabled = ["enabled", "Enable detector", true];
  const flood = [enabled, ["packets_per_second", "Packets per second", 100, .001, 1000000, "any"], windowField(1)];
  const groups = [
    ["port_scan", "Port scan", "Trigger on distinct ports at one host or a single service across multiple hosts.", [
      enabled, ["unique_ports_threshold", "Distinct ports", 15, 1, 8192],
      ["unique_targets_threshold", "Distinct hosts", 15, 1, 8192], windowField(10)
    ]],
    ...["SYN", "UDP", "ICMP"].map(protocol => [
      protocol.toLowerCase() + "_flood", protocol + " flood",
      "The rate multiplied by the window must fit the default limit of 8,192 events per source.", flood
    ]),
    ["brute_force", "Repeated attempts", "Enter monitored service ports as a comma-separated list.", [
      enabled, ["attempts_threshold", "Connection attempts", 10, 1, 8192], windowField(30),
      ["target_ports", "Service ports", "22, 23, 3389, 21, 25, 110, 143"]
    ]],
    ["anomaly", "Statistical anomaly", "Compare packet sizes against a rolling baseline of trusted samples.", [
      enabled, ["baseline_window_seconds", "Baseline (seconds)", 60, .001, 86400, "any"],
      ["deviation_factor", "Standard deviations", 3, .001, 86400, "any"],
      ["min_samples", "Minimum samples", 20, 2, 8192], ["max_baseline_samples", "Sample limit", 512, 2, 8192]
    ]]
  ];

  function addFields(parent, section, specs, panel, rule) {
    const grid = document.createElement("div");
    grid.className = "builder-grid";
    for (const [key, name, initial, min, max, step = 1] of specs) {
      const path = section + "." + key;
      const label = document.createElement("label");
      label.className = "builder-field";
      const input = document.createElement(Array.isArray(initial) ? "select" : "input");
      input.name = path;
      if (Array.isArray(initial)) {
        for (const option of initial) input.add(new Option(option, option));
      } else if (typeof initial === "boolean") {
        input.type = "checkbox";
        input.defaultChecked = initial;
        label.classList.add("builder-toggle");
      } else {
        if (typeof initial === "number") Object.assign(input, {type:"number", min, max, step});
        else label.classList.add("wide");
        input.defaultValue = initial;
      }
      const error = document.createElement("span");
      error.id = "error-" + path;
      input.setAttribute("aria-describedby", error.id);
      label.append(name, input, error);
      grid.append(label);
      fields.set(path, {input, error, panel, rule});
      input.oninput = () => refresh(path);
    }
    parent.append(grid);
  }

  groups.forEach(([key, name, description, specs], i) => {
    rules.add(new Option(name, key));
    const group = document.createElement("div");
    const help = document.createElement("p");
    help.textContent = description;
    group.append(help);
    addFields(group, "detection." + key, specs, 0, i);
    detectors.push(group);
    get("#builder-rules").append(group);
  });
  function help(panel, text) {
    const p = document.createElement("p");
    p.textContent = text;
    panels[panel].append(p);
  }
  help(1, "Use JSON for the Vision dashboard. The sensor and dashboard will share the log path.");
  addFields(panels[1], "logging", [
    ["level", "Log level", ["INFO", "DEBUG", "WARNING", "ERROR", "CRITICAL"]],
    ["format", "File format", ["json", "text"]], ["file", "Log file", "logs/nids.log"],
    ["max_bytes", "Rotate at (bytes)", 10485760, 1024, 1073741824],
    ["backup_count", "Backup files", 5, 1, 100], ["console", "Console logging", true]
  ], 1);
  help(2, "Only monitor authorized traffic. Use the exact interface name from viper --list-interfaces.");
  addFields(panels[2], "network", [
    ["interface", "Network interface", "eth0"], ["promiscuous", "Promiscuous mode", true]
  ], 2);
  addFields(panels[2], "capture", [
    ["enabled", "Save PCAP files", true], ["output_dir", "Capture directory", "captures"],
    ["rotate_mb", "Rotate at (MiB)", 50, .001, 100000, "any"], ["max_files", "File limit", 10, 1, 10000]
  ], 2);

  function validate() {
    firstError = null;
    let errors = 0;
    const values = new Map();
    function fail(path, message) {
      const field = fields.get(path);
      firstError ??= field;
      field.input.setAttribute("aria-invalid", "true");
      field.error.textContent = message;
      errors++;
    }
    for (const [path, {input, error}] of fields) {
      error.textContent = "";
      input.removeAttribute("aria-invalid");
      let value = input.value.trim();
      if (input.type === "checkbox") value = input.checked;
      else if (input.type === "number") {
        value = input.valueAsNumber;
        if (!Number.isFinite(value) || !input.validity.valid) {
          fail(path, "Enter " + (input.step === "1" ? "a whole number" : "a number") + " from " + input.min + " to " + input.max + ".");
        }
      } else if (path.endsWith(".target_ports")) {
        const ports = value.split(",").map(port => port.trim());
        if (!ports.every(port => /^\d+$/.test(port) && +port >= 1 && +port <= 65535)) {
          fail(path, "Use port numbers from 1 to 65535, separated by commas.");
          value = null;
        } else value = ports.map(Number);
      } else if (!value || /[\x00-\x1f\x7f-\x9f\u2028\u2029]/.test(value)) {
        fail(path, "Enter a nonempty value without control characters.");
      }
      values.set(path, value);
    }
    for (const [key] of groups) {
      if (!key.endsWith("_flood")) continue;
      const prefix = "detection." + key + ".";
      const rate = prefix + "packets_per_second";
      if (values.get(rate) * values.get(prefix + "window_seconds") > 8192 && !fields.get(rate).error.textContent) {
        fail(rate, "Reduce the rate or window. Their product exceeds 8,192.");
      }
    }
    const minimum = "detection.anomaly.min_samples";
    if (values.get(minimum) > values.get("detection.anomaly.max_baseline_samples") && !fields.get(minimum).error.textContent) {
      fail(minimum, "Minimum samples must fit the sample limit.");
    }
    download.disabled = copy.disabled = Boolean(errors);
    fix.hidden = !errors;
    status.textContent = errors ? errors + (errors === 1 ? " setting needs attention" : " settings need attention") : "Settings valid";
    status.classList.toggle("invalid", Boolean(errors));
    return values;
  }

  // Emit only known keys. Quoted JSON strings are also YAML double-quoted scalars.
  function refresh(focusPath, align = false) {
    const values = validate();
    values.set("dashboard.log_file_path", values.get("logging.file"));
    values.set("dashboard.enable_websocket", false);
    const fragment = document.createDocumentFragment();
    let previous = [], focusLine;
    for (const [path, value] of values) {
      const parts = path.split(".");
      const key = parts.pop();
      parts.forEach((part, i) => {
        if (part !== previous[i]) {
          const section = document.createElement("strong");
          section.textContent = (i === 0 && previous.length ? "\n" : "") + "  ".repeat(i) + part + ":\n";
          fragment.append(section);
        }
      });
      previous = parts;
      const line = document.createElement("span");
      const scalar = document.createElement("b");
      scalar.textContent = JSON.stringify(value);
      line.append("  ".repeat(parts.length) + key + ": ", scalar, "\n");
      if (fields.get(path)?.error.textContent) {
        line.className = "bad-line";
        scalar.append("  # Check value");
      }
      if (path === focusPath) {
        line.classList.add("edited-line");
        focusLine = line;
      }
      fragment.append(line);
    }
    preview.replaceChildren(fragment);
    yaml = preview.textContent;
    if (focusLine) {
      const box = preview.parentElement;
      const top = focusLine.offsetTop;
      if (align || top < box.scrollTop || top > box.scrollTop + box.clientHeight - 40) box.scrollTop = top - 60;
    }
    copy.querySelector("span").textContent = "Copy YAML";
  }

  function show(panel, rule = rules.selectedIndex) {
    rules.selectedIndex = rule;
    panels.forEach((el, i) => {
      el.hidden = panel !== i;
      tabs[i].setAttribute("aria-pressed", panel === i);
    });
    detectors.forEach((el, i) => el.hidden = i !== rule);
    if (!reduced.matches) panels[panel].animate([{opacity:.45, transform:"translateY(7px)"}, {opacity:1, transform:"none"}], {duration:280});
    const visibleGroup = panel === 0 ? detectors[rule] : panels[panel];
    refresh(visibleGroup.querySelector("[name]").name, true);
  }
  tabs.forEach((button, i) => button.onclick = () => show(i));
  rules.onchange = () => show(0);
  fix.onclick = () => {
    const {panel, rule, input} = firstError;
    show(panel, rule);
    input.focus();
  };
  get("#builder-reset").onclick = () => {
    for (const {input} of fields.values()) {
      if (input.type === "checkbox") input.checked = input.defaultChecked;
      else if (input.tagName === "SELECT") input.selectedIndex = 0;
      else input.value = input.defaultValue;
    }
    show(0, 0);
  };
  copy.onclick = async () => {
    const text = yaml;
    try {
      await navigator.clipboard.writeText(text);
      if (text !== yaml) return;
      copy.querySelector("span").textContent = "Copied";
    } catch {
      const range = document.createRange();
      range.selectNodeContents(preview);
      const selection = window.getSelection();
      selection.removeAllRanges();
      selection.addRange(range);
      copy.querySelector("span").textContent = "Copy selection";
    }
    clearTimeout(timer);
    timer = setTimeout(() => copy.querySelector("span").textContent = "Copy YAML", 2000);
  };
  download.onclick = () => {
    const link = document.createElement("a");
    link.href = URL.createObjectURL(new Blob([yaml], {type:"application/yaml"}));
    link.download = "config.yaml";
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 30000);
  };
  show(0, 0);
})();
