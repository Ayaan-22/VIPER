(function () {
  function revealTool(hash) {
    if (hash === "#verify" || hash === "#troubleshoot") document.getElementById(hash.slice(1)).open = true;
  }
  document.addEventListener("click", event => revealTool(event.target.closest("a")?.hash));
  window.addEventListener("hashchange", () => revealTool(location.hash));
  revealTool(location.hash);

  const theme = document.getElementById("theme");
  function setTheme(value) {
    document.documentElement.dataset.theme = value;
    theme.setAttribute("aria-label", "Switch to " + (value === "light" ? "dark" : "light") + " mode");
  }
  setTheme(document.documentElement.dataset.theme || "dark");
  theme.onclick = () => {
    const value = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    setTheme(value);
    try {
      localStorage.setItem("viper-download-theme", value);
    } catch {
      // Private browsing may restrict storage.
    }
  };

  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const packages = document.querySelector(".packages");
  const digest = document.querySelector(".digest");
  const tabs = [...document.querySelectorAll(".tab")];
  const primary = document.getElementById("primary");
  function updateDownload() {
    const panel = document.querySelector(".panel:not([hidden])");
    const link = panel.querySelector(".download");
    const hash = link.dataset.sha256;
    if (digest.querySelector("code").textContent !== hash) {
      digest.querySelector("textarea")?.remove();
      digest.querySelector("button span").textContent = "Copy hash";
      digest.querySelector("use").setAttribute("href", "icons.svg#copy");
    }
    digest.hidden = !/^[a-f0-9]{64}$/i.test(hash);
    digest.querySelector(".bar > span").textContent = panel.querySelector(".filename code").textContent;
    digest.querySelector("code").textContent = hash;
    primary.href = link.href;
    primary.querySelector("b").textContent = "Download " + panel.querySelector("h2").textContent;
  }
  let selectedIndex;
  let resize;
  function activate(tab) {
    const index = tabs.indexOf(tab);
    if (index === selectedIndex) return;
    const animate = selectedIndex !== undefined && !reduced.matches;
    const height = packages.getBoundingClientRect().height;
    resize?.cancel();
    packages.style.setProperty("--direction", index < selectedIndex ? -1 : 1);
    packages.style.setProperty("--index", index);
    selectedIndex = index;
    for (const item of tabs) {
      const selected = item === tab;
      item.setAttribute("aria-selected", selected);
      item.tabIndex = selected ? 0 : -1;
      document.getElementById(item.getAttribute("aria-controls")).hidden = !selected;
    }
    updateDownload();
    if (animate) {
      const target = packages.getBoundingClientRect().height;
      resize = packages.animate([{ height: height + "px" }, { height: target + "px" }], {
        duration: 380,
        easing: "cubic-bezier(.22,.8,.25,1)",
      });
    }
  }
  tabs.forEach((tab, index) => {
    tab.onclick = () => activate(tab);
    tab.onkeydown = (event) => {
      const targets = {
        ArrowLeft: (index + tabs.length - 1) % tabs.length,
        ArrowRight: (index + 1) % tabs.length,
        Home: 0,
        End: tabs.length - 1,
      };
      const target = tabs[targets[event.key]];
      if (target) {
        event.preventDefault();
        activate(target);
        target.focus();
      }
    };
  });
  const agent = navigator.userAgent;
  const mobile = /Android|iPhone|iPad|iPod|Mobile/.test(agent) ||
    (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
  const platform = mobile ? "" : /Windows NT/.test(agent) ? "Windows" :
    /Macintosh/.test(agent) ? "macOS" : /Linux/.test(agent) ? "Linux" : "";
  const preferred = platform === "macOS" ? "python" : platform.toLowerCase() || "windows";
  activate(document.getElementById("tab-" + preferred));
  const hint = document.createElement("p");
  hint.className = "platform-hint";
  hint.textContent = platform ? platform + " detected" : "Choose the platform you’ll install on";
  if (platform === "macOS") hint.textContent += " · Python CLI suggested";
  if (platform) document.querySelector("#panel-" + preferred + " .info h2").before(hint);
  else packages.before(hint);

  const shell = document.getElementById("python-shell");
  shell.value = platform === "Windows" ? "windows" : "unix";
  function updateShell() {
    const windows = shell.value === "windows";
    document.querySelector("#panel-python .steps code").textContent =
      (windows ? "python" : "python3") + " -m venv .venv";
    document.getElementById("activate-venv").textContent =
      windows ? ".\\.venv\\Scripts\\Activate.ps1" : "source .venv/bin/activate";
  }
  shell.onchange = updateShell;
  updateShell();

  const guidance = {
    "panel-windows": [
      ["Prepare", "Extract the download, then run these commands in PowerShell inside the extracted folder. Check that validation succeeds."],
      ["Capture", "Replace Ethernet with your adapter name. Use only an authorized network and leave the sensor running."],
      ["Dashboard", "Keep the sensor running. Open the local address printed by the dashboard in your browser."],
    ],
    "panel-linux": [
      ["Prepare", "Start in the download directory with a single VIPER Linux archive. Check the validation output before continuing."],
      ["Capture", "Replace eth0 with your interface name. Capture only authorized traffic and leave the sensor running."],
      ["Dashboard", "Keep the sensor running. Open the local address printed by the dashboard in your browser."],
    ],
    "panel-docker": [
      ["Configure", "Start in the download directory with a single VIPER Compose archive. Review config/config.yaml before starting services."],
      ["Start services", "Run in the same shell. Keep the generated key private and save it securely. Check service status with docker compose ps."],
    ],
    "panel-python": [
      ["Prepare", "Choose your shell below. Start in the folder containing the downloaded wheel using Python 3.12 or 3.13."],
      ["Install", "Use the same terminal. Confirm the virtual environment is active before installing the package."],
      ["Demo", "Open the local address printed in the terminal. Demo mode uses sample traffic."],
    ],
  };

  function setupGuide(panel, terminal, steps) {
    const instructions = guidance[panel.id];
    const setup = panel.querySelector(".setup");
    setup.querySelector("h2").replaceWith(document.getElementById("wizard").content.cloneNode(true));
    const body = setup.querySelector(".guide-body");
    body.prepend(terminal);
    const nav = setup.querySelector(".guide-nav");
    const status = setup.querySelector(".guide-status");
    const tip = setup.querySelector(".guide-tip");
    const mode = setup.querySelector(".guide-mode");
    const back = setup.querySelector(".guide-back");
    const next = setup.querySelector(".guide-next");
    const done = new Set();
    let current = 0;
    let all = false;

    const checks = [...panel.querySelectorAll(".info li")].map(item => {
      const check = document.createElement("input");
      check.type = "checkbox";
      const label = document.createElement("label");
      item.querySelector("svg").replaceWith(label);
      label.append(check, item.querySelector("span"));
      return check;
    });
    const count = document.createElement("span");
    panel.querySelector(".info h3").append(count);
    function countChecks() {
      count.textContent = checks.filter(check => check.checked).length + " / " + checks.length;
    }
    checks.forEach(check => check.onchange = countChecks);
    countChecks();

    const buttons = steps.map((step, i) => {
      const button = document.createElement("button");
      button.append(document.createElement("b"), instructions[i][0]);
      button.onclick = () => show(i);
      nav.append(button);
      return button;
    });

    let transition;
    function show(index, animate = !reduced.matches) {
      const height = body.offsetHeight;
      transition?.cancel();
      const complete = index === steps.length;
      const offset = index < current ? -10 : 10;
      current = index;
      setup.classList.toggle("overview", all);
      mode.textContent = all ? "Guided setup" : "All steps";
      const copy = terminal.querySelector(".copy-all");
      copy.dataset.copyLabel = all ? "Copy all" : "Copy";
      copy.querySelector("span").textContent = copy.dataset.copyLabel;
      copy.querySelector("use").setAttribute("href", "icons.svg#copy");
      status.querySelector("span").textContent = done.size + " of " + steps.length + " done";
      status.querySelector(".guide-track div").style.transform = "scaleX(" + done.size / steps.length + ")";
      buttons.forEach((button, i) => {
        steps[i].hidden = !all && i !== current;
        button.setAttribute("aria-current", i === current ? "step" : "false");
        button.classList.toggle("done", done.has(i));
        button.firstChild.textContent = done.has(i) ? "✓" : i + 1;
        button.setAttribute("aria-label", "Step " + (i + 1) + ", " + instructions[i][0] + (done.has(i) ? ", completed" : ""));
      });
      terminal.hidden = !all && complete;
      tip.classList.toggle("finished", complete);
      tip.textContent = complete ? "Walkthrough complete. Check your terminal for errors and confirm the dashboard opens." : instructions[current][1];
      back.disabled = current === 0;
      next.querySelector("span").textContent = complete ? "Start over" : done.has(current) ? "Continue" :
        done.size === steps.length - 1 ? "Finish guide" : "Mark done";
      next.querySelector("use").setAttribute("href", "icons.svg#" + (complete ? "rotate-ccw" : "arrow-right"));
      if (animate) transition = body.animate([
        { height: height + "px", opacity: .5, transform: "translateX(" + offset + "px)" },
        { height: body.offsetHeight + "px", opacity: 1, transform: "none" },
      ], { duration: 310, easing: "ease-out" });
    }
    back.onclick = () => show(current - 1);
    next.onclick = () => {
      if (current === steps.length) {
        done.clear();
        checks.forEach(check => check.checked = false);
        countChecks();
        show(0);
        return;
      }
      done.add(current);
      const remaining = steps.findIndex((_, i) => !done.has(i));
      show(remaining === -1 ? steps.length : remaining);
    };
    mode.onclick = () => {
      all = !all;
      show(current);
    };
    show(0, false);
  }

  function bindCopy(button, getText) {
    const label = button.querySelector("span");
    const initial = label.textContent;
    const icon = button.querySelector("use");
    let timer;
    button.onclick = async () => {
      const text = getText();
      const container = button.closest(".terminal, .digest");
      container.querySelector("textarea")?.remove();
      try {
        await navigator.clipboard.writeText(text);
        icon.setAttribute("href", "icons.svg#check");
        label.textContent = "Copied";
      } catch {
        // Preserve line breaks when the browser blocks clipboard access.
        const field = document.createElement("textarea");
        field.value = text;
        field.readOnly = true;
        field.rows = Math.min(6, text.split("\n").length + 1);
        field.setAttribute("aria-label", "Selected text for manual copying");
        button.parentElement.after(field);
        field.focus();
        field.select();
        field.onblur = () => field.remove();
        return;
      }
      clearTimeout(timer);
      timer = setTimeout(() => {
        label.textContent = button.dataset.copyLabel || initial;
        icon.setAttribute("href", "icons.svg#copy");
      }, 1800);
    };
  }
  for (const terminal of document.querySelectorAll(".terminal")) {
    const steps = [...terminal.querySelectorAll(".steps li")];
    setupGuide(terminal.closest(".panel"), terminal, steps);
    for (const [i, step] of steps.entries()) {
      const button = step.querySelector("button");
      button.setAttribute("aria-label", "Copy commands for step " + (i + 1));
      bindCopy(button, () => step.querySelector("code").textContent);
    }
    bindCopy(terminal.querySelector(".copy-all"), () => {
      const active = steps.filter(step => !step.hidden);
      if (active.length === 1) return active[0].querySelector("code").textContent;
      return steps.map(step => {
        const title = step.querySelector(".step-title").firstChild.textContent;
        return "# " + title + "\n" + step.querySelector("code").textContent;
      }).join("\n\n");
    });
  }
  bindCopy(digest.querySelector("button"), () => digest.querySelector("code").textContent);

  const repo = document.body.dataset.githubRepo;

  fetch(`https://api.github.com/repos/${repo}/releases/latest`)
    .then((res) => (res.ok ? res.json() : null))
    .then((release) => {
      if (!release?.tag_name || !Array.isArray(release.assets)) {
        return;
      }
      window.registerViperChecksums?.(release);
      const patterns = {
        "dl-windows": /^viper-.+-windows-x86_64\.zip$/,
        "dl-linux": /^viper-.+-linux-x86_64\.tar\.gz$/,
        "dl-docker": /^viper-.+-docker-bundle\.tar\.gz$/,
        "dl-wheel": /^viper_nids-.+\.whl$/,
        "dl-checksums": /^SHA256SUMS\.txt$/,
      };
      const downloads = Object.entries(patterns).map(([id, pattern]) => ({
        id,
        asset: release.assets.find((asset) => pattern.test(asset.name)),
      }));
      // Keep the package links and checksum file on the same release.
      if (downloads.some(({ asset }) => !asset?.browser_download_url)) {
        return;
      }
      for (const { id, asset } of downloads) {
        const link = document.getElementById(id);
        link.href = asset.browser_download_url;
        const size = link.querySelector("span");
        if (size) {
          link.dataset.sha256 = asset.digest?.match(/^sha256:([a-f0-9]{64})$/i)?.[1] || "";
          link.closest(".info").querySelector(".filename code").textContent = asset.name;
          size.textContent = asset.size >= 1e6
            ? (asset.size / 1e6).toFixed(1) + " MB"
            : (asset.size / 1e3).toFixed(1) + " KB";
        }
        if (id === "dl-wheel") {
          document.getElementById("wheel-filename").textContent = asset.name;
        }
      }
      updateDownload();
      document.getElementById("release-version").textContent = `${release.tag_name}`;
      document.querySelector("#footer-version span").textContent = release.tag_name;
    })
    .catch(() => {
      // Keep default release fallback links on network/rate-limit errors.
    });
})();
