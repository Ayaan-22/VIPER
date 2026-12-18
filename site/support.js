(() => {
  const get = id => document.getElementById(id);
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const guides = [...document.querySelectorAll(".guides a")];
  const search = get("find-guide");
  const reset = get("reset-guides");
  const matches = (text, query) => query.toLowerCase().trim().split(/\s+/).every(word => text.toLowerCase().includes(word));
  search.oninput = () => {
    let count = 0;
    for (const guide of guides) {
      guide.hidden = !matches(guide.textContent, search.value);
      if (!guide.hidden) count++;
    }
    reset.hidden = !search.value;
    get("guide-count").textContent = count ? count + (count === 1 ? " guide" : " guides") : "No guides found. Try a shorter search.";
  };
  reset.onclick = () => { search.value = ""; search.oninput(); search.focus(); };
  search.oninput();

  const platform = get("trouble-platform");
  const troubleshooting = get("troubleshoot");
  const step = get("trouble-step");
  const back = get("trouble-back");
  const history = [];
  const platforms = [
    ["Extract the ZIP. In PowerShell, open the folder containing viper.exe.", ".\\viper.exe --list-interfaces", "Install Npcap with WinPcap compatibility. Reopen PowerShell as Administrator and check the adapter list again."],
    ["Use the Linux x86_64 archive, extract it and open the directory containing viper. Check that libpcap is installed.", "./viper --list-interfaces", "Confirm libpcap is installed and the capture process has permission to use this interface. Ask your administrator about CAP_NET_RAW."],
    ["Extract the Compose bundle. Run the check from the directory containing the Compose file. Confirm Docker Engine is running.", "docker compose ps", "Check the sensor container’s network settings and capture permissions. Docker Desktop may hide host interfaces. Try native capture on Windows or macOS."],
    ["Use Python 3.12 or 3.13. Activate the virtual environment where you installed the wheel.", "viper --list-interfaces", "Use Npcap on Windows or libpcap on Linux and macOS. Verify capture permission for your chosen adapter."]
  ];
  const problems = {
    start: ["VIPER won’t start", "Check the installation", "Check your working directory and installation first."],
    config: ["Configuration error", "Check the configuration", "Confirm the path exists. If you do not have a config yet, copy config.example.yaml or use the builder. Keep any existing private settings."],
    capture: ["No packets or permission denied", "Check capture access", "Confirm the active adapter is visible. Monitor only networks you are authorized to inspect."],
    alerts: ["Dashboard shows no alerts", "Check the dashboard", "Try demo mode to isolate the dashboard from live capture. Does it show sample alerts?"]
  };
  function render(focus = true) {
    const [issue, outcome] = history;
    const [setup, check, access] = platforms[platform.selectedIndex];
    const cli = [".\\viper.exe", "./viper", "", "viper"][platform.selectedIndex];
    const docker = !cli;
    const heading = document.createElement("h3");
    heading.textContent = "Step " + (history.length + 1) + " / " + (outcome ? "Next steps" : issue ? problems[issue][1] : "What went wrong?");
    step.replaceChildren(heading);
    function text(tag, value) {
      const node = document.createElement(tag);
      node.textContent = value;
      step.append(node);
      return node;
    }
    function option(label, key) {
      const button = text("button", label);
      button.onclick = () => { history.push(key); render(); };
    }
    back.disabled = !history.length;
    if (!issue) {
      for (const [key, [name]] of Object.entries(problems)) option(name, key);
    } else if (!outcome) {
      text("p", problems[issue][2]);
      if (issue === "start") text("p", setup);
      if (issue === "capture") text("p", access);
      const commands = {
        start: docker ? "docker compose version" : cli + " --help",
        config: docker ? "docker compose config --quiet" : cli + " --config config/config.yaml --dry-run",
        capture: check,
        alerts: docker ? "docker compose --profile demo up dashboard-demo" : cli + " --dashboard-demo"
      };
      text("pre", commands[issue]);
      if (docker && issue === "config") text("p", "This checks the Compose file. Check sensor logs separately for VIPER configuration errors.");
      option(issue === "alerts" ? "Sample alerts appear" : "Check passed", "pass");
      option(issue === "alerts" ? "Demo still fails" : "Still blocked", "fail");
    } else {
      const tips = {
        start: [setup, "Recheck the package and platform, then repeat the installation steps."],
        capture: ["Choose the active adapter in your configuration and restart the sensor.", access],
        config: ["Restart VIPER using the validated configuration.", "Read the first reported error. Check the field name, indentation and value range. Review the generated YAML before replacing any settings."],
        alerts: ["Check that the sensor is running and both processes use the same JSON log. Look for alert_id entries. Quiet traffic may produce no alerts.", "Check the terminal for startup errors and confirm the printed local address and port. Review the troubleshooting guide."]
      };
      text("p", tips[issue][outcome === "pass" ? 0 : 1]);
      const resource = outcome === "fail" && issue !== "config";
      const link = text("a", resource ? "Open troubleshooting guide ↗" : issue === "start" ? "Return to installation" : "Review configuration");
      link.href = resource ? "https://github.com/Ayaan-22/VIPER/blob/main/docs/TROUBLESHOOTING.md" : issue === "start" ? "#downloads" : "#config";
      if (link.hash === "#downloads") link.onclick = () => document.querySelectorAll(".tab")[platform.selectedIndex].click();
    }
    if (focus) step.focus();
    if (!reduced.matches && troubleshooting.open) step.animate([{opacity:.4,transform:"translateX(8px)"},{opacity:1,transform:"none"}], {duration:250});
  }
  function restart() { history.length = 0; render(false); }
  platform.onchange = restart;
  get("trouble-reset").onclick = () => { restart(); platform.focus(); };
  back.onclick = () => { history.pop(); render(); };
  function followPlatform() {
    platform.selectedIndex = [...document.querySelectorAll(".tab")].findIndex(t => t.getAttribute("aria-selected") === "true");
    restart();
  }
  document.querySelector(".tabs").addEventListener("click", followPlatform);
  document.querySelector(".tabs").addEventListener("keydown", e => { if (e.defaultPrevented) followPlatform(); });
  followPlatform();

  const palette = get("palette");
  const query = get("command-query");
  const list = get("command-list");
  const commands = [];
  function command(name, action, group) { commands.push({name, action, group}); }
  function navigate(href) {
    if (!href.startsWith("#")) { location.assign(href); return; }
    const target = document.getElementById(href.slice(1));
    if (target instanceof HTMLDetailsElement) target.open = true;
    if (location.hash !== href) location.hash = href;
    target.scrollIntoView();
    const focus = target.querySelector("summary") || target;
    if (!focus.hasAttribute("tabindex")) focus.tabIndex = -1;
    focus.focus({preventScroll:true});
  }
  const names = {"#config": "Configuration builder", "#docs": "Documentation hub · Docs", "#playground": "Playground · Attack replay and 3D network"};
  for (const a of document.querySelectorAll(".section-links a")) {
    const name = names[a.hash] || a.textContent;
    command(name, () => navigate(a.hash), "Section");
  }
  command("Verify download · SHA-256 checksum", () => navigate("#verify"), "Tool");
  command("Troubleshoot installation", () => navigate("#troubleshoot"), "Tool");
  command("Switch light / dark theme", () => get("theme").click(), "Action");
  for (const tab of document.querySelectorAll(".tab")) {
    command(tab.querySelector("span").firstChild.textContent + " download and setup", () => {
      tab.click();
      navigate("#downloads");
      tab.focus({preventScroll:true});
    }, "Package");
  }
  for (const a of guides.filter(a => !a.getAttribute("href").startsWith("#"))) {
    command(a.querySelector("b").textContent, () => navigate(a.href), "Guide ↗");
  }
  function filterCommands() {
    list.replaceChildren();
    for (const item of commands.filter(c => matches(c.name + " " + c.group, query.value))) {
      const button = document.createElement("button");
      const group = document.createElement("span");
      group.textContent = item.group;
      button.append(item.name, group);
      button.onclick = () => { palette.close(); item.action(); };
      list.append(button);
    }
    get("command-hint").textContent = list.childElementCount ? "↑ ↓ Navigate · Enter Select · Esc Close" : "No commands found. Try another keyword.";
  }
  function openPalette() {
    if (document.querySelector("dialog[open]")) return;
    if (get("explore").getAttribute("aria-expanded") === "true") {
      get("explore").click();
      get("explore").focus();
    }
    query.value = "";
    filterCommands();
    palette.showModal();
    query.focus();
    list.scrollTop = 0;
  }
  get("commands").onclick = openPalette;
  get("footer-commands").onclick = openPalette;
  get("close-palette").onclick = () => palette.close();
  query.oninput = filterCommands;
  document.addEventListener("keydown", e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault();
      if (!e.repeat) palette.open ? palette.close() : openPalette();
    }
  });
  palette.onkeydown = e => {
    if (e.key === "Escape") {
      e.preventDefault();
      palette.close();
      return;
    }
    const buttons = [...list.children];
    if (e.key === "Enter" && e.target === query) {
      e.preventDefault();
      buttons[0]?.click();
    }
    if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const index = buttons.indexOf(document.activeElement);
      const next = e.key === "ArrowDown" ? index + 1 : index === -1 ? buttons.length - 1 : index - 1;
      (buttons[next] || query).focus();
    }
  };
})();
