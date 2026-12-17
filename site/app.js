(function () {
  const verification = document.getElementById("verify");
  function openVerification() {
    verification.open = true;
  }
  document.querySelector('footer a[href="#verify"]').onclick = openVerification;
  if (location.hash === "#verify") openVerification();

  const theme = document.getElementById("theme");
  function previewPath(choice) {
    const suffix = document.documentElement.dataset.theme === "light" ? "" : "-dark";
    return choice.dataset.view + suffix + ".jpg";
  }

  function setTheme(value) {
    document.documentElement.dataset.theme = value;
    const selected = document.querySelector(".views [aria-pressed=true]");
    const preview = document.querySelector(".screen img");
    preview.src = previewPath(selected);
    preview.alt = selected.firstChild.textContent.trim() + " with simulated data";
    theme.setAttribute("aria-label", "Switch to " + (value === "light" ? "dark" : "light") + " mode");
  }
  try {
    setTheme(localStorage.getItem("viper-download-theme") || "dark");
  } catch {
    setTheme("dark");
  }
  theme.onclick = () => {
    const value = document.documentElement.dataset.theme === "light" ? "dark" : "light";
    setTheme(value);
    try {
      localStorage.setItem("viper-download-theme", value);
    } catch {
      // Private browsing may restrict storage.
    }
  };

  const tabs = [...document.querySelectorAll(".tab")];
  const primary = document.getElementById("primary");
  function updateDownload() {
    const panel = document.querySelector(".panel:not([hidden])");
    primary.href = panel.querySelector(".download").href;
    primary.querySelector("b").textContent = "Download " + panel.querySelector("h2").textContent;
  }
  function activate(tab) {
    tab.parentElement.style.setProperty("--index", tabs.indexOf(tab));
    for (const item of tabs) {
      const selected = item === tab;
      item.setAttribute("aria-selected", selected);
      item.tabIndex = selected ? 0 : -1;
      document.getElementById(item.getAttribute("aria-controls")).hidden = !selected;
    }
    updateDownload();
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
  const desktopLinux = /Linux/.test(navigator.userAgent) && !/Android/.test(navigator.userAgent);
  activate(document.getElementById(desktopLinux ? "tab-linux" : "tab-windows"));

  for (const button of document.querySelectorAll(".bar button")) {
    const code = button.closest(".terminal").querySelector("code");
    const label = button.querySelector("span");
    let timer;
    button.onclick = async () => {
      try {
        await navigator.clipboard.writeText(code.textContent);
        label.textContent = "Copied";
      } catch {
        window.getSelection().selectAllChildren(code);
        label.textContent = "Selected for copying";
      }
      clearTimeout(timer);
      timer = setTimeout(() => { label.textContent = "Copy"; }, 2200);
    };
  }

  const screen = document.querySelector(".screen");
  const dialog = document.querySelector("dialog");
  const views = document.querySelectorAll(".views button");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  for (const choice of views) {
    choice.onclick = () => {
      if (choice.getAttribute("aria-pressed") === "true") return;
      for (const view of views) view.setAttribute("aria-pressed", view === choice);
      const image = new Image();
      image.alt = choice.firstChild.textContent.trim() + " with simulated data";
      image.onload = () => {
        if (choice.getAttribute("aria-pressed") !== "true" || image.getAttribute("src") !== previewPath(choice)) return;
        screen.querySelector("img").replaceWith(image);
        if (!reduced.matches) {
          image.animate([{opacity: .25, transform: "scale(1.025)"}, {opacity: 1, transform: "none"}], 360);
        }
      };
      image.src = previewPath(choice);
    };
  }
  screen.onclick = () => {
    dialog.querySelector("img").replaceWith(screen.querySelector("img").cloneNode());
    dialog.showModal();
  };
  dialog.onclick = event => {
    if (event.target === dialog) dialog.close();
  };

  const repo = document.body.dataset.githubRepo;

  fetch(`https://api.github.com/repos/${repo}/releases/latest`)
    .then((res) => (res.ok ? res.json() : null))
    .then((release) => {
      if (!release?.tag_name || !Array.isArray(release.assets)) {
        return;
      }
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
    })
    .catch(() => {
      // Keep default release fallback links on network/rate-limit errors.
    });
})();
