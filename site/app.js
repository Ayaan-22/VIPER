(function () {
  const tabs = document.querySelectorAll(".tab");
  const panels = document.querySelectorAll(".panel");

  function activateTab(target) {
    tabs.forEach((tab) => {
      const isActive = tab.dataset.target === target;
      tab.classList.toggle("active", isActive);
      tab.setAttribute("aria-selected", String(isActive));
    });
    panels.forEach((panel) => {
      panel.classList.toggle("active", panel.id === `panel-${target}`);
    });
  }

  tabs.forEach((tab) => {
    tab.addEventListener("click", () => activateTab(tab.dataset.target));
  });

  // Auto-select tab based on visitor OS.
  const ua = navigator.userAgent.toLowerCase();
  if (ua.includes("linux")) {
    activateTab("linux");
  }

  // Hydrate download links from GitHub Releases when data-github-repo is configured.
  const repo = document.body.dataset.githubRepo || "";
  if (!repo || repo === "OWNER/VIPER") {
    return;
  }

  const releasesLink = document.getElementById("all-releases-link");
  if (releasesLink) {
    releasesLink.href = `https://github.com/${repo}/releases`;
  }

  fetch(`https://api.github.com/repos/${repo}/releases/latest`)
    .then((res) => (res.ok ? res.json() : null))
    .then((release) => {
      if (!release || !Array.isArray(release.assets)) {
        return;
      }
      const verEl = document.getElementById("release-version");
      if (verEl && release.tag_name) {
        verEl.textContent = `Latest release: ${release.tag_name}`;
      }
      const findAsset = (pattern) => release.assets.find((a) => pattern.test(a.name));
      const mappings = [
        ["dl-windows", /windows.*\.zip$/i],
        ["dl-linux", /linux.*\.tar\.gz$/i],
        ["dl-docker", /docker-bundle\.tar\.gz$/i],
        ["dl-wheel", /\.whl$/i],
      ];
      for (const [id, regex] of mappings) {
        const asset = findAsset(regex);
        const el = document.getElementById(id);
        if (asset && el) {
          el.href = asset.browser_download_url;
        }
      }
    })
    .catch(() => {
      // Keep default release fallback links on network/rate-limit errors.
    });
})();
