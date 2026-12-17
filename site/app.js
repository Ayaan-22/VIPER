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
        document.getElementById(id).href = asset.browser_download_url;
        if (id === "dl-wheel") {
          document.getElementById("wheel-filename").textContent = asset.name;
        }
      }
      document.getElementById("release-version").textContent = `VIPER ${release.tag_name}`;
    })
    .catch(() => {
      // Keep default release fallback links on network/rate-limit errors.
    });
})();
