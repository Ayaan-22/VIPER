(() => {
  const root = document.getElementById("releases");
  const repo = document.body.dataset.githubRepo;
  const api = "https://api.github.com/repos/" + repo;
  const github = "https://github.com/" + repo;
  const timeline = root.querySelector(".versions");
  const view = root.querySelector("#release-view");
  const message = root.querySelector(".history-message span");
  const retry = root.querySelector(".history-message button");
  const older = root.querySelector("#older-releases");
  const notes = root.querySelector(".release-notes");
  const files = root.querySelector("#asset-list");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const date = new Intl.DateTimeFormat("en", { dateStyle: "medium", timeZone: "UTC" });
  const number = new Intl.NumberFormat("en");
  const versions = new Map();
  const commits = new Map();
  let page = 1;
  let selected;

  function element(tag, text) {
    const node = document.createElement(tag);
    node.textContent = text;
    return node;
  }

  async function request(path) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 12000);
    try {
      const response = await fetch(api + path, { signal: controller.signal });
      if (!response.ok) throw new Error(response.status);
      const data = await response.json();
      if (!Array.isArray(data)) throw new Error("Unexpected response");
      return { data, more: response.headers.get("link")?.includes('rel="next"') };
    } finally {
      clearTimeout(timer);
    }
  }

  async function changelog(release) {
    const tag = release.tag_name;
    const body = release.body?.trim() || "";
    // GitHub's first generated changelog may contain only a link to the tag history.
    const history = github + "/commits/" + encodeURIComponent(tag);
    if (body && body.replaceAll("*", "") !== "Full Changelog: " + history) {
      notes.replaceChildren(element("p", body.replace(/^#{1,6}\s+/gm, "").replaceAll("**", "")));
      return;
    }
    const link = element("a", "Commit history at " + tag + " ↗");
    link.href = history;
    notes.replaceChildren(link);
    try {
      if (!commits.has(tag)) {
        const result = await request("/commits?per_page=4&sha=" + encodeURIComponent(tag));
        commits.set(tag, result.data);
      }
      if (selected !== release) return;
      for (const item of commits.get(tag)) {
        const row = element("a", item.commit.message.split("\n")[0]);
        row.href = github + "/commit/" + encodeURIComponent(item.sha);
        row.prepend(element("code", item.sha.slice(0, 7)));
        notes.append(row);
      }
    } catch {
      // The tagged history link still works when the commits API is unavailable.
    }
  }

  function select(release, button) {
    if (selected === release) return;
    selected = release;
    timeline.querySelector('[aria-pressed="true"]')?.setAttribute("aria-pressed", "false");
    button.setAttribute("aria-pressed", "true");
    const tag = release.tag_name;
    const assets = release.assets;
    const total = assets.reduce((sum, asset) => sum + asset.download_count, 0);
    root.querySelector("#history-tag").textContent = tag;
    root.querySelector("#release-kind").textContent = release.prerelease ? "Pre-release" : "Published";
    root.querySelector(".download-total b").textContent = number.format(total);
    root.querySelector("#full-notes").href = github + "/releases/tag/" + encodeURIComponent(tag);
    changelog(release);
    files.replaceChildren();
    const max = Math.max(1, ...assets.map(asset => asset.download_count));
    for (const asset of assets) {
      const row = document.createElement("a");
      row.href = github + "/releases/download/" + encodeURIComponent(tag) + "/" + encodeURIComponent(asset.name);
      const title = element("span", asset.name);
      const size = asset.size >= 1e6 ? (asset.size / 1e6).toFixed(1) + " MB" : (asset.size / 1e3).toFixed(1) + " KB";
      title.append(element("small", size));
      row.setAttribute("aria-label", "Download " + asset.name + ", " + size + ", " + asset.download_count + " downloads");
      const count = element("b", number.format(asset.download_count));
      count.style.setProperty("--share", asset.download_count / max);
      row.append(title, count, document.querySelector("#primary svg").cloneNode(true));
      files.append(row);
    }
    if (!assets.length) files.append(element("p", "No attached files. See the GitHub release for source archives."));
    view.hidden = false;
    notes.scrollTop = 0;
    if (!reduced.matches) view.animate([
      { opacity: .4, transform: "translateY(10px)" }, { opacity: 1, transform: "none" },
    ], { duration: 350, easing: "ease-out" });
  }

  async function load() {
    retry.hidden = true;
    older.disabled = true;
    message.textContent = "Fetching releases from GitHub…";
    try {
      const { data, more } = await request("/releases?per_page=10&page=" + page);
      let first;
      for (const release of data) {
        if (release.draft || !release.published_at || versions.has(release.tag_name)) continue;
        window.registerViperChecksums?.(release);
        const button = document.createElement("button");
        button.setAttribute("aria-pressed", "false");
        button.append(element("b", release.tag_name), element("time", date.format(new Date(release.published_at))));
        button.onclick = () => select(release, button);
        timeline.append(button);
        versions.set(release.tag_name, button);
        first ??= button;
        if (!selected) select(release, button);
      }
      if (page > 1) first?.focus();
      page++;
      older.hidden = !more;
      message.textContent = versions.size ? "" : "No published releases yet.";
    } catch {
      older.hidden = true;
      message.textContent = "Couldn’t load " + (selected ? "older releases" : "release history") + ". Try again or open GitHub Releases above.";
      retry.hidden = false;
    } finally {
      older.disabled = false;
    }
  }
  older.onclick = retry.onclick = load;
  // Avoid loading archive pages and commit history until the reader approaches them.
  const observer = new IntersectionObserver(([entry]) => {
    if (!entry.isIntersecting) return;
    observer.disconnect();
    load();
  }, {rootMargin: "900px"});
  observer.observe(root);
})();
