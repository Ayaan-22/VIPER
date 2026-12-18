(() => {
  const get = id => document.getElementById(id);
  const zone = get("drop-package");
  const input = get("package-file");
  const result = get("hash-result");
  const message = get("hash-message");
  const progress = get("hash-progress");
  const clear = get("hash-clear");
  const hashes = new Map();
  const packages = [
    [/-windows-x86_64.zip$/i, "Windows x64"],
    [/-linux-x86_64.tar.gz$/i, "Linux x86_64"],
    [/-docker-bundle.(tar.gz|zip)$/i, "Docker Compose"],
    [/.whl$/i, "Python wheel"],
    [/^viper_nids-.+.tar.gz$/i, "Python source"],
    [/SHA256SUMS.txt$/i, "Checksum manifest"]
  ];
  function identify(name) {
    return packages.find(([pattern]) => pattern.test(name))?.[1] || "Release file";
  }
  let reader, calculated, filename;

  // Preserve the bundled release's digests even if the latest release changes.
  for (const link of document.querySelectorAll(".info .download")) {
    hashes.set(link.href.split("/").pop(), link.dataset.sha256);
  }
  hashes.set("viper-2.0.0-docker-bundle.zip", "8b294486f71dd37e379acfe174e92dd37e6f05743745bc8f7eca2ca343499c73");
  hashes.set("viper_nids-2.0.0.tar.gz", "c53efc8cdda9b119ae91ea71b0e254bdc65cdcd929e93424bc726185705dc3f3");
  hashes.set("v2.0.0/SHA256SUMS.txt", "5b153ef123869cd728bfbd577b38023f16e2dd85dc9b1bde4b1323a5fdb1fd6c");
  window.registerViperChecksums = release => {
    for (const asset of release.assets) {
      const digest = asset.digest?.match(/^sha256:([a-f0-9]{64})$/i)?.[1];
      // Checksum manifests reuse a filename across releases.
      const name = asset.name === "SHA256SUMS.txt" ? release.tag_name + "/" + asset.name : asset.name;
      if (digest) hashes.set(name, digest.toLowerCase());
    }
    if (calculated) compare();
  };

  function report(state, text) {
    result.dataset.state = state;
    message.textContent = text;
    clear.textContent = state === "busy" ? "Cancel" : "Clear";
    progress.hidden = state === "error";
  }

  function compare() {
    const expected = hashes.get(filename);
    const match = [...hashes].find(([,hash]) => hash === calculated)?.[0];
    get("hash-name").textContent = (expected || match ? identify(expected ? filename : match) + " · " : "") + filename;
    get("hash-values").hidden = false;
    get("hash-actual").textContent = calculated;
    get("hash-reference").hidden = !expected && !match;
    get("hash-expected").textContent = expected || (match ? hashes.get(match) : "");
    if (expected && expected !== calculated) {
      report("error", "Checksum mismatch. Do not run this file. Download a fresh copy from GitHub Releases.");
    } else if (match) {
      const renamed = !expected && !match.endsWith("/" + filename);
      report("match", "SHA-256 matches " + (expected ? filename : match) + (renamed ? ". The filename differs." : "."));
    } else {
      report("unknown", "No matching digest in the loaded releases. Verify manually using the checksum file for this version.");
    }
  }

  function reset() {
    const old = reader;
    reader = null;
    old?.abort();
    calculated = filename = "";
    input.value = "";
    result.hidden = true;
    get("hash-values").hidden = true;
    progress.value = 0;
  }

  function verify(files) {
    reset();
    result.hidden = false;
    const file = files[0];
    get("hash-name").textContent = file?.name || "No file selected";
    if (files.length !== 1) return report("error", "Choose one file at a time.");
    if (!file.size) return report("error", "This file is empty. Choose a complete package.");
    if (!window.crypto?.subtle) return report("error", "Browser verification requires HTTPS or localhost. Use the manual checks below.");
    // Web Crypto hashes a whole buffer. Limit memory use on constrained devices.
    if (file.size > 256 * 1024 * 1024) return report("error", "For files larger than 256 MiB, use the manual checks below.");
    filename = file.name;
    if (hashes.has(filename)) get("hash-name").textContent = identify(filename) + " · " + filename;
    const job = new FileReader();
    reader = job;
    report("busy", "Reading file locally…");
    job.onprogress = event => {
      if (reader !== job) return;
      const percent = Math.floor(event.loaded / file.size * 100);
      progress.value = percent;
      message.textContent = "Reading locally · " + percent + "%";
    };
    job.onerror = () => {
      if (reader !== job) return;
      reader = null;
      report("error", "Could not read this file. Select it again or verify manually.");
    };
    job.onload = async () => {
      if (reader !== job) return;
      progress.removeAttribute("value");
      report("busy", "Calculating SHA-256…");
      try {
        const buffer = await crypto.subtle.digest("SHA-256", job.result);
        if (reader !== job) return;
        calculated = Array.from(new Uint8Array(buffer), byte => byte.toString(16).padStart(2, "0")).join("");
        progress.value = 100;
        compare();
      } catch {
        if (reader === job) report("error", "Could not calculate SHA-256. Use the manual checks below.");
      } finally {
        if (reader === job) reader = null;
      }
    };
    job.readAsArrayBuffer(file);
  }
  zone.onclick = () => input.click();
  input.onchange = () => verify([...input.files]);
  clear.onclick = () => { reset(); zone.focus(); };
  zone.ondragover = event => {
    event.preventDefault();
    zone.classList.add("dragging");
  };
  zone.ondragleave = event => {
    if (!zone.contains(event.relatedTarget)) zone.classList.remove("dragging");
  };
  zone.ondrop = event => {
    event.preventDefault();
    zone.classList.remove("dragging");
    verify([...event.dataTransfer.files]);
  };
})();
