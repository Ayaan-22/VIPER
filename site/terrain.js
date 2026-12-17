// Project a sequence of ridges onto a fine grid behind the download heading.
(() => {
  const canvas = document.querySelector("canvas");
  const ctx = canvas.getContext("2d");
  if (!ctx) return;

  const layer = document.getElementById("packets");
  const pen = layer.getContext("2d");
  const modes = document.querySelectorAll(".modes button");
  const pause = document.getElementById("pause");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const routes = [];
  let mode = 0;
  let paused = reduced.matches;
  let visible = false;
  let frame;
  let elapsed = 0;
  let last = 0;

  // Animate only the packets. The projected mesh is cached on the base canvas.
  function paintPackets() {
    pen.clearRect(0, 0, layer.width, layer.height);
    const light = document.documentElement.dataset.theme === "light";
    const color = (light ? ["#047857", "#b45309", "#be123c"] : ["#7fffd4", "#fbbf24", "#fb7185"])[mode];
    pen.fillStyle = color;
    pen.strokeStyle = color;
    const count = [12, 26, 64][mode];
    for (let i = 0; i < count; i++) {
      const route = routes[(i * 7) % routes.length];
      const speed = (1 + i % 5 * .12) * [12, 19, 36][mode];
      const pos = (elapsed * speed + i * 37) % 100;
      const start = Math.floor(pos);
      const fraction = pos - start;
      const [x, y] = route[start];
      const [nextX, nextY] = route[start + 1];
      const px = x + fraction * (nextX - x);
      const py = y + fraction * (nextY - y);
      pen.globalAlpha = .95;
      pen.beginPath();
      pen.arc(px, py, 2.3, 0, 2*Math.PI);
      pen.fill();
      pen.globalAlpha = .3;
      pen.beginPath();
      pen.moveTo(px, py);
      for (let j = start; j >= Math.max(0, start-4); j--) pen.lineTo(...route[j]);
      pen.stroke();
    }
  }

  function tick(time) {
    if (time - last >= 32) {
      elapsed += Math.min(time - last, 64) / 1000;
      last = time;
      paintPackets();
    }
    frame = requestAnimationFrame(tick);
  }
  function syncMotion() {
    cancelAnimationFrame(frame);
    pause.textContent = paused ? "▶" : "Ⅱ";
    pause.setAttribute("aria-label", paused ? "Play animation" : "Pause animation");
    if (visible && !paused && !document.hidden && routes.length) frame = requestAnimationFrame(tick);
  }
  pause.onclick = () => {
    paused = !paused;
    syncMotion();
  };
  reduced.onchange = () => {
    paused = reduced.matches;
    syncMotion();
  };
  document.addEventListener("visibilitychange", syncMotion);
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    syncMotion();
  }).observe(layer);
  modes.forEach((button, index) => {
    button.onclick = () => {
      mode = index;
      for (const item of modes) item.setAttribute("aria-pressed", item === button);
      document.querySelector("output").textContent = ["128 packets/s", "42 ports / 5s", "8,640 packets/s"][mode];
      if (routes.length) paintPackets();
    };
  });

  function draw() {
    const { clientWidth: width, clientHeight: height } = canvas;
    const scale = Math.min(devicePixelRatio, 2);
    canvas.width = width * scale;
    canvas.height = height * scale;
    ctx.scale(scale, scale);
    layer.width = canvas.width;
    layer.height = canvas.height;
    pen.scale(scale, scale);
    pen.lineWidth = 2;
    routes.length = 0;
    const light = document.documentElement.dataset.theme === "light";
    const ink = light ? "#047857" : "#34d399";
    ctx.strokeStyle = ink;
    ctx.fillStyle = ink;
    ctx.lineWidth = 0.8;
    ctx.globalAlpha = 0.1;
    for (let x = 0; x < width; x += 38) {
      for (let y = 14; y < height; y += 38) ctx.fillRect(x, y, 1.6, 1.6);
    }
    const glow = ctx.createRadialGradient(width * .66, height * .54, 0, width * .66, height * .54, width * .45);
    glow.addColorStop(0, ink);
    glow.addColorStop(1, "transparent");
    ctx.fillStyle = glow;
    ctx.fillRect(0, 0, width, height);

    const hill = (x, z) => Math.exp(-x*x - z*z);
    const beacons = [];
    let previous = [];
    for (let row = 0; row <= 48; row++) {
      const z = row / 48;
      const points = [];
      for (let col = 0; col <= 100; col++) {
        const x = col / 100;
        const elevation = .49 * hill((x-.65+z*.13)/.13, (z-.31)/.24)
          + .27 * hill((x-.34)/.12, (z-.52)/.22)
          + .34 * hill((x-.93)/.16, (z-.63)/.24)
          + .055 * Math.sin(x*15 + z*7) + .038 * Math.cos(x*24-z*10);
        const px = (x + (x-.5)*z*.32) * width;
        const py = (.52 + .48*z - elevation) * height;
        points.push([px, py]);
        if ((row === 15 && col === 61) || (row === 24 && col === 34) || (row === 32 && col === 85)) {
          beacons.push([px, py]);
        }
      }
      ctx.beginPath();
      ctx.moveTo(...points[0]);
      for (const point of points) ctx.lineTo(...point);
      ctx.lineTo(width*1.2, height);
      ctx.lineTo(-width*.2, height);
      ctx.fillStyle = light ? "#f5f7fb" : "#080b10";
      ctx.globalAlpha = .83;
      ctx.fill();
      ctx.globalAlpha = (.25 + .52*Math.sin(z*Math.PI)) * (1-z**3);
      ctx.stroke();
      ctx.globalAlpha *= .42;
      ctx.beginPath();
      previous.forEach((point, i) => {
        ctx.moveTo(...point);
        ctx.lineTo(...points[i]);
      });
      ctx.stroke();
      if (row >= 8 && row <= 39) routes.push(points);
      previous = points;
    }
    for (const [x,y] of beacons) {
      ctx.fillStyle = ink;
      ctx.globalAlpha = .65;
      ctx.fillRect(x,y-height*.11,1,height*.11);
      ctx.beginPath();
      ctx.arc(x,y,9,0,Math.PI*2);
      ctx.stroke();
      ctx.globalAlpha = 1;
      ctx.shadowBlur = 12;
      ctx.shadowColor = ink;
      ctx.beginPath();
      ctx.arc(x,y,3.5,0,Math.PI*2);
      ctx.fill();
      ctx.shadowBlur = 0;
    }
    paintPackets();
    syncMotion();
  }
  new ResizeObserver(draw).observe(canvas);
  new MutationObserver(draw).observe(document.documentElement, { attributeFilter: ["data-theme"] });
})();
