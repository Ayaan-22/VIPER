// Perspective projection keeps the shield, orbital paths and packet trails in one scene.
(() => {
  const hero = document.querySelector(".hero");
  const terrain = hero.querySelector("canvas");
  const layer = document.getElementById("packets");
  const grid = terrain.getContext("2d");
  const ctx = layer.getContext("2d");
  if (!grid || !ctx) return;

  const pause = document.getElementById("pause");
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  const compact = matchMedia("(max-width: 680px)");
  const modes = hero.querySelectorAll(".modes button");
  const traffic = [
    { rate: "128 packets/s", speed: .55, count: 9, dark: "#6affd3", light: "#008262" },
    { rate: "42 ports / 5s", speed: 1.1, count: 18, dark: "#ffc151", light: "#b45309" },
    { rate: "8,640 packets/s", speed: 1.85, count: 36, dark: "#ff6685", light: "#be123c" },
  ];
  const circle = 2 * Math.PI;
  const pointer = { x: 0, y: 0 };
  let width, height, centerX, centerY, unit, light;
  let tiltX = 0;
  let tiltY = 0;
  let mode = traffic[0];
  let density = mode.count;
  let speed = mode.speed;
  let phase = 0;
  let time = 0;
  let pulse = 1;
  let paused = reduced.matches;
  let visible = false;
  let frame;
  let last = 0;

  function project(x, y, z) {
    const scale = unit * 750 / (750 - z);
    return [centerX + scale * x, centerY + scale * y];
  }

  function path(points, fill, stroke, lineWidth = 1) {
    ctx.beginPath();
    ctx.moveTo(...points[0]);
    for (let i = 1; i < points.length; i++) ctx.lineTo(...points[i]);
    if (fill) {
      ctx.closePath();
      ctx.fillStyle = fill;
      ctx.fill();
    }
    if (stroke) {
      ctx.lineWidth = lineWidth * unit;
      ctx.strokeStyle = stroke;
      ctx.stroke();
    }
  }

  function gradient(x, y, stops) {
    const paint = ctx.createLinearGradient(centerX-x*unit, centerY-y*unit, centerX+x*unit, centerY+y*unit);
    for (const [offset, color] of stops) paint.addColorStop(offset, color);
    return paint;
  }

  // Static atmosphere and wireframe. The moving layers render independently.
  function drawGrid() {
    const ink = light ? "#00835f" : "#34d399";
    const glow = grid.createRadialGradient(centerX, centerY, 0, centerX, centerY, 310*unit);
    glow.addColorStop(0, light ? "#10b98136" : "#00e9a62e");
    glow.addColorStop(1, "transparent");
    grid.fillStyle = glow;
    grid.fillRect(0, 0, width, height);
    grid.fillStyle = ink;
    grid.globalAlpha = .18;
    for (let x = 0; x < width; x += 28) {
      for (let y = 10; y < height; y += 28) grid.fillRect(x, y, 1.4, 1.4);
    }
    grid.lineWidth = .8;
    grid.strokeStyle = ink;
    let previous = [];
    for (let row = 0; row <= 35; row++) {
      const points = [];
      const z = row / 35;
      grid.globalAlpha = (.15 + .25*Math.sin(z*Math.PI)) * (1-z*z);
      grid.beginPath();
      for (let col = -45; col <= 45; col++) {
        const x = col * 11;
        const wave = Math.sin(x/78 + z*6) * 30 + Math.cos(x/45 - z*3)*14;
        const y = 110 + z*95 + wave - Math.min(120, x*x/1150);
        const point = project(x, y, z*290-115);
        points.push(point);
        grid.lineTo(...point);
      }
      grid.stroke();
      grid.globalAlpha *= .5;
      grid.beginPath();
      previous.forEach((point, i) => {
        grid.moveTo(...point);
        grid.lineTo(...points[i]);
      });
      grid.stroke();
      previous = points;
    }
  }

  const shield = [[-86,-88],[86,-88],[66,39],[0,96],[-66,39]];
  const letter = [[-53,-53],[-23,-53],[0,18],[23,-53],[53,-53],[11,52],[-11,52]];
  function drawShield() {
    const yaw = -.24 + tiltX*.58 + Math.sin(time*.8)*.13;
    const pitch = .1 - tiltY*.39 + Math.cos(time*.62)*.065;
    const lift = Math.sin(time*1.35)*6;
    const cosY = Math.cos(yaw), sinY = Math.sin(yaw);
    const cosX = Math.cos(pitch), sinX = Math.sin(pitch);
    function face(vertices, scale, depth) {
      return vertices.map(([x,y]) => {
        const z = depth*cosY - x*scale*sinY;
        return project(x*scale*cosY + depth*sinY, y*scale*cosX - z*sinX + lift, z*cosX + y*scale*sinX);
      });
    }
    const rear = face(shield, 1, -22);
    const rim = face(shield, 1, 12);
    const front = face(shield, .91, 21);
    path(rear, "#04382f", "#50e9bd", 2);
    for (let i = 0; i < rim.length; i++) {
      const j = (i+1) % rim.length;
      path([rear[i],rear[j],rim[j],rim[i]], ["#24806e","#075449","#0a7760","#064536","#188f72"][i], "#37d4aa");
    }
    path(rim, gradient(32,88,[[0,"#d1fff3"],[.4,"#32e4b1"],[.7,"#047155"],[1,"#6affdb"]]), "#8affdf", 1.4);
    path(front, gradient(75,65,[[0,"#54faca"],[.43,"#11d398"],[1,"#008f72"]]), "#076b56");
    // Move a narrow reflection across the bevel as the viewing angle changes.
    const shine = .5 + .35*Math.sin(time*.65 + yaw*2);
    path(front, gradient(112,32,[
      [shine-.14,"#ffffff00"],[shine,"#ffffff32"],[shine+.14,"#ffffff00"]
    ]));
    const mid = face([[0,0]],1,21)[0];
    path([front[0],front[1],mid], "#ddfff92e");
    path([front[1],front[2],front[3],mid], "#003b351f");
    path([front[4],front[3],mid], "#e4fff61a");
    path(face(letter, 1.04, 21), "#9bffe9");
    path(face(letter, 1, 22), "#062f29");
    path(face(letter, .95, 25), gradient(0,55,[[0,"#06191b"],[1,"#073b32"]]));
  }

  // Each orbit is split at the depth plane to pass behind and in front of the shield.
  function orbit(angle, lane) {
    const radius = 206 + lane*27;
    const x = Math.cos(angle)*radius;
    const depth = Math.sin(angle)*radius;
    const slope = (lane-1)*.4 + tiltX*.14 + Math.sin(time*.32)*.065;
    const y = depth*(.25 + .055*lane + tiltY*.1);
    return project(x*Math.cos(slope)-y*Math.sin(slope), x*Math.sin(slope)+y*Math.cos(slope), depth);
  }

  function drawOrbits(front) {
    const color = light ? mode.light : mode.dark;
    const start = front ? 0 : Math.PI;
    for (let lane = 0; lane < 3; lane++) {
      const arc = [];
      for (let i = 0; i <= 80; i++) arc.push(orbit(start + i*Math.PI/80, lane));
      ctx.globalAlpha = front ? .32 : .21;
      path(arc, null, color, 1);
    }
    for (let i = 0; i < density; i++) {
      const lane = i%3;
      const angle = (phase * (.8 + .11*(i%5)) + i*2.4) % circle;
      if ((angle < Math.PI) !== front) continue;
      const [x,y] = orbit(angle,lane);
      const tail = orbit(angle-.35,lane);
      const fade = ctx.createLinearGradient(...tail,x,y);
      fade.addColorStop(0, "transparent");
      fade.addColorStop(1, color);
      const trail = [];
      for (let step = 10; step >= 0; step--) trail.push(orbit(angle-step*.035,lane));
      ctx.globalAlpha = (front ? 1 : .65)*Math.min(1,density-i);
      path(trail,null,fade,front ? 2 : 1.4);
      ctx.fillStyle = color;
      ctx.beginPath();
      ctx.arc(x,y,(front ? 3.4 : 2.5)*unit,0,circle);
      ctx.fill();
      ctx.globalAlpha *= .18;
      ctx.beginPath();
      ctx.arc(x,y,8*unit,0,circle);
      ctx.fill();
    }
    ctx.globalAlpha = 1;
  }

  function render() {
    ctx.clearRect(0, 0, width, height);
    ctx.save();
    ctx.translate(tiltX * unit * 10, tiltY * unit * 7);
    if (pulse < 1) {
      ctx.globalAlpha = .7*(1-pulse);
      ctx.strokeStyle = light ? mode.light : mode.dark;
      ctx.lineWidth = 2*unit;
      ctx.beginPath();
      ctx.arc(centerX,centerY,(72 + pulse*210)*unit,0,circle);
      ctx.stroke();
      ctx.globalAlpha = 1;
    }
    drawOrbits(false);
    drawShield();
    drawOrbits(true);
    ctx.restore();
  }

  function tick(now) {
    const delta = Math.min(64, now-last)/1000;
    if (delta >= (compact.matches ? .032 : .016)) {
      last = now;
      const ease = 1 - Math.exp(-delta*6);
      tiltX += (pointer.x-tiltX)*ease;
      tiltY += (pointer.y-tiltY)*ease;
      speed += (mode.speed-speed)*ease;
      density += (mode.count-density)*ease;
      phase += speed*delta;
      pulse = Math.min(1, pulse+delta);
      time += delta;
      render();
    }
    frame = requestAnimationFrame(tick);
  }
  function syncMotion() {
    cancelAnimationFrame(frame);
    pause.textContent = paused ? "▶" : "Ⅱ";
    pause.setAttribute("aria-label", paused ? "Play animation" : "Pause animation");
    if (visible && !paused && !document.hidden) {
      last = performance.now();
      frame = requestAnimationFrame(tick);
    }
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

  function track(event) {
    if (paused) return;
    const bounds = layer.getBoundingClientRect();
    const clamp = value => Math.max(-1, Math.min(1, value));
    pointer.x = clamp((event.clientX-bounds.left-centerX)/(280*unit));
    pointer.y = clamp((event.clientY-bounds.top-centerY)/(200*unit));
  }
  function resetPointer() {
    pointer.x = pointer.y = 0;
  }
  hero.addEventListener("pointermove", track);
  hero.addEventListener("pointerleave", resetPointer);
  hero.addEventListener("pointercancel", resetPointer);
  hero.addEventListener("pointerdown", event => {
    if (paused || event.target.closest("button,a")) return;
    track(event);
    pulse = 0;
  });

  modes.forEach((button,index) => {
    button.onclick = () => {
      mode = traffic[index];
      for (const item of modes) item.setAttribute("aria-pressed", item === button);
      hero.querySelector("output").textContent = mode.rate;
      if (paused) {
        density = mode.count;
        speed = mode.speed;
        pulse = 1;
        render();
      } else {
        pulse = 0;
      }
    };
  });

  function resize() {
    width = layer.clientWidth;
    height = layer.clientHeight;
    if (!width || !height) return;
    const ratio = Math.min(devicePixelRatio, 2);
    for (const context of [grid,ctx]) {
      context.canvas.width = Math.round(width*ratio);
      context.canvas.height = Math.round(height*ratio);
      context.scale(ratio,ratio);
    }
    light = document.documentElement.dataset.theme === "light";
    centerX = width/2;
    centerY = height*(compact.matches ? .44 : .41);
    unit = Math.min(width/620, height/405);
    // Match the loader to the projected shield in viewport coordinates.
    const orbit = document.querySelector(".loader-orbit");
    if (orbit && !reduced.matches) {
      const bounds = layer.getBoundingClientRect();
      const targetY = bounds.top + bounds.height * centerY / height;
      if (targetY < innerHeight && targetY > 0) {
        orbit.style.setProperty("--dock-x", bounds.left + bounds.width / 2 - orbit.offsetLeft - orbit.offsetWidth / 2 + "px");
        orbit.style.setProperty("--dock-y", targetY - orbit.offsetTop - orbit.offsetHeight / 2 + "px");
        orbit.style.setProperty("--dock-scale", 2 * unit);
      }
    }
    drawGrid();
    render();
  }
  new ResizeObserver(resize).observe(layer);
  new MutationObserver(resize).observe(document.documentElement, {attributeFilter:["data-theme"]});
  resize();
})();
