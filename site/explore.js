(() => {
  const explore = document.getElementById("explore");
  const menu = document.getElementById("sections");
  function setMenu(open) {
    menu.hidden = !open;
    explore.setAttribute("aria-expanded", open);
  }
  explore.onclick = () => setMenu(menu.hidden);
  document.addEventListener("click", event => {
    if (!explore.contains(event.target)) setMenu(false);
  });
  document.addEventListener("focusin", event => {
    if (!menu.contains(event.target) && event.target !== explore) setMenu(false);
  });
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && !menu.hidden) {
      setMenu(false);
      explore.focus();
    }
  });

  const stages = [...document.querySelectorAll(".stages button")];
  const next = document.getElementById("next-stage");
  let current = 0;
  function showStage(index) {
    current = index;
    stages.forEach((button, i) => {
      button.setAttribute("aria-pressed", i === index);
      button.classList.toggle("complete", i < index);
      document.getElementById(button.getAttribute("aria-controls")).hidden = i !== index;
    });
    next.firstChild.textContent = index === stages.length - 1 ? "Start again " : "Next step ";
    document.querySelector(".stages").style.setProperty("--progress", index / (stages.length - 1));
  }
  stages.forEach((button, index) => {
    button.onclick = () => showStage(index);
  });
  next.onclick = () => showStage((current + 1) % stages.length);

  const examples = [
    {
      label: "Distinct destination ports", units: "ports in 10 seconds", max: 30, initial: 12,
      boundary: "15 or more", severity: n => n >= 15 ? "High" : "",
      explanation: "VIPER counts distinct ports reached by TCP SYN packets from one source to one host. A separate rule checks for one service across many hosts."
    },
    {
      label: "UDP packet rate", units: "packets per second", max: 250, initial: 140,
      boundary: "100 high · 200 critical", severity: n => n >= 200 ? "Critical" : n >= 100 ? "High" : "",
      explanation: "Each source has a one-second window. VIPER measures UDP, ICMP and TCP SYN rates separately. At twice the configured threshold the severity becomes critical."
    },
    {
      label: "Distinct connection attempts", units: "attempts in 30 seconds", max: 20, initial: 10,
      boundary: "10 or more", severity: n => n >= 10 ? "High" : "",
      explanation: "VIPER groups attempts by source, destination and monitored service. It filters out retransmissions. Check the host logs to confirm authentication outcomes."
    },
    {
      label: "Packet size deviation", units: "standard deviations", max: 6, step: 0.1, initial: 3.5,
      boundary: "Above 3", severity: n => n > 3 ? "Medium" : "",
      explanation: "After at least 20 trusted samples, VIPER compares packet size with the source’s rolling 60-second baseline. Flagged outliers stay out of the baseline."
    }
  ];
  const choices = document.querySelectorAll(".rules button");
  const slider = document.getElementById("sample");
  const experiment = document.querySelector(".experiment");
  const severity = document.getElementById("severity");
  let example;
  function updateMeter() {
    const value = slider.valueAsNumber;
    const level = example.severity(value);
    experiment.dataset.level = level;
    experiment.style.setProperty("--fill", value / example.max);
    document.getElementById("count").textContent = value;
    severity.textContent = level ? level + " severity" : "No alert";
    slider.setAttribute("aria-valuetext", value + " " + example.units + ", " + severity.textContent);
  }
  function selectExample(index) {
    example = examples[index];
    choices.forEach((button, i) => button.setAttribute("aria-pressed", i === index));
    slider.max = example.max;
    slider.step = example.step || 1;
    slider.value = example.initial;
    experiment.querySelector("label").textContent = example.label;
    document.getElementById("units").textContent = example.units;
    document.getElementById("boundary").textContent = example.boundary;
    document.getElementById("maximum").textContent = example.max;
    document.getElementById("explanation").textContent = example.explanation;
    updateMeter();
  }
  choices.forEach((button, i) => {
    button.onclick = () => selectExample(i);
  });
  slider.oninput = updateMeter;
  selectExample(0);

  for (const toggle of document.querySelectorAll(".disclosure button")) {
    const answer = toggle.nextElementSibling;
    toggle.onclick = () => {
      answer.inert = !answer.inert;
      toggle.setAttribute("aria-expanded", !answer.inert);
    };
  }
})();
