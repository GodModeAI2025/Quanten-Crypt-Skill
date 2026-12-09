"use strict";

const demo = document.querySelector("[data-demo]");
if (demo) {
  const scenes = Array.from(demo.querySelectorAll(".scene"));
  const tabs = scenes.map((scene) => {
    const tab = document.createElement("button");
    tab.type = "button";
    tab.id = scene.id + "-tab";
    tab.textContent = scene.dataset.tab;
    tab.setAttribute("role", "tab");
    tab.setAttribute("aria-controls", scene.id);
    scene.setAttribute("role", "tabpanel");
    scene.setAttribute("aria-labelledby", tab.id);
    scene.tabIndex = 0;
    return tab;
  });

  function select(index, focus) {
    scenes.forEach((scene, i) => {
      const active = i === index;
      scene.hidden = !active;
      tabs[i].setAttribute("aria-selected", String(active));
      tabs[i].tabIndex = active ? 0 : -1;
    });
    if (focus) tabs[index].focus();
  }

  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => select(index, false));
    tab.addEventListener("keydown", (event) => {
      let next;
      switch (event.key) {
        case "ArrowRight": next = (index + 1) % tabs.length; break;
        case "ArrowLeft": next = (index + tabs.length - 1) % tabs.length; break;
        case "Home": next = 0; break;
        case "End": next = tabs.length - 1; break;
        default: return;
      }
      event.preventDefault();
      select(next, true);
    });
  });
  const list = demo.querySelector(".tab-slot");
  list.setAttribute("role", "tablist");
  list.setAttribute("aria-label", "Schritte der Beispielmigration");
  list.append(...tabs);
  select(0, false);
  demo.classList.add("enhanced");
}
