import { createApp } from "vue";
import { defineElysiumElements } from "@elysium/ui";
import App from "./App.vue";

const root = document.querySelector<HTMLElement>("#app");
if (!root) throw new Error("Application root is missing.");
defineElysiumElements();
createApp(App).mount(root);
root.setAttribute("aria-busy", "false");
