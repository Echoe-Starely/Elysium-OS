import * as vue from "vue";
import * as ui from "@elysium/ui";
import * as auth from "./authGateway";
import * as language from "./language";
import * as appearance from "../integrations/elysium-ui/appearance";
import WorkspacePlaceholder from "../components/WorkspacePlaceholder.vue";

// Only the two platform-signed native integrations share the console's Vue
// context. Installed HTML applications run inside opaque sandboxed frames.
Object.defineProperty(globalThis, "__elysiumHostV1", {
  value: Object.freeze({ vue, ui, auth, language, appearance }),
});
function page(id: "world" | "chat") {
  const url = "/assets/elysium-" + id + ".js";
  return vue.defineAsyncComponent({
    loader: () => import.meta.env.DEV
      ? (id === "world" ? import("../pages/WorldPage.vue") : import("../pages/ChatPage.vue"))
      : import(/* @vite-ignore */ url),
    // A restored tab has no outgoing panel to cover a slow module fetch.
    delay: 0,
    loadingComponent: vue.defineComponent({
      // Vue forwards the app props to this component. Keep session data off the DOM.
      inheritAttrs: false,
      setup: () => () => vue.h("div", { class: "app-view" }, [
        vue.h("div", { class: "app-page" }, [
          vue.h(WorkspacePlaceholder, {
            title: id === "world" ? "Elysium World" : "Elysium Chat",
            description: "",
            checking: true,
          }),
        ]),
      ]),
    }),
    timeout: 20_000,
    errorComponent: vue.defineComponent({
      inheritAttrs: false,
      setup: () => () => vue.h("p", { role: "alert" },
        language.t("应用界面未加载，请刷新页面重试。", "Reload to retry loading this app.")),
    }),
  });
}
export const WorldPage = page("world");
export const ChatPage = page("chat");
