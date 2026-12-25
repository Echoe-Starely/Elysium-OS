import * as vue from "vue";
import * as ui from "@elysium/ui";
import * as auth from "./authGateway";
import * as language from "./language";
import * as appearance from "../integrations/elysium-ui/appearance";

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
    timeout: 20_000,
    errorComponent: vue.defineComponent({
      setup: () => () => vue.h("p", { role: "alert" },
        language.t("应用界面未加载，请刷新页面重试。", "Reload to retry loading this app.")),
    }),
  });
}
export const WorldPage = page("world");
export const ChatPage = page("chat");
