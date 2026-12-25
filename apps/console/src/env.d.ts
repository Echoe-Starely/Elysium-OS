/// <reference types="vite/client" />

declare module "*.vue" {
  import type { DefineComponent } from "vue";
  const component: DefineComponent<Record<string, never>, Record<string, never>, unknown>;
  export default component;
}

declare module "vue" {
  export interface GlobalComponents {
    [elementName: `elysium-${string}`]: Record<string, unknown>;
  }
}

export {};
