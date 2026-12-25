import { defineConfig, mergeConfig } from "vitest/config";
import consoleConfig from "./vite.config";

export default mergeConfig(consoleConfig, defineConfig({
  // The custom host test needs client render functions, without a DOM emulator.
  test:{testTransformMode:{web:["**/World*.test.ts", "**/NativeCapacity.test.ts"]}},
}));
