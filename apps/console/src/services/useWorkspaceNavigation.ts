import { createMotionController, type ElysiumMotionController } from "@elysium/ui";
import { nextTick, onBeforeUnmount, ref, type Ref } from "vue";
import { timing } from "../integrations/elysium-ui/appearance";

export function useWorkspaceNavigation(root: Ref<HTMLElement | undefined>, initial: string) {
  const application = ref(initial);
  const requestedApplication = ref(initial);
  let generation = 0;
  let motion: ElysiumMotionController | undefined;
  let travel: { element: HTMLElement; away: string } | undefined;
  let systemScroll = 0;

  function navigation(app: string) {
    const selector = `.console-applications > [data-workspace-panel="${CSS.escape(app)}"] [data-workspace-navigation]`;
    return root.value?.querySelector<HTMLElement>(selector);
  }

  function clearSlide() {
    motion?.cancel("navigation");
    travel = undefined;
  }

  async function slide(app: string, entering: boolean) {
    const scope = root.value;
    const element = navigation(app);
    if (!scope || !element?.animate || document.hidden || matchMedia("(prefers-reduced-motion: reduce)").matches) return;
    const continuing = travel?.element === element;
    if (!travel || !continuing) {
      const rect = element.getBoundingClientRect();
      if (!rect.width || !rect.height || rect.bottom <= 0 || rect.top >= window.innerHeight) return;
      const left = element.closest(".console-layout--left") && getComputedStyle(element).position === "fixed";
      // Keep the resting bounds: measuring a moving bar would shorten its exit on reversal.
      travel = { element, away: left ? `-${Math.ceil(rect.right + 8)}px 0px` : `0px -${Math.ceil(rect.bottom + 8)}px` };
    }
    motion ??= createMotionController(scope);
    const origin = "0px 0px";
    // Keep the outgoing rail in motion until close to the handoff. The standard
    // entrance curve reaches the offscreen edge too early when used for exit.
    const slideTiming = entering ? timing(260) : { ...timing(180), easing: "cubic-bezier(.33,.55,.62,.77)" };
    await motion[continuing ? "retarget" : "play"]("navigation", element, {
      keyframes: [{ translate: entering ? travel.away : origin }, { translate: entering ? origin : travel.away }],
      timing: slideTiming, reducedMotion: "system",
    }).finished;
  }

  async function switchApplication(value: string) {
    if (value === requestedApplication.value) return;
    const turn = ++generation;
    const previous = application.value;
    requestedApplication.value = value;
    if (previous !== value) {
      if (previous === "console") systemScroll = window.scrollY;
      // Native tabs select immediately. Keep the outgoing content painted and inert until its navigation clears.
      await nextTick();
      if (turn !== generation) return;
      await slide(previous, false);
      if (turn !== generation) return;
      application.value = value;
      await nextTick();
      if (turn !== generation) return;
      window.scrollTo({ top: value === "console" ? systemScroll : 0, behavior: "instant" });
    } else if (!travel) {
      return;
    }
    await slide(value, true);
    if (turn !== generation) return;
    clearSlide();
  }

  function resetApplication() {
    ++generation;
    clearSlide();
    requestedApplication.value = application.value = "console";
  }
  onBeforeUnmount(() => { ++generation; motion?.dispose(); });
  return { application, requestedApplication, switchApplication, resetApplication };
}
