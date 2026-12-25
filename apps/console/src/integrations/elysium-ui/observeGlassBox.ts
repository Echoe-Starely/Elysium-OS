type ApplyBox = (width: number, height: number, corner: string) => void;

const callbacks = new WeakMap<HTMLElement, ApplyBox>();
let observer: ResizeObserver | undefined;

export function observeGlassBox(element: HTMLElement, apply: ApplyBox) {
  // ResizeObserver runs after layout and before paint. Read the entire delivery
  // before writing a filter, so a neighbouring card cannot invalidate these reads.
  observer ??= new ResizeObserver(entries => {
    const boxes = entries.map(entry => {
      const target = entry.target as HTMLElement;
      const style = getComputedStyle(target);
      const corner = style.borderTopLeftRadius;
      const box = entry.borderBoxSize?.[0];
      // The filter uses physical CSS pixel dimensions rounded like offsetWidth/Height.
      if (box) {
        const vertical = !style.writingMode.startsWith("horizontal");
        const width = Math.round(vertical ? box.blockSize : box.inlineSize);
        const height = Math.round(vertical ? box.inlineSize : box.blockSize);
        return { target, width, height, corner };
      }
      return { target, width: target.offsetWidth, height: target.offsetHeight, corner };
    });
    for (const { target, width, height, corner } of boxes) {
      callbacks.get(target)?.(width, height, corner);
    }
  });
  const sizes = observer;
  callbacks.set(element, apply);
  sizes.observe(element, { box: "border-box" });
  return {
    refresh() {
      // An optical preference or corner style can change without resizing the box.
      sizes.unobserve(element);
      sizes.observe(element, { box: "border-box" });
    },
    dispose() {
      sizes.unobserve(element);
      callbacks.delete(element);
    },
  };
}
