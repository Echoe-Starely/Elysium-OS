// Appearance sliders and selection indicators share the same glass treatments.
const rail = { tint: "var(--range-rail-tint)", blur: 2 } as const;

export const filledRail = { ...rail, opacity: 58, displacement: 10 } as const;
export const remainingRail = { ...rail, opacity: 18, optical: false } as const;
