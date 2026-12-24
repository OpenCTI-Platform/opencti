export const coveredProbe = (value: number) => value * 2;

export const uncoveredProbe = (value: number) => {
  const doubled = value * 2;
  return doubled + 1;
};
