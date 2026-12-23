// The "Absorbed entities" card isn't one of the customizable widgets of an overview: it only shows on the entities that
// absorbed another one. It takes the row below the details and the basic information, wherever the customization puts them.
export const ABSORBED_ENTITIES_WIDGET = 'absorbedEntities';
const MAIN_WIDGETS = ['details', 'basicInformation'];

export const withAbsorbedEntities = <T extends { key: string; width: number }>(layout: T[]): { key: string; width: number }[] => {
  const position = layout.reduce((last, { key }, index) => (MAIN_WIDGETS.includes(key) ? index + 1 : last), 0);
  return [...layout.slice(0, position), { key: ABSORBED_ENTITIES_WIDGET, width: 12 }, ...layout.slice(position)];
};
