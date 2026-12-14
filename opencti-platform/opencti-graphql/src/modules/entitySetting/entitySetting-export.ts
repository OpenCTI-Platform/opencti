import type { OverviewLayoutImportConfiguration } from './entitySetting-import-schema';
import { getOverviewLayoutCustomization } from './entitySetting-domain';
import type { BasicStoreEntityEntitySetting } from './entitySetting-types';

// The layout of an entity type as a configuration item: the widgets in their order, at a width the platform offers (6 or 12).
// The labels are not written, an import takes the ones of its own platform.
export const exportOverviewLayout = (entitySetting: BasicStoreEntityEntitySetting): OverviewLayoutImportConfiguration => ({
  target_type: entitySetting.target_type,
  overview_layout_customization: (getOverviewLayoutCustomization(entitySetting) ?? []).map(({ key, width }) => ({ key, width: width === 12 ? 12 : 6 })),
});
