// TAS-1466 (US.4): a color palette saved under a name and reused in any widget, dashboard or theme.
import type { BasicStoreEntity, StoreEntity } from '../../types/store';
import { STIX_EXT_OCTI } from '../../types/stix-2-1-extensions';
import type { StixObject, StixOpenctiExtensionSDO } from '../../types/stix-2-1-common';

export const ENTITY_TYPE_COLOR_PALETTE = 'ColorPalette';

// region Database types
export interface BasicStoreEntityColorPalette extends BasicStoreEntity {
  name: string;
  description?: string;
  colors: string[];
}

export interface StoreEntityColorPalette extends StoreEntity {
  name: string;
  description?: string;
  colors: string[];
}
// endregion

// region Stix type
export interface StixColorPalette extends StixObject {
  name: string;
  description?: string;
  colors: string[];
  extensions: {
    [STIX_EXT_OCTI]: StixOpenctiExtensionSDO;
  };
}
// endregion
