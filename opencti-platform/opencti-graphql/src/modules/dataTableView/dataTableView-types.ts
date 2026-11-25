import type { BasicStoreEntity, StoreEntity } from '../../types/store';
import type { StixObject } from '../../types/stix-2-1-common';

export const ENTITY_TYPE_DATATABLE_VIEW = 'DataTableView';

export interface BasicStoreEntityDataTableView extends BasicStoreEntity {
  name: string;
  /** The list the view is for: the storage key of the list. */
  scope: string;
  /** JSON array of { id, visible, percentWidth }. */
  columns: string;
  order_by?: string;
  order_mode?: string;
}

export interface StoreEntityDataTableView extends StoreEntity {
  name: string;
  scope: string;
  columns: string;
  order_by?: string;
  order_mode?: string;
}

export interface StixDataTableView extends StixObject {
  name: string;
  scope: string;
  columns: string;
  order_by?: string;
  order_mode?: string;
}
