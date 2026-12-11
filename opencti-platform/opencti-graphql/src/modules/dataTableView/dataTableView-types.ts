import type { BasicStoreEntity, BasicStoreObject, StoreEntity } from '../../types/store';
import type { RefAttribute } from '../../schema/attribute-definition';
import type { StixObject } from '../../types/stix-2-1-common';

export const ENTITY_TYPE_DATATABLE_VIEW = 'DataTableView';

export interface BasicStoreEntityDataTableView extends BasicStoreEntity {
  name: string;
  /** The list the view is for: the storage key of the list. */
  scope: string;
  /** JSON array of { id, visible, percentWidth }. */
  columns: string;
  /** JSON of a filter group: a snapshot, not linked to a saved filter. */
  filters?: string;
  /** Number of rows per page. */
  page_size?: number;
  order_by?: string;
  order_mode?: string;
  redirection_mode?: string;
}

export interface StoreEntityDataTableView extends StoreEntity {
  name: string;
  scope: string;
  columns: string;
  /** JSON of a filter group: a snapshot, not linked to a saved filter. */
  filters?: string;
  /** Number of rows per page. */
  page_size?: number;
  order_by?: string;
  order_mode?: string;
  redirection_mode?: string;
}

export interface StixDataTableView extends StixObject {
  name: string;
  scope: string;
  columns: string;
  /** JSON of a filter group: a snapshot, not linked to a saved filter. */
  filters?: string;
  /** Number of rows per page. */
  page_size?: number;
  order_by?: string;
  order_mode?: string;
  redirection_mode?: string;
}

/** An attribute of an entity type that a list can display in a column: a value of its own, or references to other objects. */
export interface DataTableAttribute {
  name: string;
  /** Set for the references: the cell shows the objects referenced. */
  ref?: RefAttribute;
  /** Set for the users an object references (creators, assignees, participants): loaded as the API does, filtered by organization. */
  members?: 'creators' | 'assignees' | 'participants';
  /** Set for a custom field: its value is one of the custom field values of the object. */
  customField?: boolean;
  /**
   * Set when the lists can be sorted by this attribute: the value of orderBy (the id of its column),
   * and whether the search engine computes it with a script (runtime mappings, Elasticsearch only).
   */
  sortBy?: { value: string; runtime: boolean };
}

/** The value of an attribute of one row, resolved by the GraphQL resolvers of DataTableAttributeValue. */
export interface DataTableAttributeValueSource {
  name: string;
  element: BasicStoreObject;
  attribute: DataTableAttribute;
}
