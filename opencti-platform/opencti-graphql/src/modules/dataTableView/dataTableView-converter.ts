import type { StixDataTableView, StoreEntityDataTableView } from './dataTableView-types';
import { buildStixObject } from '../../database/stix-2-1-converter';

const convertDataTableViewToStix = (instance: StoreEntityDataTableView): StixDataTableView => {
  const stixObject = buildStixObject(instance);
  return {
    ...stixObject,
    name: instance.name,
    scope: instance.scope,
    columns: instance.columns,
    filters: instance.filters,
    page_size: instance.page_size,
    order_by: instance.order_by,
    order_mode: instance.order_mode,
    redirection_mode: instance.redirection_mode,
  };
};

export default convertDataTableViewToStix;
