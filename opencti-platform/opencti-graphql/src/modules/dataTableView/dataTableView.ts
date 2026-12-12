import { v4 as uuidv4 } from 'uuid';
import convertDataTableViewToStix from './dataTableView-converter';
import { ENTITY_TYPE_DATATABLE_VIEW, type StixDataTableView, type StoreEntityDataTableView } from './dataTableView-types';
import { ABSTRACT_INTERNAL_OBJECT } from '../../schema/general';
import { type ModuleDefinition, registerDefinition } from '../../schema/module';
import { authorizedMembers, createdAt, creators } from '../../schema/attribute-definition';
import { DATATABLE_VIEWS_FEATURE_FLAG } from '../../config/conf';

const DATATABLE_VIEW_DEFINITION: ModuleDefinition<StoreEntityDataTableView, StixDataTableView> = {
  type: {
    id: 'datatable-view',
    name: ENTITY_TYPE_DATATABLE_VIEW,
    category: ABSTRACT_INTERNAL_OBJECT,
    aliased: false,
  },
  identifier: {
    definition: {
      [ENTITY_TYPE_DATATABLE_VIEW]: () => uuidv4(),
    },
  },
  // The attributes specific to the view are on the feature flag: without it, they are not in the mapping.
  attributes: [
    creators,
    createdAt,
    authorizedMembers,
    {
      name: 'name',
      label: 'Name',
      type: 'string',
      format: 'short',
      mandatoryType: 'external',
      editDefault: false,
      multiple: false,
      upsert: false,
      isFilterable: true,
      featureFlag: DATATABLE_VIEWS_FEATURE_FLAG,
    },
    {
      name: 'scope',
      label: 'Scope',
      type: 'string',
      format: 'short',
      mandatoryType: 'external',
      editDefault: false,
      multiple: false,
      upsert: false,
      isFilterable: true,
      featureFlag: DATATABLE_VIEWS_FEATURE_FLAG,
    },
    {
      name: 'columns',
      label: 'Columns',
      type: 'string',
      format: 'text',
      mandatoryType: 'external',
      editDefault: false,
      multiple: false,
      upsert: false,
      isFilterable: false,
      featureFlag: DATATABLE_VIEWS_FEATURE_FLAG,
    },
    {
      name: 'filters',
      label: 'Filters',
      type: 'string',
      format: 'text',
      mandatoryType: 'no',
      editDefault: false,
      multiple: false,
      upsert: false,
      isFilterable: false,
      featureFlag: DATATABLE_VIEWS_FEATURE_FLAG,
    },
    {
      name: 'page_size',
      label: 'Rows per page',
      type: 'numeric',
      precision: 'integer',
      mandatoryType: 'no',
      editDefault: false,
      multiple: false,
      upsert: false,
      isFilterable: false,
      featureFlag: DATATABLE_VIEWS_FEATURE_FLAG,
    },
    {
      name: 'order_by',
      label: 'Order by',
      type: 'string',
      format: 'short',
      mandatoryType: 'no',
      editDefault: false,
      multiple: false,
      upsert: false,
      isFilterable: false,
      featureFlag: DATATABLE_VIEWS_FEATURE_FLAG,
    },
    {
      name: 'order_mode',
      label: 'Order mode',
      type: 'string',
      format: 'short',
      mandatoryType: 'no',
      editDefault: false,
      multiple: false,
      upsert: false,
      isFilterable: false,
      featureFlag: DATATABLE_VIEWS_FEATURE_FLAG,
    },
    {
      name: 'redirection_mode',
      label: 'Redirection mode',
      type: 'string',
      format: 'short',
      mandatoryType: 'no',
      editDefault: false,
      multiple: false,
      upsert: false,
      isFilterable: false,
      featureFlag: DATATABLE_VIEWS_FEATURE_FLAG,
    },
  ],
  relations: [],
  representative: (instance: StixDataTableView) => {
    return instance.name;
  },
  converter_2_1: convertDataTableViewToStix,
};

registerDefinition(DATATABLE_VIEW_DEFINITION);
