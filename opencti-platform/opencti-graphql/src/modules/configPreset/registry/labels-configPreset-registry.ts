import { FilterMode, FilterOperator, LabelsOrdering, OrderingMode } from '../../../generated/graphql';
import { elRefreshIndices } from '../../../database/engine';
import { READ_INDEX_STIX_META_OBJECTS } from '../../../database/utils';
import { internalFindByIdsMapped } from '../../../database/middleware-loader';
import { findAllLabels, findLabelPaginated } from '../../../domain/label';
import { ENTITY_TYPE_LABEL } from '../../../schema/stixMetaObject';
import { exportLabel } from '../../label/label-export';
import { getLabelStandardId, importLabel } from '../../label/label-import';
import type { BasicStoreEntityLabel } from '../../label/label-types';
import type { ConfigPresetFamilyDefinition, ConfigPresetItemDefinition } from '../configPreset-types';
import type { ConfigPresetImporter } from '../import/configPreset-import-types';
import { buildConfigPresetConnection, taxonomyGroup, toAppliedStatus, toComputedItem, checkStandardId } from './common-configPreset-registry';

export const LABELS_FAMILY_ID = 'labels';

const labelsArgs = (ids?: string[] | null, excludedIds?: string[] | null) => {
  const filters = [
    ...(ids ? [{ key: ['standard_id'], values: ids }] : []),
    ...(excludedIds && excludedIds.length > 0 ? [{ key: ['standard_id'], values: excludedIds, operator: FilterOperator.NotEq }] : []),
  ];
  return {
    orderBy: LabelsOrdering.Value,
    orderMode: OrderingMode.Asc,
    filters: { mode: FilterMode.And, filters, filterGroups: [] },
  };
};

// A label is identified by its standard id everywhere: derived from its value, it is the same on every platform
const toLabelItem = (label: BasicStoreEntityLabel): ConfigPresetItemDefinition => ({
  id: label.standard_id,
  label: label.value,
  translatable: false,
  exporter: async () => exportLabel(label),
});

// The ids of the lookup are the standard ids of the bundle: one query for a slice of the items, never one per label
const LABELS_PREPARE_SIZE = 1000;

const labelsImporter: ConfigPresetImporter = {
  prepare: async (context, user, items, plan) => {
    const existing = plan.existingLabels ?? new Map<string, BasicStoreEntityLabel>();
    const ids = items.map((item) => item.id);
    for (let i = 0; i < ids.length; i += LABELS_PREPARE_SIZE) {
      // The read matches every id of a label, its stix ids too (a merge keeps the standard ids of the merged labels there): the labels
      // come keyed by all of them, as a lookup of one label by its id would find it
      const slice = ids.slice(i, i + LABELS_PREPARE_SIZE);
      let labels: Record<string, BasicStoreEntityLabel>;
      try {
        labels = await internalFindByIdsMapped(context, user, slice, { type: ENTITY_TYPE_LABEL, mapWithAllIds: true }) as unknown as Record<string, BasicStoreEntityLabel>;
      } catch (err) {
        // A map that misses the labels of this read would tell they do not exist: no map, each label is looked up
        plan.existingLabels = undefined;
        throw err;
      }
      Object.entries(labels).forEach(([id, label]) => existing.set(id, label));
      plan.onPrepared?.(Math.min(i + LABELS_PREPARE_SIZE, ids.length), ids.length);
    }
    plan.existingLabels = existing;
  },
  // Two labels of the bundle can write the same label: a merge keeps the standard ids of the merged labels in the one that remains, so
  // a bundle that holds a merged label and the one that remains gives the color of both to the same label. They run one after the other,
  // keyed by the label they write, in the order of the bundle: the color left is the one the labels written one at a time would leave.
  // A slice whose read ahead failed has no labels to tell it: its labels share one key and run one at a time.
  concurrencyKey: (item, plan) => {
    if (!plan.existingLabels) {
      return LABELS_FAMILY_ID;
    }
    return plan.existingLabels.get(item.id)?.internal_id ?? item.id;
  },
  compute: async (context, user, item, plan, mode) => {
    const value = typeof item.configuration.value === 'string' ? item.configuration.value.trim() : item.id;
    const label = { label: value, translatable: false };
    // The bundle id of a label is its standard id: the one of its value
    const mismatch = checkStandardId(item, label, [item.configuration.value], ([labelValue]) => getLabelStandardId(labelValue), 'The standard id of the label does not match its value');
    if (mismatch) {
      return mismatch;
    }
    return toComputedItem(label, await importLabel(context, user, item.configuration, { mode, dryRun: true }, plan.existingLabels));
  },
  apply: async (context, user, item, computed, mode, plan) => {
    // The labels read ahead by prepare, when the caller did: no lookup per label (none when the read ahead failed, it looks the label up)
    return toAppliedStatus(await importLabel(context, user, item.configuration, { mode, deferRefresh: plan.deferRefresh }, plan.existingLabels), computed);
  },
  // The labels of a real import were written without a refresh of their index: one refresh makes them all searchable
  finalize: async () => {
    await elRefreshIndices([READ_INDEX_STIX_META_OBJECTS]);
  },
};

// Labels: paged and searched through the label domain. A label has no copy, an import overwrites.
export const labelsFamily: ConfigPresetFamilyDefinition = {
  importer: labelsImporter,
  importPaged: true,
  // The labels do not depend on each other, and the importer only adds to the map of the read-ahead: written several at a time
  concurrent: true,
  id: LABELS_FAMILY_ID,
  label: 'Labels',
  description: 'Labels and their colors',
  group: taxonomyGroup,
  directory: 'taxonomy/labels',
  listItems: async (context, user, args) => {
    const { first, after, search, ids, excludedIds } = args;
    // An empty list of ids is no label: as a filter value it would match every label
    if (ids?.length === 0) {
      return buildConfigPresetConnection(args, [], 0, false);
    }
    const page = await findLabelPaginated(context, user, { first, after, search, ...labelsArgs(ids, excludedIds) });
    const edges = page.edges.map(({ cursor, node }: { cursor: string; node: BasicStoreEntityLabel }) => ({ cursor, node: toLabelItem(node) }));
    return buildConfigPresetConnection(args, edges, page.pageInfo.globalCount, page.pageInfo.hasNextPage);
  },
  resolveItems: async (context, user, ids, excludedIds) => {
    if (ids?.length === 0) {
      return [];
    }
    const labels: BasicStoreEntityLabel[] = await findAllLabels(context, user, labelsArgs(ids, excludedIds));
    return labels.map(toLabelItem);
  },
};
