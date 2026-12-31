import { describe, expect, it } from 'vitest';
import query from '../common/stix_core_objects/__generated__/StixCoreObjectsCustomAttributesQuery.graphql';
import { getCustomAttributesColumns } from './WidgetListsDefaultColumns';

interface Selection {
  kind: string;
  name?: string;
  alias?: string | null;
  type?: string;
  selections?: readonly Selection[];
}

const root = (query.fragment.selections[0] as unknown as Selection).selections ?? [];

const fieldNames = (selections: readonly Selection[] = []) => selections
  .filter(({ kind }) => kind !== 'InlineFragment')
  .map(({ alias, name }) => alias ?? name);

const fragmentFields = (type: string) => root
  .filter((selection) => selection.kind === 'InlineFragment' && selection.type === type)
  .flatMap(({ selections }) => fieldNames(selections));

const queriedFields = (entityType: string) => [
  ...fieldNames(root),
  ...fragmentFields('StixDomainObject'),
  ...fragmentFields(entityType.replaceAll('-', '')),
];

describe('Attributes widget query', () => {
  it.each([
    ['Indicator', 'pattern_type'],
    ['System', 'x_opencti_reliability'],
  ])('reads the %s %s column it offers', (entityType, attribute) => {
    expect(getCustomAttributesColumns(entityType).map((column) => column.attribute)).toContain(attribute);
    expect(queriedFields(entityType)).toContain(attribute);
  });
});
