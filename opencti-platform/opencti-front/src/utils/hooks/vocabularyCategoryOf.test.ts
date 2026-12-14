import { describe, expect, it } from 'vitest';
import { vocabularyCategoryOf, widgetEntityTypes } from './useWidgetValueColors';
import type { Widget } from '../widget/widget';

const selection = (types: string[]) => ({
  filters: {
    mode: 'and',
    filters: types.length ? [{ key: 'entity_type', values: types, operator: 'eq', mode: 'or' }] : [],
    filterGroups: [],
  },
});

describe('vocabularyCategoryOf (TAS-1466 US.2)', () => {
  it('reads the incident severities for a widget on incidents only', () => {
    expect(vocabularyCategoryOf('severity', ['Incident'])).toEqual('incident_severity_ov');
  });

  it('reads the case severities for cases, a mix of types, or no type', () => {
    expect(vocabularyCategoryOf('severity', ['Case-Incident', 'Case-Rfi'])).toEqual('case_severity_ov');
    expect(vocabularyCategoryOf('severity', ['Incident', 'Case-Incident'])).toEqual('case_severity_ov');
    expect(vocabularyCategoryOf('severity')).toEqual('case_severity_ov');
  });

  it('keeps the single vocabulary of the other attributes', () => {
    expect(vocabularyCategoryOf('incident_type', ['Incident'])).toEqual('incident_type_ov');
    expect(vocabularyCategoryOf('entity_type', ['Incident'])).toBeUndefined();
    expect(vocabularyCategoryOf('name', ['Incident'])).toBeUndefined();
  });
});

describe('widgetEntityTypes', () => {
  it('collects the entity types filtered by every selection, once each', () => {
    const widget = { dataSelection: [selection(['Incident']), selection(['Incident', 'Report']), selection([])] };
    expect(widgetEntityTypes(widget as unknown as Pick<Widget, 'dataSelection'>)).toEqual(['Incident', 'Report']);
  });
});
