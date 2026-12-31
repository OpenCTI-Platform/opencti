import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../utils/tests/test-render';
import type { WidgetColumn } from '../../../utils/widget/widget';
import WidgetCustomAttributesCard, { StixCoreObject } from './WidgetCustomAttributesCard';
import { getCustomAttributesColumns } from './WidgetListsDefaultColumns';

// The categories the backend serves (vocabularyCategories); the hook otherwise preloads its query on the application environment at import time.
vi.mock('../../../utils/hooks/useVocabularyCategory', async () => {
  const { findAttributeCategory } = await import('../../../utils/vocabulary/vocabularyCategory');
  const definitions = [
    { key: 'attack_resource_level_ov', entity_types: ['Threat-Actor-Group', 'Intrusion-Set'], fields: [{ key: 'resource_level' }] },
    { key: 'case_severity_ov', entity_types: ['Case-Incident', 'Case-Rfi', 'Case-Rft'], fields: [{ key: 'severity' }] },
    { key: 'incident_severity_ov', entity_types: ['Incident'], fields: [{ key: 'severity' }] },
    { key: 'malware_capabilities_ov', entity_types: ['Malware'], fields: [{ key: 'capabilities' }] },
    { key: 'threat_actor_group_sophistication_ov', entity_types: ['Threat-Actor-Group'], fields: [{ key: 'sophistication' }] },
    { key: 'threat_actor_individual_sophistication_ov', entity_types: ['Threat-Actor-Individual'], fields: [{ key: 'sophistication' }] },
  ];
  return {
    default: () => ({
      findCategory: (type: string) => definitions.find(({ key }) => key === type)?.key,
      attributeToCategory: (entityType: string | undefined, attribute: string) => findAttributeCategory(definitions, entityType, attribute),
    }),
  };
});

const columnOf = (entityType: string, attribute: string): WidgetColumn => {
  const column = getCustomAttributesColumns(entityType).find((c) => c.attribute === attribute);
  if (!column) throw new Error(`No ${attribute} column for ${entityType}`);
  return column;
};

const renderCard = (entityType: string, attribute: string, value: unknown, column = columnOf(entityType, attribute)) => {
  const data = { id: 'entity-id', entity_type: entityType, [attribute]: value } as unknown as StixCoreObject;
  const { relayEnv } = testRender(<WidgetCustomAttributesCard column={column} data={data} />);
  return relayEnv.mock.getAllOperations().map(({ request }) => request.variables);
};

describe('WidgetCustomAttributesCard open vocabularies', () => {
  it.each([
    ['Threat-Actor-Individual', 'resource_level', 'attack_resource_level_ov'],
    ['Threat-Actor-Individual', 'sophistication', 'threat_actor_individual_sophistication_ov'],
    ['Threat-Actor-Group', 'sophistication', 'threat_actor_group_sophistication_ov'],
  ])('reads %s %s in %s', (entityType, attribute, category) => {
    expect(renderCard(entityType, attribute, 'expert')).toEqual([{ category }]);
    expect(screen.getByText('expert')).toBeInTheDocument();
  });

  it('reads a multi-value attribute in its category', () => {
    const variables = renderCard('Malware', 'capabilities', ['anti-debugging', 'anti-sandbox']);
    expect(variables.length).toBeGreaterThan(0);
    variables.forEach((v) => expect(v).toEqual({ category: 'malware_capabilities_ov' }));
    expect(screen.getByText('anti-debugging')).toBeInTheDocument();
    expect(screen.getByText('anti-sandbox')).toBeInTheDocument();
  });

  it('renders the main observable type of an indicator as a plain chip, without a vocabulary query', () => {
    expect(renderCard('Indicator', 'x_opencti_main_observable_type', 'IPv4-Addr')).toEqual([]);
    expect(screen.getByText('IPv4-Addr')).toBeInTheDocument();
  });

  it('keeps the chip of a sophistication column saved before it had an attributeType', () => {
    const savedColumn = { attribute: 'sophistication', label: 'Sophistication' };
    expect(renderCard('Threat-Actor-Group', 'sophistication', 'expert', savedColumn))
      .toEqual([{ category: 'threat_actor_group_sophistication_ov' }]);
  });

  it('renders an empty value when the attribute is not set', () => {
    expect(renderCard('Threat-Actor-Group', 'sophistication', null)).toEqual([]);
    expect(screen.getByText('-')).toBeInTheDocument();
  });
});

describe('WidgetCustomAttributesCard dates', () => {
  const date = '2026-12-31T10:47:10.046Z';

  it.each(['Indicator', 'Report', 'Malware', 'IPv4-Addr'])('formats the platform creation date of a %s', (entityType) => {
    renderCard(entityType, 'created_at', date);
    expect(screen.getByText(/2026/)).toBeInTheDocument();
    expect(screen.queryByText(date)).not.toBeInTheDocument();
  });

  it('formats a platform creation date column saved before it had an attributeType', () => {
    renderCard('Report', 'created_at', date, { attribute: 'created_at', label: 'Platform creation date' });
    expect(screen.queryByText(date)).not.toBeInTheDocument();
  });
});

describe('WidgetCustomAttributesCard original dates', () => {
  // Relay reads observable_value as undefined on an entity that is not an observable
  const data = {
    id: 'entity-id',
    entity_type: 'Report',
    observable_value: undefined,
    created: '2020-06-15T12:00:00.000Z',
    modified: '2021-06-15T12:00:00.000Z',
    created_at: '2026-06-15T12:00:00.000Z',
    updated_at: '2027-06-15T12:00:00.000Z',
  } as unknown as StixCoreObject;

  it.each([
    ['created', /2020/],
    ['modified', /2021/],
  ])('shows the %s date of the entity, not the platform one', (attribute, year) => {
    testRender(<WidgetCustomAttributesCard column={columnOf('Report', attribute)} data={data} />);
    expect(screen.getByText(year)).toBeInTheDocument();
  });
});
