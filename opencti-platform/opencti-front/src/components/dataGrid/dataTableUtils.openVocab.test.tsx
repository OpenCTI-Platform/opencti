import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import testRender from '../../utils/tests/test-render';
import { defaultColumnsMap } from './dataTableUtils';
import type { DataTableColumn } from './dataTableTypes';

// Every category is known; this module otherwise preloads its query on the application environment at import time.
vi.mock('../../utils/hooks/useVocabularyCategory', () => ({
  default: () => ({ findCategory: (type: string) => type.toLowerCase().replaceAll('-', '_') }),
}));

type ColumnHelpers = Parameters<NonNullable<DataTableColumn['render']>>[1];

describe('dataTableUtils sophistication column', () => {
  it.each([
    ['Threat-Actor-Group', 'threat_actor_group_sophistication_ov'],
    ['Threat-Actor-Individual', 'threat_actor_individual_sophistication_ov'],
  ])('reads the colour of a %s in its own vocabulary', (entity_type, category) => {
    const render = defaultColumnsMap.get('sophistication')?.render;
    const { relayEnv } = testRender(<>{render?.({ entity_type, sophistication: 'expert' }, {} as ColumnHelpers)}</>);
    expect(relayEnv.mock.getAllOperations().map(({ request }) => request.variables)).toEqual([{ category }]);
  });
});
