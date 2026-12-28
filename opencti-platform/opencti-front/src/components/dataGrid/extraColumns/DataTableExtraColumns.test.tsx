import React from 'react';
import { beforeEach, describe, expect, it } from 'vitest';
import { act, render, screen } from '@testing-library/react';
import { RelayEnvironmentProvider } from 'react-relay';
import { createMockEnvironment } from 'relay-test-utils';
import type { RelayMockEnvironment } from 'relay-test-utils/lib/RelayModernMockEnvironment';
import DataTableExtraColumns, { mergeExtraColumnsRows, toExtraColumnsNodes } from './DataTableExtraColumns';
import { useDataTableExtraColumnsContext } from './DataTableExtraColumnsContext';

const Rows = ({ ids }: { ids: string[] }) => {
  const rows = useDataTableExtraColumnsContext();
  return (
    <ul>
      {ids.map((id) => (
        <li key={id} data-testid={id}>
          {rows[id] ? `${String(rows[id].values.x_opencti_score ?? 'empty')}:${[...rows[id].fields].join('+')}` : 'waiting'}
        </li>
      ))}
    </ul>
  );
};

const row = (id: string, score: number) => ({ entity_id: id, values: [{ name: 'x_opencti_score', value: score, refs: null }] });
const payload = (...rows: ReturnType<typeof row>[]) => ({ data: { dataTableAttributeValues: rows } });

describe('DataTableExtraColumns', () => {
  let environment: RelayMockEnvironment;

  const renderTable = (ids: string[], fields: string[], chunkSize = 25) => render(
    <RelayEnvironmentProvider environment={environment}>
      <DataTableExtraColumns rowIds={ids} fields={fields} chunkSize={chunkSize}>
        <Rows ids={ids} />
      </DataTableExtraColumns>
    </RelayEnvironmentProvider>,
  );

  beforeEach(() => {
    environment = createMockEnvironment();
  });

  describe('toExtraColumnsNodes', () => {
    it('gives each row with the values of its attributes under the fields the columns read', () => {
      const nodes = toExtraColumnsNodes({
        dataTableAttributeValues: [
          { entity_id: 'm1', values: [{ name: 'capabilities', value: ['exfiltrates-data'], refs: null }] },
          { entity_id: 'm2', values: [{ name: 'creator_id', value: null, refs: [{ ref_id: 'u1', entity_type: 'User', name: 'admin', color: null }] }] },
        ],
      } as never);
      expect(nodes).toEqual([
        { id: 'm1', capabilities: ['exfiltrates-data'] },
        { id: 'm2', creators: [{ id: 'u1', name: 'admin', entity_type: 'User' }] },
      ]);
    });
  });

  describe('mergeExtraColumnsRows', () => {
    it('clears the values of a row the response no longer returns', () => {
      const previous = { r1: { values: { confidence: 50 }, fields: new Set(['confidence']) } };
      const merged = mergeExtraColumnsRows(previous, ['r1'], ['created'], []);
      expect(merged.r1.values).toEqual({});
    });

    it('keeps what is known and completes the rows, including the ones not returned', () => {
      const previous = { r1: { values: { confidence: 50 }, fields: new Set(['confidence']) } };
      const merged = mergeExtraColumnsRows(previous, ['r1', 'r2'], ['created'], [{ id: 'r1', created: '2026-01-01' }]);
      expect(merged.r1.values).toEqual({ confidence: 50, id: 'r1', created: '2026-01-01' });
      expect([...merged.r1.fields].sort()).toEqual(['confidence', 'created']);
      // r2 was not returned (deleted, not visible): it is complete, with no value.
      expect(merged.r2.values).toEqual({});
      expect(merged.r2.fields.has('created')).toBe(true);
    });
  });

  it('sends no request while no extra column is displayed', () => {
    renderTable(['r1', 'r2'], []);
    expect(environment.mock.getAllOperations()).toHaveLength(0);
    expect(screen.getByTestId('r1').textContent).toBe('waiting');
  });

  it('shows the rows right away and loads the displayed attributes of the rows in one request', async () => {
    renderTable(['r1', 'r2'], ['x_opencti_score']);
    // The table is not held back by the request.
    expect(screen.getByTestId('r1').textContent).toBe('waiting');
    const operations = environment.mock.getAllOperations();
    expect(operations).toHaveLength(1);
    expect(operations[0].request.variables).toEqual({ ids: ['r1', 'r2'], attributes: ['x_opencti_score'] });

    await act(async () => {
      environment.mock.resolveMostRecentOperation(payload(row('r1', 80), row('r2', 20)));
    });
    expect(screen.getByTestId('r1').textContent).toBe('80:x_opencti_score');
    expect(screen.getByTestId('r2').textContent).toBe('20:x_opencti_score');
  });

  it('loads by groups of rows', () => {
    renderTable(['r1', 'r2', 'r3'], ['x_opencti_score'], 2);
    const ids = environment.mock.getAllOperations().map((operation) => operation.request.variables.ids);
    expect(ids).toEqual([['r1', 'r2'], ['r3']]);
  });

  it('completes the rows of a failed request so the cells stop waiting', async () => {
    renderTable(['r1'], ['x_opencti_score']);
    await act(async () => {
      environment.mock.rejectMostRecentOperation(new Error('network'));
    });
    expect(screen.getByTestId('r1').textContent).toBe('empty:x_opencti_score');
  });
});
