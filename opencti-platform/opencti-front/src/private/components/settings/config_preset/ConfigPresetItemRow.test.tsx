import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import { ConfigPresetItemRow } from './ConfigPresetItemRow';

const renderRow = (names: string[]) => testRender(
  <ConfigPresetItemRow
    typeKey="groups"
    item={{ key: 'group-1', label: 'SOC', translatable: false, isDefault: false }}
    description="Enabled"
    selection={{}}
    forced={names.length > 0 ? { groups: ['group-1'] } : {}}
    requiredBy={names.length > 0 ? { groups: { 'group-1': names.map((label) => ({ label, translatable: false })) } } : {}}
    onSelectionChange={vi.fn()}
  />,
);

describe('ConfigPresetItemRow', () => {
  it('names the items that require a locked item, next to its description', () => {
    renderRow(['Webhook', 'Email']);
    expect(screen.getByRole('checkbox', { name: 'SOC' })).toBeDisabled();
    expect(screen.getByText('Enabled')).toBeInTheDocument();
    expect(screen.getByText('Required by: Webhook, Email')).toBeInTheDocument();
  });

  it('counts the requiring items beyond the third one', () => {
    renderRow(['A', 'B', 'C', 'D', 'E']);
    expect(screen.getByText('Required by: A, B, C (+2)')).toBeInTheDocument();
  });

  it('shows no explanation on an item nothing requires', () => {
    renderRow([]);
    expect(screen.getByRole('checkbox', { name: 'SOC' })).toBeEnabled();
    expect(screen.queryByText(/^Required by/)).not.toBeInTheDocument();
  });
});
