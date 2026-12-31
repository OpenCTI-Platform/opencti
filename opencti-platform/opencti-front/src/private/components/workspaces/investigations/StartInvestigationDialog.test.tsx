import React, { ComponentProps, useState } from 'react';
import { fireEvent, screen, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import StartInvestigationDialog from './StartInvestigationDialog';
import type { InvestigationExpandTypeOptionsProps } from './InvestigationExpandDialogContent';

const onAdd = vi.fn();
const onClose = vi.fn();

const mocks = vi.hoisted(() => ({
  countedIds: [] as string[],
  countFailure: undefined as Error | undefined,
  targets: [{ label: 'Malware (3)', value: 'Malware' }, { label: 'Indicator (12)', value: 'Indicator' }],
  relationships: [{ label: 'uses (4)', value: 'uses' }],
}));

// The counts come from the platform: the lists get fixed options here.
vi.mock('./InvestigationExpandDialogContent', () => ({
  InvestigationExpandTypeOptions: ({ selectedIds, children }: InvestigationExpandTypeOptionsProps) => {
    if (mocks.countFailure) throw mocks.countFailure;
    mocks.countedIds = selectedIds;
    return children(mocks.targets, mocks.relationships);
  },
}));

const sourceIds = (count: number) => Array.from({ length: count }, (_, i) => `entity-${i}`);

const dialog = (props: Partial<ComponentProps<typeof StartInvestigationDialog>> = {}) => {
  testRender(
    <StartInvestigationDialog
      defaultName="APT28 +2 (17/12/2026 11:32)"
      creating={false}
      neighborSourceIds={['malware-1', 'tool-1']}
      knownLinks={[]}
      selectedCount={2}
      onAdd={onAdd}
      onClose={onClose}
      {...props}
    />,
  );
  return {
    name: screen.getByRole('textbox', { name: /Name/ }),
    description: screen.getByRole('textbox', { name: /Description/ }),
    add: screen.getByRole('button', { name: 'Add' }),
    cancel: screen.getByRole('button', { name: 'Cancel' }),
  };
};

describe('StartInvestigationDialog', () => {
  beforeEach(() => {
    onAdd.mockReset();
    onClose.mockReset();
  });

  it('proposes the default name and adds the investigation with what was written', () => {
    const { name, description, add } = dialog();
    expect(screen.getByText('Add to investigation')).toBeInTheDocument();
    expect(name).toHaveValue('APT28 +2 (17/12/2026 11:32)');

    fireEvent.change(name, { target: { value: '  APT28 techniques  ' } });
    fireEvent.change(description, { target: { value: 'For the **heatmap**' } });
    fireEvent.click(add);

    expect(onAdd).toHaveBeenCalledWith('APT28 techniques', 'For the **heatmap**', undefined);
  });

  it('adds the investigation on Enter in the name', () => {
    const { name } = dialog();
    fireEvent.keyDown(name, { key: 'Enter' });
    expect(onAdd).toHaveBeenCalledWith('APT28 +2 (17/12/2026 11:32)', '', undefined);
  });

  it('refuses a name shorter than two characters, as the platform does, and says why', () => {
    const { name, add } = dialog();
    fireEvent.change(name, { target: { value: ' X ' } });

    expect(add).toBeDisabled();
    expect(screen.getByText('Name must be at least 2 characters')).toBeInTheDocument();
    fireEvent.keyDown(name, { key: 'Enter' });
    expect(onAdd).not.toHaveBeenCalled();

    // One character for the platform, though two for JavaScript
    fireEvent.change(name, { target: { value: '🔎' } });
    expect(add).toBeDisabled();
  });

  it('says why the creation failed inside the dialog', () => {
    dialog({ error: 'You are not allowed to do this.' });
    expect(screen.getByRole('alert')).toHaveTextContent('You are not allowed to do this.');
  });

  it('closes on Cancel and on Escape', () => {
    const { cancel } = dialog();
    fireEvent.click(cancel);
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it('cannot be added twice nor closed while the investigation is being created', () => {
    const { name, description, add, cancel } = dialog({ creating: true });

    expect(name).toBeDisabled();
    expect(description).toBeDisabled();
    expect(add).toBeDisabled();
    expect(cancel).toBeDisabled();
    fireEvent.keyDown(name, { key: 'Enter' });
    fireEvent.keyDown(name, { key: 'Escape' });
    expect(onAdd).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });

  it('previews the description as the investigation will display it', () => {
    const { description } = dialog();
    fireEvent.change(description, { target: { value: 'Seen in **two** campaigns' } });
    fireEvent.click(screen.getByRole('radio', { name: 'Preview' }));

    expect(screen.getByText('two').tagName).toBe('STRONG');
  });

  it('previews links as text, since their warning could not open over the dialog', () => {
    const { description } = dialog();
    fireEvent.change(description, { target: { value: 'See [the report](https://example.com/report)' } });
    fireEvent.click(screen.getByRole('radio', { name: 'Preview' }));

    expect(screen.getByText('See the report')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'the report' })).not.toBeInTheDocument();
  });

  describe('first neighbors', () => {
    const includeNeighbors = () => fireEvent.click(screen.getByRole('checkbox', { name: 'Include first neighbors' }));
    const targetList = () => within(screen.getByRole('group', { name: 'All types of target' }));
    const relationshipList = () => within(screen.getByRole('group', { name: 'All types of relationship' }));
    const warning = /it may slow down the investigation/;
    const chooseType = 'Select at least one type of target or of relationship';

    it('shows the types of target and of relationship with their counts only once ticked', () => {
      dialog();
      expect(screen.queryByRole('group', { name: 'All types of target' })).not.toBeInTheDocument();

      includeNeighbors();
      expect(targetList().getByRole('checkbox', { name: 'Malware (3)' })).toBeInTheDocument();
      expect(targetList().getByRole('checkbox', { name: 'Indicator (12)' })).toBeInTheDocument();
      expect(relationshipList().getByRole('checkbox', { name: 'uses (4)' })).toBeInTheDocument();
      expect(mocks.countedIds).toEqual(['malware-1', 'tool-1']);

      includeNeighbors();
      expect(screen.queryByRole('group', { name: 'All types of target' })).not.toBeInTheDocument();
    });

    it('adds the investigation with the chosen types', () => {
      const { add } = dialog();
      includeNeighbors();
      expect(add).toBeDisabled();
      expect(screen.getByText(chooseType)).toBeInTheDocument();

      fireEvent.click(targetList().getByRole('checkbox', { name: 'Indicator (12)' }));
      expect(screen.queryByText(chooseType)).not.toBeInTheDocument();
      fireEvent.click(relationshipList().getByRole('button', { name: 'All' }));
      fireEvent.click(add);

      expect(onAdd).toHaveBeenCalledWith('APT28 +2 (17/12/2026 11:32)', '', { sourceIds: ['malware-1', 'tool-1'], entityTypes: ['Indicator'], relationshipTypes: ['uses'] });
    });

    it('says there is nothing to add when the selection has no neighbors', () => {
      const { targets, relationships } = mocks;
      Object.assign(mocks, { targets: [], relationships: [] });
      try {
        const { add } = dialog();
        includeNeighbors();
        expect(screen.getByText('No new neighbors to add')).toBeInTheDocument();
        expect(add).toBeDisabled();
      } finally {
        Object.assign(mocks, { targets, relationships });
      }
    });

    it('keeps the dialog when the neighbors cannot be counted, and starts without them once unticked', () => {
      const consoleError = vi.spyOn(console, 'error').mockImplementation(() => {});
      mocks.countFailure = Object.assign(new Error('Search failed'), { res: { errors: [{ message: 'Search failed' }] } });
      try {
        const { name, add } = dialog();
        fireEvent.change(name, { target: { value: 'APT28 techniques' } });
        includeNeighbors();
        expect(screen.getByRole('alert')).toHaveTextContent('The types of neighbors could not be loaded');
        expect(add).toBeDisabled();

        includeNeighbors();
        expect(screen.queryByRole('alert')).not.toBeInTheDocument();
        fireEvent.click(add);
        expect(onAdd).toHaveBeenCalledWith('APT28 techniques', '', undefined);
      } finally {
        mocks.countFailure = undefined;
        consoleError.mockRestore();
      }
    });

    it('ticks every type with All and none with None', () => {
      const { add } = dialog();
      includeNeighbors();
      fireEvent.click(targetList().getByRole('button', { name: 'All' }));
      expect(targetList().getByRole('checkbox', { name: 'Malware (3)' })).toBeChecked();
      expect(targetList().getByRole('checkbox', { name: 'Indicator (12)' })).toBeChecked();

      fireEvent.click(targetList().getByRole('button', { name: 'None' }));
      expect(targetList().getByRole('checkbox', { name: 'Malware (3)' })).not.toBeChecked();
      expect(add).toBeDisabled();
    });

    it('forgets the chosen types when unticked', () => {
      const { add } = dialog();
      includeNeighbors();
      fireEvent.click(targetList().getByRole('checkbox', { name: 'Malware (3)' }));
      includeNeighbors();
      fireEvent.click(add);
      expect(onAdd).toHaveBeenCalledWith('APT28 +2 (17/12/2026 11:32)', '', undefined);

      includeNeighbors();
      expect(targetList().getByRole('checkbox', { name: 'Malware (3)' })).not.toBeChecked();
    });

    it('warns about the data volume from 100 entities with every type of target, and still adds', () => {
      const { add } = dialog({ neighborSourceIds: sourceIds(100), selectedCount: 100 });
      includeNeighbors();
      expect(screen.queryByText(warning)).not.toBeInTheDocument();

      fireEvent.click(targetList().getByRole('button', { name: 'All' }));
      expect(screen.getByText(warning)).toHaveTextContent('100 entities');

      fireEvent.click(add);
      expect(onAdd).toHaveBeenCalledWith('APT28 +2 (17/12/2026 11:32)', '', { sourceIds: sourceIds(100), entityTypes: ['Malware', 'Indicator'], relationshipTypes: [] });
    });

    it('warns too when only relationship types are ticked, which keeps every type of target', () => {
      dialog({ neighborSourceIds: sourceIds(100), selectedCount: 100 });
      includeNeighbors();
      fireEvent.click(relationshipList().getByRole('checkbox', { name: 'uses (4)' }));
      expect(screen.getByText(warning)).toBeInTheDocument();
    });

    it('does not count automatically included links towards the 100 selected entities', () => {
      dialog({ neighborSourceIds: [...sourceIds(99), 'link-1'], selectedCount: 99 });
      includeNeighbors();
      fireEvent.click(targetList().getByRole('button', { name: 'All' }));
      expect(screen.queryByText(warning)).not.toBeInTheDocument();
    });

    it('does not warn when a type of target is left out', () => {
      dialog({ neighborSourceIds: sourceIds(150), selectedCount: 150 });
      includeNeighbors();
      fireEvent.click(targetList().getByRole('checkbox', { name: 'Malware (3)' }));
      expect(screen.queryByText(warning)).not.toBeInTheDocument();
    });

    it('cannot change the neighbors while the investigation is being created', () => {
      const CreatedOnAdd = () => {
        const [creating, setCreating] = useState(false);
        return (
          <StartInvestigationDialog
            defaultName="APT28"
            creating={creating}
            neighborSourceIds={['malware-1']}
            knownLinks={[]}
            selectedCount={1}
            onAdd={() => setCreating(true)}
            onClose={onClose}
          />
        );
      };
      testRender(<CreatedOnAdd />);
      includeNeighbors();
      fireEvent.click(targetList().getByRole('checkbox', { name: 'Malware (3)' }));
      fireEvent.click(screen.getByRole('button', { name: 'Add' }));

      expect(screen.getByRole('checkbox', { name: 'Include first neighbors' })).toBeDisabled();
      expect(targetList().getByRole('checkbox', { name: 'Malware (3)' })).toBeDisabled();
      expect(relationshipList().getByRole('checkbox', { name: 'uses (4)' })).toBeDisabled();
    });
  });
});
