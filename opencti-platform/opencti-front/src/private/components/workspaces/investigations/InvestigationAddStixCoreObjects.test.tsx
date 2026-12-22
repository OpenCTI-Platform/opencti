import React from 'react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import InvestigationAddStixCoreObjects from './InvestigationAddStixCoreObjects';

const { queryVariables } = vi.hoisted(() => ({ queryVariables: vi.fn() }));

// The panel lists and creates platform entities: these tests only check when it opens and closes, and what it asks for.
vi.mock('../../common/drawer/Drawer', () => ({
  default: ({ open, title, onClose, children }: { open: boolean; title: string; onClose: () => void; children: React.ReactNode }) => (open ? (
    <div role="dialog" aria-label={title}>
      <button type="button" onClick={onClose}>Close panel</button>
      {children}
    </div>
  ) : null),
}));
vi.mock('../../../../components/list_lines/ListLines', () => ({
  default: ({ children }: { children: React.ReactNode }) => children,
}));
vi.mock('../../common/stix_domain_objects/StixDomainObjectCreation', () => ({ default: () => null }));
vi.mock('../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../relay/environment')>()),
  QueryRenderer: ({ variables }: { variables: unknown }) => {
    queryVariables(variables);
    return null;
  },
}));
vi.mock('../../../../utils/hooks/useAttributes', () => ({ default: () => ({ stixDomainObjectTypes: ['Malware'], stixCyberObservableTypes: ['IPv4-Addr'] }) }));
vi.mock('../../../../utils/hooks/useAuth', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../utils/hooks/useAuth')>()),
  default: () => ({
    platformModuleHelpers: { isRuntimeFieldEnable: () => false },
    schema: { filterKeysSchema: new Map() },
  }),
}));

const ADD = 'Add an entity to this investigation';

// What the investigation graph asks for
const GRAPH_TARGET_TYPES = ['Stix-Domain-Object', 'Stix-Cyber-Observable'];

describe('InvestigationAddStixCoreObjects', () => {
  beforeEach(() => {
    window.localStorage.clear();
    queryVariables.mockClear();
  });

  it('opens the panel when the graph says so, and hands the + button and closing back to the graph', async () => {
    const onOpenChange = vi.fn();
    const { user, rerender } = testRender(<InvestigationAddStixCoreObjects workspaceId="investigation-1" open={false} onOpenChange={onOpenChange} />);
    expect(screen.queryByRole('dialog', { name: 'Add entities' })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: ADD }));
    expect(onOpenChange).toHaveBeenLastCalledWith(true);

    rerender(<InvestigationAddStixCoreObjects workspaceId="investigation-1" open onOpenChange={onOpenChange} />);
    expect(screen.getByRole('dialog', { name: 'Add entities' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Close panel' }));
    expect(onOpenChange).toHaveBeenLastCalledWith(false);
  });

  it('opens and closes the panel from the + button on its own, without open or onOpenChange', async () => {
    const { user } = testRender(<InvestigationAddStixCoreObjects workspaceId="investigation-1" />);
    expect(screen.queryByRole('dialog', { name: 'Add entities' })).not.toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: ADD }));
    expect(screen.getByRole('dialog', { name: 'Add entities' })).toBeInTheDocument();

    await user.click(screen.getByRole('button', { name: 'Close panel' }));
    expect(screen.queryByRole('dialog', { name: 'Add entities' })).not.toBeInTheDocument();
  });

  it('lists every entity when the graph targets both domain objects and observables', () => {
    testRender(<InvestigationAddStixCoreObjects workspaceId="investigation-1" targetStixCoreObjectTypes={GRAPH_TARGET_TYPES} open />);

    expect(queryVariables).toHaveBeenLastCalledWith(expect.objectContaining({ types: ['Stix-Core-Object'] }));
  });

  it('ignores the invalid types a previous version left in the local storage', () => {
    window.localStorage.setItem('investigation-investigation-1-add-objects', JSON.stringify({ types: [null] }));

    testRender(<InvestigationAddStixCoreObjects workspaceId="investigation-1" targetStixCoreObjectTypes={GRAPH_TARGET_TYPES} open />);

    expect(queryVariables).toHaveBeenLastCalledWith(expect.objectContaining({ types: ['Stix-Core-Object'] }));
  });
});
