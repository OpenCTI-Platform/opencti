import React from 'react';
import { screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import { MESSAGING$ } from '../../../../relay/environment';
import RootInvestigation from './Root';

// The investigation never finishes loading here.
vi.mock('../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../relay/environment')>()),
  QueryRenderer: ({ render }: { render: (result: { props: null }) => React.ReactNode }) => render({ props: null }),
}));
vi.mock('../../../../components/Loader', () => ({ default: () => 'loading' }));
vi.mock('./Investigation', () => ({ default: () => null }));

describe('RootInvestigation', () => {
  const notifyWarning = vi.spyOn(MESSAGING$, 'notifyWarning');

  beforeEach(() => notifyWarning.mockClear());

  it('forgets the chosen neighbors in the history and says they were not added when left while it loads', () => {
    window.history.replaceState({ usr: { expandNeighbors: { sourceIds: ['malware-1'], entityTypes: ['Indicator'], relationshipTypes: [] } } }, '');
    const { unmount } = testRender(<RootInvestigation />);
    expect(screen.getByText('loading')).toBeInTheDocument();
    expect(window.history.state.usr).toBeNull();
    expect(notifyWarning).not.toHaveBeenCalled();

    unmount();
    expect(notifyWarning).toHaveBeenCalledWith('The neighbors were not added: the investigation was left before the end');
  });

  it('says nothing when left while it loads without neighbors to add', () => {
    window.history.replaceState(null, '');
    testRender(<RootInvestigation />).unmount();
    expect(notifyWarning).not.toHaveBeenCalled();
  });
});
