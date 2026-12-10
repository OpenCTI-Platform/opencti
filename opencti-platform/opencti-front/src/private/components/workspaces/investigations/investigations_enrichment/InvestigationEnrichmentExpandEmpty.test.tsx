import React from 'react';
import { fireEvent, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Dialog, DialogContent, DialogTitle } from '@filigran/design-system';
import testRender from '../../../../../utils/tests/test-render';
import InvestigationEnrichmentExpandEmpty from './InvestigationEnrichmentExpandEmpty';

/**
 * Renders the empty state in an open dialog, as the review of works does.
 */
const renderEmpty = (onDismiss: () => void) => testRender(
  <Dialog open>
    <DialogContent>
      <DialogTitle>Enrichment Results</DialogTitle>
      <InvestigationEnrichmentExpandEmpty
        onClose={() => {}}
        onDismiss={onDismiss}
        canEdit
      />
    </DialogContent>
  </Dialog>,
);

describe('InvestigationEnrichmentExpandEmpty', () => {
  it('says there is nothing to add and lets the run be marked as reviewed, without suggesting an expand', () => {
    const onDismiss = vi.fn();
    renderEmpty(onDismiss);

    expect(screen.getByText('Nothing to add to the graph')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Expand' })).toBeNull();
    fireEvent.click(screen.getByRole('button', { name: 'Mark as reviewed' }));
    expect(onDismiss).toHaveBeenCalledOnce();
  });
});
