import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import NotePopover from './NotePopover';
import { NotePopoverFragment$key } from './__generated__/NotePopoverFragment.graphql';

// The query of the edition drawer: record each time it is mounted (= each time it fetches).
const editionQueries = vi.hoisted(() => vi.fn());
vi.mock('../../../../relay/environment', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../relay/environment')>();
  return {
    ...actual,
    QueryRenderer: ({ variables }: { variables: unknown }) => {
      editionQueries(variables);
      return null;
    },
  };
});
vi.mock('react-relay', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-relay')>();
  return { ...actual, useFragment: () => ({ id: 'note-id', createdBy: null }) };
});
vi.mock('@components/common/stix_core_objects/StixCoreObjectEnrichment', () => ({ default: () => null }));
vi.mock('@components/common/stix_core_objects/StixCoreObjectEnrollPlaybook', () => ({ default: () => null }));
vi.mock('@components/common/stix_core_objects/StixCoreObjectMenuItemUnderEE', () => ({ default: () => null }));

describe('NotePopover', () => {
  const popover = (
    <NotePopover
      entityId="entity-id"
      data={{} as NotePopoverFragment$key}
      paginationOptions={{ count: 25 }}
    />
  );

  it('does not query the note for its edition drawer when the card is drawn', () => {
    editionQueries.mockClear();
    testRender(popover);

    expect(editionQueries).not.toHaveBeenCalled();
  });

  it('queries the note when "Update" is selected', async () => {
    editionQueries.mockClear();
    const { user } = testRender(popover);

    await user.click(screen.getByRole('button', { name: 'Open menu' }));
    await user.click(screen.getByRole('menuitem', { name: 'Update' }));

    expect(editionQueries).toHaveBeenCalledWith({ id: 'note-id' });
  });
});
