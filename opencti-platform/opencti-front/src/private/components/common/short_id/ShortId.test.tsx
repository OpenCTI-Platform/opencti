import { describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import { ShortIdCell, ShortIdDetailsField } from './ShortId';
import { CASE_NUMBERING_FEATURE_FLAG } from './shortIdUtils';

const renderWithFlag = (ui: React.ReactNode) => testRender(ui, {
  userContext: createMockUserContext({
    settings: { platform_feature_flags: [{ id: CASE_NUMBERING_FEATURE_FLAG, enable: true }] },
  }),
});

const numbered = { entity_type: 'Task', x_opencti_short_id: 'TASK-1' };
const notNumbered = { entity_type: 'Task', x_opencti_short_id: null };
const createdInDraft = { ...notNumbered, draftVersion: { draft_operation: 'create' } };
const updatedInDraft = { ...notNumbered, draftVersion: { draft_operation: 'update' } };

describe('RFC-OCTI-0025/TST-015 ShortIdDetailsField', () => {
  it('should show the short ID with a copy button', () => {
    renderWithFlag(<ShortIdDetailsField entity={numbered} />);
    expect(screen.getByText('Short ID')).toBeInTheDocument();
    expect(screen.getByText('TASK-1')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Copy short ID' })).toBeInTheDocument();
  });

  it('should show neither the label nor a placeholder when there is no short ID', () => {
    renderWithFlag(<ShortIdDetailsField entity={notNumbered} />);
    expect(screen.queryByText('Short ID')).not.toBeInTheDocument();
    expect(screen.queryByText('-')).not.toBeInTheDocument();
  });

  it('should show nothing for an existing entity edited in a draft that has no short ID', () => {
    renderWithFlag(<ShortIdDetailsField entity={updatedInDraft} />);
    expect(screen.queryByText('Short ID')).not.toBeInTheDocument();
    expect(screen.queryByText('Assigned on validation')).not.toBeInTheDocument();
    expect(screen.queryByRole('button')).not.toBeInTheDocument();
  });

  it('should announce the short ID of an entity created in a draft', () => {
    renderWithFlag(<ShortIdDetailsField entity={createdInDraft} />);
    expect(screen.getByText('Assigned on validation')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Copy short ID' })).not.toBeInTheDocument();
  });
});

describe('RFC-OCTI-0025/TST-015 ShortIdCell', () => {
  it('should show the short ID', () => {
    renderWithFlag(<ShortIdCell entity={numbered} />);
    expect(screen.getByText('TASK-1')).toBeInTheDocument();
  });

  it('should stay empty when there is no short ID', () => {
    renderWithFlag(<ShortIdCell entity={notNumbered} />);
    expect(screen.queryByText('-')).not.toBeInTheDocument();
  });
});
