import { fireEvent, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import InvestigationCreationFromSelection from './InvestigationCreationFromSelection';

const { createInvestigation, mutationState } = vi.hoisted(() => ({
  createInvestigation: vi.fn(),
  mutationState: { creating: false },
}));

vi.mock('./useCreateInvestigationFromSelection', () => ({
  default: () => ({ createInvestigation, creating: mutationState.creating }),
}));

const renderComponent = (disabled: boolean, entityIds: string[]) => testRender(
  <InvestigationCreationFromSelection
    disabled={disabled}
    entityIds={entityIds}
  />,
);

describe('InvestigationCreationFromSelection', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mutationState.creating = false;
  });

  it('starts an investigation with the supplied entity ids', () => {
    renderComponent(false, ['entity--1', 'relationship--2']);

    fireEvent.click(screen.getByRole('button', { name: 'Start an investigation' }));

    expect(createInvestigation).toHaveBeenCalledWith(['entity--1', 'relationship--2']);
  });

  it('does not start an investigation when disabled', () => {
    renderComponent(true, ['entity--1']);

    fireEvent.click(screen.getByRole('button', { name: 'Start an investigation' }));

    expect(createInvestigation).not.toHaveBeenCalled();
  });

  it('does not start another investigation while one is being created', () => {
    mutationState.creating = true;
    renderComponent(false, ['entity--1']);

    fireEvent.click(screen.getByRole('button', { name: 'Start an investigation' }));

    expect(createInvestigation).not.toHaveBeenCalled();
  });
});
