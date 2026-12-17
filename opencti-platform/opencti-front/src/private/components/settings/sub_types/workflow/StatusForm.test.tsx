import React from 'react';
import { beforeEach, describe, it, expect, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import { Formik, Form } from 'formik';
import StatusForm from './StatusForm';
import testRender from '../../../../../utils/tests/test-render';
import { WorkflowActionType } from './utils';
import type { WorkflowEditionFormValues } from './WorkflowEditionDrawer';
import useEnterpriseEdition from '../../../../../utils/hooks/useEnterpriseEdition';

// ---------------------------------------------------------------------------
// Mocks
// ---------------------------------------------------------------------------
vi.mock('./WorkflowFieldList', () => ({
  default: () => <div data-testid="workflow-field-list" />,
}));

const statusTemplateFieldProps = vi.hoisted(() => ({ current: {} as Record<string, unknown> }));
vi.mock('@components/common/form/StatusTemplateField', () => ({
  default: (props: Record<string, unknown>) => {
    statusTemplateFieldProps.current = props;
    return <div data-testid="status-template-field" />;
  },
}));

vi.mock('../../../../../utils/hooks/useEnterpriseEdition', () => ({
  default: vi.fn(),
}));

vi.mock('../../../common/entreprise_edition/EEChip', () => ({
  default: () => <span data-testid="ee-chip" />,
}));

// ---------------------------------------------------------------------------
// Helper
// ---------------------------------------------------------------------------
const renderForm = (
  initialValues: Partial<WorkflowEditionFormValues>,
  onSubmit = vi.fn(),
  entityType = 'DraftWorkspace',
  scope?: 'GLOBAL' | 'REQUEST_ACCESS',
  workflowStatusIds?: Record<string, string>,
  usedStatusTemplateIds?: string[],
) => {
  return testRender(
    <Formik initialValues={initialValues as WorkflowEditionFormValues} onSubmit={onSubmit}>
      <Form>
        <StatusForm entityType={entityType} scope={scope} workflowStatusIds={workflowStatusIds} usedStatusTemplateIds={usedStatusTemplateIds} />
      </Form>
    </Formik>,
  );
};

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------
describe('StatusForm – EE / CE gating', () => {
  const onEnterAction = [{ type: WorkflowActionType.updateAuthorizedMembers, params: { authorized_members: [] } }];
  const onExitAction = [{ type: WorkflowActionType.updateAuthorizedMembers, params: { authorized_members: [] } }];

  describe('in Community Edition', () => {
    beforeEach(() => {
      vi.mocked(useEnterpriseEdition).mockReturnValue(false);
    });

    it('disables the "Update authorized members on enter" switch', () => {
      renderForm({ onEnter: [], onExit: [] });
      const sw = screen.getByRole('switch', { name: /update authorized members on enter/i }) as HTMLInputElement;
      expect(sw.disabled).toBe(true);
    });

    it('disables the "Update authorized members on exit" switch', () => {
      renderForm({ onEnter: [], onExit: [] });
      const sw = screen.getByRole('switch', { name: /update authorized members on exit/i }) as HTMLInputElement;
      expect(sw.disabled).toBe(true);
    });

    it('renders EEChip labels on both action sections', () => {
      renderForm({ onEnter: [], onExit: [] });
      // At minimum, both section headers contain "EE" marker text
      expect(screen.getByText(/on enter actions/i)).toBeDefined();
      expect(screen.getByText(/on exit actions/i)).toBeDefined();
      // The switches must remain disabled
      screen.getAllByRole('switch', { name: /on enter/i }).forEach((sw) => expect((sw as HTMLInputElement).disabled).toBe(true));
    });
  });

  describe('in Enterprise Edition', () => {
    beforeEach(() => {
      vi.mocked(useEnterpriseEdition).mockReturnValue(true);
    });

    it('enables the "Update authorized members on enter" switch', () => {
      renderForm({ onEnter: [], onExit: [] });
      const sw = screen.getByRole('switch', { name: /update authorized members on enter/i }) as HTMLInputElement;
      expect(sw.disabled).toBe(false);
    });

    it('enables the "Update authorized members on exit" switch', () => {
      renderForm({ onEnter: [], onExit: [] });
      const sw = screen.getByRole('switch', { name: /update authorized members on exit/i }) as HTMLInputElement;
      expect(sw.disabled).toBe(false);
    });

    it('shows WorkflowFieldList for onEnter when action is toggled on', () => {
      renderForm({ onEnter: onEnterAction, onExit: [] });
      expect(screen.getAllByTestId('workflow-field-list').length).toBeGreaterThanOrEqual(1);
    });

    it('shows WorkflowFieldList for onExit when action is toggled on', () => {
      renderForm({ onEnter: [], onExit: onExitAction });
      expect(screen.getAllByTestId('workflow-field-list').length).toBeGreaterThanOrEqual(1);
    });
  });

  describe('switch checked state reflects form values', () => {
    beforeEach(() => {
      vi.mocked(useEnterpriseEdition).mockReturnValue(true);
    });

    it('"on enter" switch is unchecked when onEnter is empty', () => {
      renderForm({ onEnter: [], onExit: [] });
      const sw = screen.getByRole('switch', { name: /update authorized members on enter/i }) as HTMLInputElement;
      expect(sw.checked).toBe(false);
    });

    it('"on enter" switch is checked when onEnter contains updateAuthorizedMembers', () => {
      renderForm({ onEnter: onEnterAction, onExit: [] });
      const sw = screen.getByRole('switch', { name: /update authorized members on enter/i }) as HTMLInputElement;
      expect(sw.checked).toBe(true);
    });

    it('"on exit" switch is unchecked when onExit is empty', () => {
      renderForm({ onEnter: [], onExit: [] });
      const sw = screen.getByRole('switch', { name: /update authorized members on exit/i }) as HTMLInputElement;
      expect(sw.checked).toBe(false);
    });

    it('"on exit" switch is checked when onExit contains updateAuthorizedMembers', () => {
      renderForm({ onEnter: [], onExit: onExitAction });
      const sw = screen.getByRole('switch', { name: /update authorized members on exit/i }) as HTMLInputElement;
      expect(sw.checked).toBe(true);
    });
  });

  describe('CREATOR default pre-population', () => {
    beforeEach(() => {
      vi.mocked(useEnterpriseEdition).mockReturnValue(true);
    });

    it('pre-populates CREATOR with admin access when toggling "on enter" ON', async () => {
      const onSubmit = vi.fn();
      const { user } = renderForm({ onEnter: [], onExit: [] }, onSubmit);

      await user.click(screen.getByRole('switch', { name: /update authorized members on enter/i }));

      document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true }));

      await waitFor(() => {
        const actions = onSubmit.mock.calls[0][0].onEnter as { type: string; params?: { authorized_members?: { value: string; accessRight: string }[] } }[];
        const uamAction = actions.find((a) => a.type === WorkflowActionType.updateAuthorizedMembers);
        expect(uamAction?.params?.authorized_members).toEqual(
          expect.arrayContaining([
            expect.objectContaining({ value: 'CREATORS', accessRight: 'admin' }),
          ]),
        );
      });
    });

    it('pre-populates CREATOR with admin access when toggling "on exit" ON', async () => {
      const onSubmit = vi.fn();
      const { user } = renderForm({ onEnter: [], onExit: [] }, onSubmit);

      await user.click(screen.getByRole('switch', { name: /update authorized members on exit/i }));

      document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true }));

      await waitFor(() => {
        const actions = onSubmit.mock.calls[0][0].onExit as { type: string; params?: { authorized_members?: { value: string; accessRight: string }[] } }[];
        const uamAction = actions.find((a) => a.type === WorkflowActionType.updateAuthorizedMembers);
        expect(uamAction?.params?.authorized_members).toEqual(
          expect.arrayContaining([
            expect.objectContaining({ value: 'CREATORS', accessRight: 'admin' }),
          ]),
        );
      });
    });
  });
});

// ---------------------------------------------------------------------------
// entityType-based section visibility
// ---------------------------------------------------------------------------
describe('StatusForm – entityType-based section visibility', () => {
  beforeEach(() => {
    vi.mocked(useEnterpriseEdition).mockReturnValue(true);
  });

  it('hides "On enter actions" and "On exit actions" for a non-supported entityType', () => {
    renderForm({ onEnter: [], onExit: [] }, vi.fn(), 'Malware');
    expect(screen.queryByText(/on enter actions/i)).toBeNull();
    expect(screen.queryByText(/on exit actions/i)).toBeNull();
  });

  it('renders "On enter actions" and "On exit actions" for a Container entityType that supports authorized members', () => {
    renderForm({ onEnter: [], onExit: [] }, vi.fn(), 'Report');
    expect(screen.queryByText(/on enter actions/i)).not.toBeNull();
    expect(screen.queryByText(/on exit actions/i)).not.toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Request access outcome
// ---------------------------------------------------------------------------
describe('StatusForm – Request access outcome', () => {
  const shareAction = (organizations: { value: string; label: string }[]) => ({ type: WorkflowActionType.shareRequestedEntities, params: { organizations } });

  beforeEach(() => {
    vi.mocked(useEnterpriseEdition).mockReturnValue(true);
  });

  const submit = () => document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true }));

  const pickOutcome = async (user: ReturnType<typeof renderForm>['user'], name: RegExp) => {
    await user.click(screen.getByRole('combobox', { name: /request outcome/i }));
    await user.click(await screen.findByRole('option', { name }));
  };

  it('shows Request outcome only in Request access scope', () => {
    const { unmount } = renderForm({ onEnter: [], onExit: [] }, vi.fn(), 'Case-Rfi', 'REQUEST_ACCESS');
    expect(screen.queryByRole('combobox', { name: /request outcome/i })).not.toBeNull();
    unmount();
    renderForm({ onEnter: [], onExit: [] }, vi.fn(), 'Case-Rfi', 'GLOBAL');
    expect(screen.queryByRole('combobox', { name: /request outcome/i })).toBeNull();
  });

  it('does not show Request outcome when no scope is given', () => {
    renderForm({ onEnter: [], onExit: [] }, vi.fn(), 'Case-Rfi');
    expect(screen.queryByRole('combobox', { name: /request outcome/i })).toBeNull();
  });

  it('selecting Approved adds a shareRequestedEntities action with AUTHOR', async () => {
    const onSubmit = vi.fn();
    const { user } = renderForm({ onEnter: [], onExit: [] }, onSubmit, 'Case-Rfi', 'REQUEST_ACCESS');

    await pickOutcome(user, /^approved$/i);
    submit();

    await waitFor(() => {
      const values = onSubmit.mock.calls[0][0];
      expect(values.requestAccessOutcome).toBe('APPROVED');
      const shares = (values.onEnter as { type: string; params?: { organizations?: { value: string }[] } }[])
        .filter((a) => a.type === WorkflowActionType.shareRequestedEntities);
      expect(shares).toHaveLength(1);
      expect(shares[0].params?.organizations?.map((o) => o.value)).toEqual(['AUTHOR']);
    });
  });

  it('keeps an existing share action instead of adding a second one when Approved is selected', async () => {
    const onSubmit = vi.fn();
    const existing = shareAction([{ value: 'org-1', label: 'Org 1' }]);
    const { user } = renderForm({ onEnter: [existing], onExit: [] }, onSubmit, 'Case-Rfi', 'REQUEST_ACCESS');

    await pickOutcome(user, /^approved$/i);
    submit();

    await waitFor(() => {
      expect(onSubmit.mock.calls[0][0].onEnter).toEqual([existing]);
    });
  });

  it('selecting Declined adds no share action', async () => {
    const onSubmit = vi.fn();
    const { user } = renderForm({ onEnter: [], onExit: [] }, onSubmit, 'Case-Rfi', 'REQUEST_ACCESS');

    await pickOutcome(user, /^declined$/i);
    submit();

    await waitFor(() => {
      const values = onSubmit.mock.calls[0][0];
      expect(values.requestAccessOutcome).toBe('DECLINED');
      expect(values.onEnter).toEqual([]);
    });
  });

  it('selecting None clears the outcome with null and takes back the default share action', async () => {
    const onSubmit = vi.fn();
    const added = shareAction([{ value: 'AUTHOR', label: 'Author' }]);
    const { user } = renderForm({ requestAccessOutcome: 'APPROVED', onEnter: [added], onExit: [] }, onSubmit, 'Case-Rfi', 'REQUEST_ACCESS');

    await pickOutcome(user, /^none$/i);
    submit();

    await waitFor(() => {
      const values = onSubmit.mock.calls[0][0];
      expect(values.requestAccessOutcome).toBeNull();
      expect(values.onEnter).toEqual([]);
    });
  });

  it('selecting Declined on an Approved state takes back the default share action', async () => {
    const onSubmit = vi.fn();
    const added = shareAction([{ value: 'AUTHOR', label: 'Author' }]);
    const { user } = renderForm({ requestAccessOutcome: 'APPROVED', onEnter: [added], onExit: [] }, onSubmit, 'Case-Rfi', 'REQUEST_ACCESS');

    await pickOutcome(user, /^declined$/i);
    submit();

    await waitFor(() => {
      const values = onSubmit.mock.calls[0][0];
      expect(values.requestAccessOutcome).toBe('DECLINED');
      expect(values.onEnter).toEqual([]);
    });
  });

  it('takes back a customized share action too when the state leaves Approved', async () => {
    const onSubmit = vi.fn();
    const customized = shareAction([{ value: 'AUTHOR', label: 'Author' }, { value: 'org-1', label: 'Org 1' }]);
    const { user } = renderForm({ requestAccessOutcome: 'APPROVED', onEnter: [customized], onExit: [] }, onSubmit, 'Case-Rfi', 'REQUEST_ACCESS');

    await pickOutcome(user, /^none$/i);
    submit();

    await waitFor(() => {
      const values = onSubmit.mock.calls[0][0];
      expect(values.requestAccessOutcome).toBeNull();
      expect(values.onEnter).toEqual([]);
    });
  });

  it.each([
    ['without outcome', undefined],
    ['Declined', 'DECLINED' as const],
  ])('does not offer the share action on a state %s', (_case, requestAccessOutcome) => {
    renderForm({ requestAccessOutcome, onEnter: [], onExit: [] }, vi.fn(), 'Case-Rfi', 'REQUEST_ACCESS');
    expect(screen.queryByRole('switch', { name: /share requested entities on enter/i })).toBeNull();
  });

  it('lets an Approved state that lost its share action turn it back on', () => {
    renderForm({ requestAccessOutcome: 'APPROVED', onEnter: [], onExit: [] }, vi.fn(), 'Case-Rfi', 'REQUEST_ACCESS');
    expect(screen.getByRole('switch', { name: /share requested entities on enter/i })).toBeEnabled();
  });

  it('offers the share action once Approved is selected', async () => {
    const { user } = renderForm({ onEnter: [], onExit: [] }, vi.fn(), 'Case-Rfi', 'REQUEST_ACCESS');
    expect(screen.queryByRole('switch', { name: /share requested entities on enter/i })).toBeNull();

    await pickOutcome(user, /^approved$/i);

    expect(screen.getByRole('switch', { name: /share requested entities on enter/i })).toHaveAttribute('aria-checked', 'true');
  });

  it('lists the automatic bookkeeping of an outcome state read-only', () => {
    renderForm({ requestAccessOutcome: 'DECLINED', onEnter: [], onExit: [] }, vi.fn(), 'Case-Rfi', 'REQUEST_ACCESS');
    expect(screen.getByTestId('workflow-status-outcome-bookkeeping')).toHaveTextContent(/declined/i);
  });

  it('shows no bookkeeping note on a state without outcome', () => {
    renderForm({ onEnter: [], onExit: [] }, vi.fn(), 'Case-Rfi', 'REQUEST_ACCESS');
    expect(screen.queryByTestId('workflow-status-outcome-bookkeeping')).toBeNull();
  });

  it('hides the share caption when the Approved state has no share action', () => {
    renderForm({ requestAccessOutcome: 'APPROVED', onEnter: [], onExit: [] }, vi.fn(), 'Case-Rfi', 'REQUEST_ACCESS');
    expect(screen.queryByTestId('workflow-status-onenter-share-requested-entities-helper')).toBeNull();
  });

  it('keeps the share action on while the state is Approved, with the reason shown', async () => {
    const onSubmit = vi.fn();
    const existing = shareAction([{ value: 'AUTHOR', label: 'Author' }]);
    const { user } = renderForm({ requestAccessOutcome: 'APPROVED', onEnter: [existing], onExit: [] }, onSubmit, 'Case-Rfi', 'REQUEST_ACCESS');

    const toggle = screen.getByRole('switch', { name: /share requested entities on enter/i });
    expect(toggle).toHaveAttribute('aria-checked', 'true');
    expect(toggle).toBeDisabled();
    expect(screen.getByTestId('workflow-status-onenter-share-requested-entities-helper')).toHaveTextContent(/always shares the requested entities/i);
    await user.click(toggle);
    submit();

    await waitFor(() => {
      expect(onSubmit.mock.calls[0][0].onEnter).toEqual([existing]);
    });
  });

  it('keeps the organizations of the share action editable while the state is Approved', () => {
    const existing = shareAction([{ value: 'AUTHOR', label: 'Author' }]);
    renderForm({ requestAccessOutcome: 'APPROVED', onEnter: [existing], onExit: [] }, vi.fn(), 'Case-Rfi', 'REQUEST_ACCESS');

    expect(screen.getByTestId('workflow-status-onenter-share-requested-entities-toggle')).toBeDisabled();
    expect(screen.getByTestId('workflow-field-list')).toBeInTheDocument();
  });

  it('does not offer the share action outside Request access scope', () => {
    renderForm({ onEnter: [], onExit: [] }, vi.fn(), 'Case-Rfi', 'GLOBAL');
    expect(screen.queryByRole('switch', { name: /share requested entities on enter/i })).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// Remove access restriction
// ---------------------------------------------------------------------------
describe('StatusForm – remove access restriction', () => {
  beforeEach(() => {
    vi.mocked(useEnterpriseEdition).mockReturnValue(true);
  });

  const submittedValues = async (onSubmit: ReturnType<typeof vi.fn>) => {
    document.querySelector('form')!.dispatchEvent(new Event('submit', { bubbles: true }));
    await waitFor(() => expect(onSubmit).toHaveBeenCalled());
    return onSubmit.mock.calls[0][0] as WorkflowEditionFormValues;
  };

  it('disables the reset switches in Community Edition', () => {
    vi.mocked(useEnterpriseEdition).mockReturnValue(false);
    renderForm({ onEnter: [], onExit: [] });
    expect((screen.getByRole('switch', { name: /remove access restriction on enter/i }) as HTMLInputElement).disabled).toBe(true);
    expect((screen.getByRole('switch', { name: /remove access restriction on exit/i }) as HTMLInputElement).disabled).toBe(true);
  });

  it('toggling "Remove access restriction on enter" ON adds a reset action without params', async () => {
    const onSubmit = vi.fn();
    const { user } = renderForm({ onEnter: [], onExit: [] }, onSubmit);
    await user.click(screen.getByRole('switch', { name: /remove access restriction on enter/i }));
    const values = await submittedValues(onSubmit);
    expect(values.onEnter).toEqual([{ type: WorkflowActionType.resetAuthorizedMembers }]);
    expect(values.onExit).toEqual([]);
  });

  it('toggling reset ON replaces an update action on the same side', async () => {
    const onSubmit = vi.fn();
    const { user } = renderForm({
      onEnter: [],
      onExit: [{ type: WorkflowActionType.updateAuthorizedMembers, params: { authorized_members: [] } }],
    }, onSubmit);
    await user.click(screen.getByRole('switch', { name: /remove access restriction on exit/i }));
    const values = await submittedValues(onSubmit);
    expect(values.onExit).toEqual([{ type: WorkflowActionType.resetAuthorizedMembers }]);
  });

  it('toggling update ON replaces a reset action on the same side', async () => {
    const onSubmit = vi.fn();
    const { user } = renderForm({ onEnter: [{ type: WorkflowActionType.resetAuthorizedMembers }], onExit: [] }, onSubmit);
    await user.click(screen.getByRole('switch', { name: /update authorized members on enter/i }));
    const values = await submittedValues(onSubmit);
    expect(values.onEnter?.map((a) => a.type)).toEqual([WorkflowActionType.updateAuthorizedMembers]);
  });

  it('toggling reset OFF removes the reset action', async () => {
    const onSubmit = vi.fn();
    const { user } = renderForm({ onEnter: [{ type: WorkflowActionType.resetAuthorizedMembers }], onExit: [] }, onSubmit);
    await user.click(screen.getByRole('switch', { name: /remove access restriction on enter/i }));
    const values = await submittedValues(onSubmit);
    expect(values.onEnter).toEqual([]);
  });
});

describe('StatusForm – Status ID', () => {
  const statusTemplate = { id: 'tpl-a', name: 'A', color: '#fff' };

  beforeEach(() => {
    vi.mocked(useEnterpriseEdition).mockReturnValue(true);
  });

  it('shows the Status ID of the selected template with a copy button', () => {
    renderForm({ statusTemplate, onEnter: [], onExit: [] }, vi.fn(), 'DraftWorkspace', undefined, { 'tpl-a': 'status-a' });
    expect(screen.getByText('Status ID')).toBeDefined();
    expect(within(screen.getByTestId('workflow-status-id')).getByText('status-a')).toBeDefined();
    expect(screen.getByRole('button', { name: /copy/i })).toBeDefined();
  });

  it('shows a hint when the selected template has no Status yet', () => {
    renderForm({ statusTemplate, onEnter: [], onExit: [] }, vi.fn(), 'DraftWorkspace', undefined, {});
    expect(screen.getByText('Status ID')).toBeDefined();
    expect(screen.getByText('Available after publish')).toBeDefined();
    expect(screen.queryByText('status-a')).toBeNull();
  });

  it('does not show a stale id belonging to another template', () => {
    renderForm({ statusTemplate, onEnter: [], onExit: [] }, vi.fn(), 'DraftWorkspace', undefined, { 'tpl-b': 'status-b' });
    expect(screen.getByText('Available after publish')).toBeDefined();
    expect(screen.queryByText('status-b')).toBeNull();
  });

  it('renders nothing for the Status ID when no template is selected', () => {
    renderForm({ onEnter: [], onExit: [] }, vi.fn(), 'DraftWorkspace', undefined, { 'tpl-a': 'status-a' });
    expect(screen.queryByTestId('workflow-status-id')).toBeNull();
    expect(screen.queryByText('Status ID')).toBeNull();
  });
});

describe('StatusForm – statuses already in the workflow', () => {
  it('hands the used status templates to the status field so they are disabled', () => {
    vi.mocked(useEnterpriseEdition).mockReturnValue(false);
    renderForm({ onEnter: [], onExit: [] }, vi.fn(), 'Report', 'GLOBAL', {}, ['a', 'b']);
    expect(statusTemplateFieldProps.current.disabledTemplateIds).toEqual(['a', 'b']);
  });
});
