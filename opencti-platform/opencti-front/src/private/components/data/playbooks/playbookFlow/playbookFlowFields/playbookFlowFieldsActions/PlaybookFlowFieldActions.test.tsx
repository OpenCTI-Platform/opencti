import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { Form, Formik } from 'formik';
import testRender, { createMockUserContext } from '../../../../../../../utils/tests/test-render';
import PlaybookFlowFieldActions from './PlaybookFlowFieldActions';

vi.mock('../../../../../common/custom_fields/useCustomFieldDefinitions', () => ({ default: () => [] }));
vi.mock('../../../../../../../utils/hooks/useAttributes', () => ({ default: () => ({ numberAttributes: [] }) }));

const creator = { label: 'Jane', value: 'jane-id' };

const renderActions = (capability: string) => testRender(
  <Formik
    initialValues={{
      actions: [{ op: 'add', attribute: 'creator_id', value: [{ ...creator, patch_value: creator.value }] }],
      actionsFormValues: [creator],
    }}
    onSubmit={vi.fn()}
  >
    <Form>
      <PlaybookFlowFieldActions />
    </Form>
  </Formik>,
  { userContext: createMockUserContext({ me: { capabilities: [{ name: capability }] } as never }) },
);

describe('PlaybookFlowFieldActions: Creator', () => {
  it('shows the creator action read-only to a user without Manage credentials', async () => {
    const { user } = renderActions('AUTOMATION_AUTMANAGE');

    expect(await screen.findByLabelText('Field')).toHaveValue('Creator');
    expect(screen.getByLabelText('Creator')).toHaveValue('Jane');
    expect(screen.getByLabelText('Creator')).toBeDisabled();

    await user.click(screen.getByLabelText('Field'));
    expect(await screen.findByRole('option', { name: 'Creator' })).toHaveAttribute('aria-disabled', 'true');
    expect(screen.getByRole('option', { name: 'Labels' })).not.toHaveAttribute('aria-disabled', 'true');
  });

  it('lets a user with Manage credentials set it', async () => {
    const { user } = renderActions('SETTINGS_SETACCESSES');

    expect(await screen.findByLabelText('Creator')).toBeEnabled();
    await user.click(screen.getByLabelText('Field'));
    expect(await screen.findByRole('option', { name: 'Creator' })).not.toHaveAttribute('aria-disabled', 'true');
  });
});
