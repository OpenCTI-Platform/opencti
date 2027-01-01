import React from 'react';
import { Form, Formik } from 'formik';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, waitFor } from '@testing-library/react';
import testRender from '../../../../utils/tests/test-render';
import { commitMutation } from '../../../../relay/environment';
import { HeightFieldEdit } from './HeightField';

vi.mock('../../../../relay/environment', async () => {
  const actual = await vi.importActual<typeof import('../../../../relay/environment')>(
    '../../../../relay/environment',
  );
  return {
    ...actual,
    commitMutation: vi.fn(),
  };
});

vi.mock('../../../../components/TextField', () => ({
  default: ({ field, label, disabled }: {
    field: { name: string; value: string | number; onChange: React.ChangeEventHandler<HTMLInputElement> };
    label: string;
    disabled?: boolean;
  }) => (
    <input
      aria-label={label}
      name={field.name}
      value={field.value}
      onChange={field.onChange}
      disabled={disabled}
    />
  ),
}));

vi.mock('../../../../components/DateTimePickerField', () => ({
  default: ({ field, textFieldProps }: {
    field: { name: string; value: string; onChange: React.ChangeEventHandler<HTMLInputElement> };
    textFieldProps: { label: string; disabled?: boolean };
  }) => (
    <input
      aria-label={textFieldProps.label}
      name={field.name}
      value={field.value}
      onChange={field.onChange}
      disabled={textFieldProps.disabled}
    />
  ),
}));

vi.mock('../../../../components/Subscription', () => ({
  SubscriptionFocus: () => null,
}));

vi.mock('../../../../utils/hooks/useUserMetric', () => ({
  default: () => ({
    lengthPrimaryUnit: 'cm',
    heightToPivotFormat: (measure: string) => measure,
  }),
}));

const heights = [
  { index: 0, measure: 175, date_seen: '2025-01-01T00:00:00.000Z' },
  { index: 1, measure: 180, date_seen: '2025-01-02T00:00:00.000Z' },
  { index: 2, measure: 185, date_seen: '2025-01-03T00:00:00.000Z' },
];

const HeightEditForm = ({ heightValues }: { heightValues: typeof heights }) => (
  <Formik enableReinitialize initialValues={{ height: heightValues }} onSubmit={() => {}}>
    {({ values }) => (
      <Form>
        <HeightFieldEdit
          id="threat-actor-id"
          name="height"
          values={values.height}
          containerStyle={{ marginTop: 0, width: '100%' }}
        />
      </Form>
    )}
  </Formik>
);

beforeEach(() => {
  vi.mocked(commitMutation).mockReset();
});

describe('HeightFieldEdit', () => {
  it('waits for refreshed indices before allowing another height mutation', async () => {
    const { user, rerender } = testRender(<HeightEditForm heightValues={heights} />);

    await user.click(screen.getAllByRole('button', { name: 'Delete' })[0]);

    await waitFor(() => {
      expect(commitMutation).toHaveBeenCalledTimes(1);
    });
    expect(screen.getAllByLabelText('Height (cm)')).toHaveLength(3);
    screen.getAllByRole('button', { name: 'Delete' }).forEach((button) => {
      expect(button).toBeDisabled();
    });
    expect(screen.getByRole('button', { name: 'Add' })).toBeDisabled();
    screen.getAllByLabelText('Date Seen').forEach((field) => {
      expect(field).toBeDisabled();
    });

    await user.click(screen.getAllByRole('button', { name: 'Delete' })[1]);
    expect(commitMutation).toHaveBeenCalledTimes(1);
    expect(vi.mocked(commitMutation).mock.calls[0][0].variables.input.object_path).toBe('/height/0');

    const refreshedHeights = heights.slice(1).map((height, index) => ({ ...height, index }));
    rerender(<HeightEditForm heightValues={refreshedHeights} />);
    await waitFor(() => {
      expect(screen.getAllByLabelText('Height (cm)')).toHaveLength(2);
      screen.getAllByRole('button', { name: 'Delete' }).forEach((button) => {
        expect(button).toBeEnabled();
      });
    });

    await user.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
    expect(commitMutation).toHaveBeenCalledTimes(2);
    expect(vi.mocked(commitMutation).mock.calls[1][0].variables.input.object_path).toBe('/height/0');
  });

  it('keeps a row available to retry when its deletion fails', async () => {
    const { user } = testRender(<HeightEditForm heightValues={heights} />);

    await user.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
    expect(screen.getAllByLabelText('Height (cm)')).toHaveLength(3);

    const [mutation] = vi.mocked(commitMutation).mock.calls[0];
    await act(async () => mutation.onError?.(new Error('Deletion failed')));

    await waitFor(() => {
      screen.getAllByRole('button', { name: 'Delete' }).forEach((button) => {
        expect(button).toBeEnabled();
      });
    });
    expect(screen.getAllByLabelText('Height (cm)')).toHaveLength(3);

    await user.click(screen.getAllByRole('button', { name: 'Delete' })[0]);
    expect(commitMutation).toHaveBeenCalledTimes(2);
  });
});
