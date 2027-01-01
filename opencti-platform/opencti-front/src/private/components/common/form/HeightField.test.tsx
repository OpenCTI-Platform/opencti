import React from 'react';
import { Form, Formik } from 'formik';
import { describe, expect, it, vi } from 'vitest';
import { screen, waitFor } from '@testing-library/react';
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
  default: ({ field, label }: {
    field: { name: string; value: string | number; onChange: React.ChangeEventHandler<HTMLInputElement> };
    label: string;
  }) => (
    <input
      aria-label={label}
      name={field.name}
      value={field.value}
      onChange={field.onChange}
    />
  ),
}));

vi.mock('../../../../components/DateTimePickerField', () => ({
  default: ({ field, textFieldProps }: {
    field: { name: string; value: string; onChange: React.ChangeEventHandler<HTMLInputElement> };
    textFieldProps: { label: string };
  }) => (
    <input
      aria-label={textFieldProps.label}
      name={field.name}
      value={field.value}
      onChange={field.onChange}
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
  { index: 1, measure: 175, date_seen: '2025-01-01T00:00:00.000Z' },
  { index: 2, measure: 180, date_seen: '2025-01-02T00:00:00.000Z' },
];

const HeightEditForm = () => (
  <Formik initialValues={{ height: heights }} onSubmit={() => {}}>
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

describe('HeightFieldEdit', () => {
  it('removes the selected height from the form and persists the removal', async () => {
    const { user } = testRender(<HeightEditForm />);

    await user.click(screen.getAllByRole('button', { name: 'Delete' })[0]);

    await waitFor(() => {
      expect(screen.getAllByLabelText('Height (cm)')).toHaveLength(1);
    });
    expect(commitMutation).toHaveBeenCalledWith(expect.objectContaining({
      variables: {
        id: 'threat-actor-id',
        input: {
          key: 'height',
          object_path: '/height/1',
          value: [],
          operation: 'remove',
        },
      },
    }));
  });
});
