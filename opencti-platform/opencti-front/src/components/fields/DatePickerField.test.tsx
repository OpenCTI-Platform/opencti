import React from 'react';
import { screen, waitFor } from '@testing-library/react';
import { Field, Form, Formik } from 'formik';
import * as Yup from 'yup';
import { describe, expect, it, vi } from 'vitest';
import DatePickerField from './DatePickerField';
import testRender, { createMockUserContext } from '../../utils/tests/test-render';
import type { DateDisplay } from '../../utils/dateDisplay';

const schema = Yup.object().shape({
  published: Yup.date().nullable().typeError('The value must be a datetime'),
});

const DMY_DOT: DateDisplay = { dateFormat: 'dmy_dot', timeFormat: 'minutes' };

const renderField = ({ value = null, onSubmit, onFocus, dateDisplay = DMY_DOT }: {
  value?: Date | string | null;
  onSubmit?: (name: string, value: string | null) => void;
  onFocus?: (name: string) => void;
  dateDisplay?: DateDisplay;
} = {}) => testRender(
  <Formik initialValues={{ published: value }} validationSchema={schema} onSubmit={() => {}}>
    <Form>
      <Field component={DatePickerField} name="published" label="Published" onSubmit={onSubmit} onFocus={onFocus} />
    </Form>
  </Formik>,
  { userContext: { ...createMockUserContext(), dateDisplay } },
);

const input = () => screen.getByRole('textbox', { name: 'Published' });

describe('Component: DatePickerField', () => {
  it('writes the value with the date display of the user', () => {
    renderField({ value: new Date(2026, 10, 24, 14, 34) });
    expect(input()).toHaveValue('24.11.2026 14:34');
  });

  it('reads an ISO string value', () => {
    renderField({ value: new Date(2026, 10, 24, 14, 34).toISOString() });
    expect(input()).toHaveValue('24.11.2026 14:34');
  });

  it('publishes the focus of the field, for the collaborative edition', async () => {
    const onFocus = vi.fn();
    const { user } = renderField({ onFocus });
    await user.click(input());
    expect(onFocus).toHaveBeenCalledWith('published');
  });

  it('submits the typed date as an ISO string when it is accepted', async () => {
    const onSubmit = vi.fn();
    const { user } = renderField({ onSubmit });
    await user.click(input());
    await user.keyboard('24.11.2026 14:34{Enter}');
    await waitFor(() => expect(onSubmit).toHaveBeenLastCalledWith('published', new Date(2026, 10, 24, 14, 34).toISOString()));
  });

  it('reports the format of a date that cannot be read, without submitting it', async () => {
    const onSubmit = vi.fn();
    const { user } = renderField({ onSubmit });
    await user.click(input());
    await user.keyboard('24.11');
    await user.tab();
    expect(await screen.findByText('The value must be a datetime')).toBeInTheDocument();
    expect(onSubmit).not.toHaveBeenCalledWith('published', expect.any(String));
  });

  it('submits null when the date is cleared', async () => {
    const onSubmit = vi.fn();
    const { user } = renderField({ value: new Date(2026, 10, 24, 14, 34), onSubmit });
    await user.click(screen.getByRole('button', { name: 'Clear date' }));
    await waitFor(() => expect(onSubmit).toHaveBeenLastCalledWith('published', null));
    expect(input()).toHaveValue('');
  });
});
