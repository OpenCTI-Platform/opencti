import React from 'react';
import { screen, waitFor, within } from '@testing-library/react';
import { Field, Form, Formik } from 'formik';
import * as Yup from 'yup';
import { describe, expect, it, vi } from 'vitest';
import DateTimePickerField from './DateTimePickerField';
import testRender, { createMockUserContext } from '../utils/tests/test-render';
import type { DateDisplay } from '../utils/dateDisplay';

const schema = Yup.object().shape({
  published: Yup.date().required('The value is required').typeError('The value must be a datetime'),
});

const renderField = (dateDisplay?: DateDisplay, onChange?: (name: string, value: Date | null) => void) => testRender(
  <Formik initialValues={{ published: null }} validationSchema={schema} onSubmit={() => {}}>
    <Form>
      <Field component={DateTimePickerField} name="published" textFieldProps={{ label: 'Published' }} onChange={onChange} />
    </Form>
  </Formik>,
  dateDisplay ? { userContext: { ...createMockUserContext(), dateDisplay } } : undefined,
);

const sections = () => within(screen.getByRole('group', { name: 'Published' })).getAllByRole('spinbutton');
const sectionNames = () => sections().map((section) => section.getAttribute('aria-label'));

describe('Component: DateTimePickerField', () => {
  it('reports the format of a partly typed date rather than a missing value', async () => {
    const { user } = renderField();

    await user.click(sections()[0]);
    await user.keyboard('2023');
    await user.tab();

    expect(await screen.findByText('The value must be a datetime')).toBeInTheDocument();
    expect(screen.queryByText('The value is required')).not.toBeInTheDocument();
    // What was typed stays in the field.
    expect(sections()[0]).toHaveTextContent('2023');
  });

  it('accepts the date once its remaining sections are typed', async () => {
    const { user } = renderField();

    await user.click(sections()[0]);
    await user.keyboard('2023');
    await user.tab();
    await screen.findByText('The value must be a datetime');

    await user.click(sections()[1]);
    await user.keyboard('12051200a');
    await user.tab();

    await waitFor(() => expect(screen.queryByText('The value must be a datetime')).not.toBeInTheDocument());
    expect(screen.queryByText('The value is required')).not.toBeInTheDocument();
  });

  it('keeps the sections of the language by default', () => {
    renderField();
    expect(sectionNames()).toEqual(['Year', 'Month', 'Day', 'Hours', 'Minutes', 'Meridiem']);
  });

  it('follows the chosen date pattern and time format', () => {
    renderField({ dateFormat: 'dmy_dot', timeFormat: 'minutes' });
    expect(sectionNames()).toEqual(['Day', 'Month', 'Year', 'Hours', 'Minutes']);
  });

  it('stores what is typed in the chosen pattern, in local time', async () => {
    const onChange = vi.fn();
    const { user } = renderField({ dateFormat: 'dmy_dot', timeFormat: 'minutes' }, onChange);

    await user.click(sections()[0]);
    await user.keyboard('241120261434');

    await waitFor(() => expect(onChange).toHaveBeenLastCalledWith('published', new Date(2026, 10, 24, 14, 34)));
  });

  it('reports a missing value when nothing is typed', async () => {
    const { user } = renderField();

    await user.click(sections()[0]);
    await user.tab();

    expect(await screen.findByText('The value is required')).toBeInTheDocument();
  });
});
