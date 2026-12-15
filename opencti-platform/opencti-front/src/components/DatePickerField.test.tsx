import React from 'react';
import { Field, Form, Formik } from 'formik';
import { describe, expect, it, vi } from 'vitest';
import { screen, waitFor, within } from '@testing-library/react';
import DatePickerField from './DatePickerField';
import testRender, { createMockUserContext } from '../utils/tests/test-render';

describe('Component: DatePickerField', () => {
  it('only shows date sections when the user has chosen a time format', () => {
    testRender(
      <Formik initialValues={{ date_of_birth: null }} onSubmit={() => {}}>
        <Form>
          <Field
            component={DatePickerField}
            name="date_of_birth"
            textFieldProps={{ label: 'Date of birth' }}
          />
        </Form>
      </Formik>,
      {
        userContext: {
          ...createMockUserContext(),
          dateDisplay: { dateFormat: 'dmy_dot', timeFormat: 'minutes' },
        },
      },
    );

    const dateSections = within(screen.getByRole('group', { name: 'Date of birth' }))
      .getAllByRole('spinbutton');
    expect(dateSections.map((section) => section.getAttribute('aria-label')))
      .toEqual(['Day', 'Month', 'Year']);
  });

  it('submits the selected calendar day as UTC midnight', async () => {
    const onSubmit = vi.fn();
    const onFormSubmit = vi.fn();
    const { user } = testRender(
      <Formik initialValues={{ date_of_birth: null }} onSubmit={onFormSubmit}>
        <Form>
          <Field
            component={DatePickerField}
            name="date_of_birth"
            onSubmit={onSubmit}
            textFieldProps={{ label: 'Date of birth' }}
          />
          <button type="submit">Save</button>
        </Form>
      </Formik>,
      {
        userContext: {
          ...createMockUserContext(),
          dateDisplay: { dateFormat: 'dmy_dot', timeFormat: 'minutes' },
        },
      },
    );

    const sections = within(screen.getByRole('group', { name: 'Date of birth' }))
      .getAllByRole('spinbutton');
    await user.click(sections[0]);
    await user.keyboard('24');
    await user.click(sections[1]);
    await user.keyboard('11');
    await user.click(sections[2]);
    await user.keyboard('1980');
    await user.click(screen.getByRole('button', { name: 'Save' }));

    await waitFor(() => {
      expect(onSubmit).toHaveBeenLastCalledWith('date_of_birth', '1980-11-24T00:00:00.000Z');
      expect(onFormSubmit).toHaveBeenLastCalledWith({ date_of_birth: '1980-11-24T00:00:00.000Z' }, expect.anything());
    });
  });
});
