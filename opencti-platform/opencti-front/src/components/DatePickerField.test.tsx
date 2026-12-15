import React from 'react';
import { Field, Form, Formik } from 'formik';
import { describe, expect, it } from 'vitest';
import { screen, within } from '@testing-library/react';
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
});
