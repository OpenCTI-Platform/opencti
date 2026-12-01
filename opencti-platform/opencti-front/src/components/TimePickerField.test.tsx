import React from 'react';
import { screen, within } from '@testing-library/react';
import { Field, Form, Formik } from 'formik';
import { describe, expect, it } from 'vitest';
import TimePickerField from './TimePickerField';
import testRender from '../utils/tests/test-render';

const renderField = (options: { withMinutes?: boolean; withSeconds?: boolean }) => testRender(
  <Formik initialValues={{ time: null }} onSubmit={() => {}}>
    <Form>
      <Field component={TimePickerField} name="time" textFieldProps={{ label: 'Time' }} {...options} />
    </Form>
  </Formik>,
);

// The parts of the time that can be typed, in their order.
const sectionNames = () => within(screen.getByRole('group', { name: 'Time' }))
  .getAllByRole('spinbutton')
  .map((section) => section.getAttribute('aria-label'));

describe('Component: TimePickerField', () => {
  it('lets type hours and minutes, without seconds, when minutes are asked', () => {
    renderField({ withMinutes: true });
    expect(sectionNames()).toEqual(['Hours', 'Minutes', 'Meridiem']);
  });

  it('lets type seconds when seconds are asked', () => {
    renderField({ withSeconds: true });
    expect(sectionNames()).toEqual(['Hours', 'Minutes', 'Seconds', 'Meridiem']);
  });
});
