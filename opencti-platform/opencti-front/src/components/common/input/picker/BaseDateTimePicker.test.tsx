import React from 'react';
import { screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import BaseDateTimePicker, { type BaseDateTimePickerProps } from './BaseDateTimePicker';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';
import type { DateDisplay } from '../../../../utils/dateDisplay';

const SECONDS_VIEWS: BaseDateTimePickerProps['views'] = ['year', 'month', 'day', 'hours', 'minutes', 'seconds'];

const sectionNames = (dateDisplay: DateDisplay, props: Partial<BaseDateTimePickerProps> = {}) => {
  testRender(
    <BaseDateTimePicker label="Date" value={null} {...props} />,
    { userContext: { ...createMockUserContext(), dateDisplay } },
  );
  return within(screen.getByRole('group', { name: 'Date' })).getAllByRole('spinbutton')
    .map((section) => section.getAttribute('aria-label'));
};

describe('BaseDateTimePicker', () => {
  it('follows the chosen date pattern and time format', () => {
    expect(sectionNames({ dateFormat: 'dmy_dot', timeFormat: 'minutes' })).toEqual(['Day', 'Month', 'Year', 'Hours', 'Minutes']);
  });

  it('shows the seconds when its views offer them', () => {
    expect(sectionNames({ dateFormat: 'iso', timeFormat: 'auto' }, { views: SECONDS_VIEWS }))
      .toEqual(['Year', 'Month', 'Day', 'Hours', 'Minutes', 'Seconds']);
  });

  it('keeps the format given by its caller', () => {
    expect(sectionNames({ dateFormat: 'dmy_dot', timeFormat: 'minutes' }, { format: 'yyyy' })).toEqual(['Year']);
  });
});
