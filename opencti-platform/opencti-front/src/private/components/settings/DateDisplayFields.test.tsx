import React from 'react';
import { describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import { Form, Formik } from 'formik';
import testRender from '../../../utils/tests/test-render';
import DateDisplayFields from './DateDisplayFields';
import { dateDisplayFieldValue } from '../../../utils/dateDisplay';

const renderPlatform = (values: { platform_date_format: string; platform_time_format: string }, onSubmitField = vi.fn()) => testRender(
  <Formik initialValues={values} onSubmit={() => {}}>
    <Form>
      <DateDisplayFields scope="platform" dateName="platform_date_format" timeName="platform_time_format" onSubmitField={onSubmitField} />
    </Form>
  </Formik>,
);

const renderUser = (
  values: { date_format: string; time_format: string },
  platform: { platform_date_format?: string | null; platform_time_format?: string | null },
) => testRender(
  <Formik
    initialValues={{ date_format: dateDisplayFieldValue(values.date_format), time_format: dateDisplayFieldValue(values.time_format) }}
    onSubmit={() => {}}
  >
    <Form>
      <DateDisplayFields scope="user" dateName="date_format" timeName="time_format" platform={platform} onSubmitField={vi.fn()} />
    </Form>
  </Formik>,
);

describe('DateDisplayFields', () => {
  it('names the fields "Date format" and "Time format"', () => {
    renderPlatform({ platform_date_format: 'auto', platform_time_format: 'auto' });
    expect(screen.getByText('Date format')).toBeInTheDocument();
    expect(screen.getByText('Time format')).toBeInTheDocument();
  });

  it('gives an example of the chosen formats', () => {
    renderPlatform({ platform_date_format: 'dmy_slash', platform_time_format: 'minutes' });
    expect(screen.getByText('Example: 24/11/2026 14:34')).toBeInTheDocument();
  });

  it('updates the example as soon as a value changes, before saving', async () => {
    const onSubmitField = vi.fn();
    const { user } = renderPlatform({ platform_date_format: 'dmy_slash', platform_time_format: 'minutes' }, onSubmitField);

    await user.click(screen.getByRole('combobox', { name: 'Time format' }));
    await user.click(await screen.findByRole('option', { name: 'HH:mm:ss' }));

    expect(await screen.findByText('Example: 24/11/2026 14:34:23')).toBeInTheDocument();
    expect(onSubmitField).toHaveBeenCalledTimes(1);
    expect(onSubmitField).toHaveBeenCalledWith('platform_time_format', 'seconds');
  });

  it('says that ISO 8601 shows times on 24 hours only when a 12-hour time is chosen with it', () => {
    const { unmount } = renderPlatform({ platform_date_format: 'iso', platform_time_format: 'minutes_12h' });
    expect(screen.getByText('ISO 8601 always shows times on 24 hours.')).toBeInTheDocument();
    unmount();
    renderPlatform({ platform_date_format: 'iso', platform_time_format: 'minutes' });
    expect(screen.queryByText('ISO 8601 always shows times on 24 hours.')).not.toBeInTheDocument();
  });

  it('says whether each user field follows or overrides the platform, and gives the resolved example', () => {
    renderUser({ date_format: 'auto', time_format: 'seconds' }, { platform_date_format: 'dmy_dot', platform_time_format: 'minutes_12h' });
    expect(screen.getByText('Follows the platform: DD.MM.YYYY')).toBeInTheDocument();
    expect(screen.getByText('Overrides the platform (h:mm AM/PM)')).toBeInTheDocument();
    expect(screen.getByText('Example: 24.11.2026 14:34:23')).toBeInTheDocument();
  });

  it('shows "Platform default" for a stored "Date only"', () => {
    renderUser({ date_format: 'auto', time_format: 'none' }, {});
    expect(screen.getByRole('combobox', { name: 'Time format' })).toHaveTextContent('Platform default');
  });
});
