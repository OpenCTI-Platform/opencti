import { renderHook } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import useHistoryFormatting from './useHistoryFormatting';
import { createMockUserContext, testRenderHook } from '../tests/test-render';

describe('Hook: useHistoryFormatting', () => {
  it('gives the time zone, language, unit system and date display of the user', () => {
    const userContext = {
      ...createMockUserContext(),
      tz: 'Europe/Paris',
      locale: 'fr-fr',
      unitSystem: 'Imperial',
      dateDisplay: { dateFormat: 'dmy_slash', timeFormat: 'minutes_12h' },
    } as const;
    const { hook } = testRenderHook(() => useHistoryFormatting(), { userContext });
    expect(hook.result.current).toEqual({
      tz: 'Europe/Paris',
      locale: 'fr-fr',
      unit_system: 'Imperial',
      date_format: 'dmy_slash',
      time_format: 'minutes_12h',
    });
  });

  it('gives the defaults outside a session, as on a public dashboard', () => {
    const { result } = renderHook(() => useHistoryFormatting());
    expect(result.current).toMatchObject({ tz: 'UTC', unit_system: 'Metric', date_format: 'auto', time_format: 'auto' });
    expect(result.current.locale).toBeTruthy();
  });
});
