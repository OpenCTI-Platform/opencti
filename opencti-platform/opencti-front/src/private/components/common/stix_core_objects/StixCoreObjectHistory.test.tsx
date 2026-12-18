import React from 'react';
import { describe, expect, it } from 'vitest';
import StixCoreObjectHistory from './StixCoreObjectHistory';
import testRender, { createMockUserContext } from '../../../../utils/tests/test-render';

describe('Component: StixCoreObjectHistory', () => {
  it('asks the history of the entity and of its relations in the time zone, language, unit system and date display of the user', () => {
    const userContext = {
      ...createMockUserContext(),
      tz: 'Europe/Paris',
      locale: 'fr-fr',
      unitSystem: 'Imperial',
      dateDisplay: { dateFormat: 'dmy_dot', timeFormat: 'seconds' },
    } as const;
    const { relayEnv } = testRender(<StixCoreObjectHistory stixCoreObjectId="report-id" />, { userContext });

    const operations = relayEnv.mock.getAllOperations();
    expect(operations).toHaveLength(2);
    operations.forEach((operation) => {
      expect(operation.request.variables).toMatchObject({
        tz: 'Europe/Paris',
        locale: 'fr-fr',
        unit_system: 'Imperial',
        date_format: 'dmy_dot',
        time_format: 'seconds',
      });
    });
  });
});
