import { describe, expect, it, vi } from 'vitest';
import stixCyberObservableResolvers from '../../../../src/resolvers/stixCyberObservable';
import { stixDomainObjectPirInformation } from '../../../../src/domain/stixDomainObject';

vi.mock('../../../../src/domain/stixDomainObject', async (importOriginal) => ({
  ...await importOriginal<typeof import('../../../../src/domain/stixDomainObject')>(),
  stixDomainObjectPirInformation: vi.fn(),
}));

describe('PIR information of an observable', () => {
  it('is read for the requested PIR, with the rights of the caller', async () => {
    const information = { pir_score: 67, pir_explanation: [] };
    vi.mocked(stixDomainObjectPirInformation).mockResolvedValue(information as never);
    const observable = { id: 'observable-id' };
    const context = { user: { id: 'user-id' } };
    const resolve = (stixCyberObservableResolvers.StixCyberObservable as any).pirInformation;

    const result = await resolve(observable, { pirId: 'pir-id' }, context);

    expect(result).toEqual(information);
    expect(stixDomainObjectPirInformation).toHaveBeenCalledWith(context, context.user, observable, 'pir-id');
  });
});
