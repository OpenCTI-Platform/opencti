import { BaseSyntheticEvent } from 'react';
import { renderHook } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { MESSAGING$ } from '../../../relay/environment';
import useDashboardImport from './useDashboardImport';

vi.mock('../../../relay/environment', () => ({ MESSAGING$: { notifyCustomRelayError: vi.fn() } }));

const importFileRejectedWith = async (rejection: unknown) => {
  const { result } = renderHook(() => useDashboardImport({ onImport: () => Promise.reject(rejection) }));
  const input = { value: 'dashboard.json' } as HTMLInputElement;
  result.current.inputRef.current = input;
  result.current.onChange({ target: { files: [new File([], 'dashboard.json')] } } as unknown as BaseSyntheticEvent);
  await vi.waitFor(() => expect(input.value).toEqual(''));
};

describe('Hook: useDashboardImport', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('does not notify again when the import rejects without an error', async () => {
    await importFileRejectedWith(undefined);
    expect(MESSAGING$.notifyCustomRelayError).not.toHaveBeenCalled();
  });

  it('notifies a relay error the import did not handle', async () => {
    const error = { res: { errors: [{ name: 'FUNCTIONAL_ERROR', message: 'Invalid filter' }] } };
    await importFileRejectedWith(error);
    expect(MESSAGING$.notifyCustomRelayError).toHaveBeenCalledExactlyOnceWith(error, expect.any(Object));
  });
});
