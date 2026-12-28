import React, { ReactNode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import { renderHook } from '@testing-library/react';
import { IntlProvider } from 'react-intl';
import useDataTableColumnsEnabled from './useDataTableColumnsEnabled';
import { useDataCellHelpers } from './dataTableHooks';
import { DataTableVariant } from './dataTableTypes';
import { UserContext, UserContextType } from '../../utils/hooks/useAuth';

vi.mock('../../utils/hooks/usePreloadedPaginationFragment', () => ({ default: vi.fn() }));
vi.mock('../../utils/hooks/useEntityToggle', () => ({ default: vi.fn() }));
vi.mock('../../utils/hooks/useLocalStorage', () => ({ default: vi.fn(), usePaginationLocalStorage: vi.fn() }));
vi.mock('../../utils/hooks/useAppData', () => ({ useComputeLink: vi.fn() }));

const intlWrapper = ({ children }: { children: ReactNode }) => (
  <IntlProvider locale="en-us">{children}</IntlProvider>
);

describe('DataTable hooks without UserContext (public dashboards)', () => {
  it('useDataTableColumnsEnabled returns false when UserContext is not provided', () => {
    const { result } = renderHook(() => useDataTableColumnsEnabled());
    expect(result.current).toBe(false);
  });

  it('useDataTableColumnsEnabled returns true when DATATABLE_COLUMNS feature flag is enabled in UserContext', () => {
    const wrapper = ({ children }: { children: ReactNode }) => (
      <UserContext.Provider
        value={{
          settings: {
            platform_feature_flags: [{ id: 'DATATABLE_COLUMNS', enable: true }],
          },
        } as unknown as UserContextType}
      >
        {children}
      </UserContext.Provider>
    );
    const { result } = renderHook(() => useDataTableColumnsEnabled(), { wrapper });
    expect(result.current).toBe(true);
  });

  it('useDataCellHelpers returns default unit helpers when UserContext is not provided', () => {
    const { result } = renderHook(
      () => useDataCellHelpers({}, DataTableVariant.widget)({ id: 'name', label: 'Name', percentWidth: 100, order: 0 }),
      { wrapper: intlWrapper },
    );
    expect(result.current.lengthPrimaryUnit).toBe('\'');
    expect(result.current.weightPrimaryUnit).toBe('lb');
    expect(typeof result.current.len).toBe('function');
    expect(typeof result.current.wgt).toBe('function');
  });
});
