import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender, { createMockUserContext } from '../../../utils/tests/test-render';
import useQueryLoading from '../../../utils/hooks/useQueryLoading';
import Drafts from './Drafts';

vi.mock('../../../utils/hooks/useQueryLoading', () => ({ default: vi.fn(() => null) }));
vi.mock('../../../utils/hooks/useConnectedDocumentModifier', () => ({ default: () => ({ setTitle: vi.fn() }) }));
vi.mock('../../../utils/hooks/useImportAccess', () => ({ default: () => ({ hasOnlyAccessToImportDraftTab: false }) }));
vi.mock('../../../utils/hooks/useDraftContext', () => ({ default: () => undefined }));
vi.mock('../../../utils/hooks/useGranted', async (importOriginal) => ({
  ...(await importOriginal<object>()),
  default: () => false,
}));

vi.mock('@components/data/ImportMenu', () => ({ default: () => null }));
vi.mock('../../../components/Breadcrumbs', () => ({ default: () => null }));
vi.mock('../../../utils/filters/filtersUtils', async (importOriginal) => ({
  ...(await importOriginal<object>()),
  useBuildEntityTypeBasedFilterContext: (_entityType: string, filters: unknown) => filters,
}));

const userContext = createMockUserContext({ platformModuleHelpers: { isRuntimeFieldEnable: () => false } });

const STORAGE_KEY = 'draftWorkspaces';

const queryVariables = () => {
  const calls = vi.mocked(useQueryLoading).mock.calls;
  return calls[calls.length - 1][1] as Record<string, unknown>;
};

describe('Drafts', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    window.localStorage.clear();
    // The pagination hook mirrors its state in the URL: do not leak it from one test to the next.
    window.history.replaceState({}, '', '/');
    // Search typed by the user in the global Data > Import > Draft tab.
    window.localStorage.setItem(STORAGE_KEY, JSON.stringify({
      searchTerm: 'search from the global draft view',
      sortBy: 'created_at',
      orderAsc: false,
    }));
  });

  it('applies the persisted search of the global draft view to the global draft list', () => {
    testRender(<Drafts />, { userContext });
    expect(queryVariables().search).toBe('search from the global draft view');
  });

  it('does not apply the persisted search of the global draft view to the drafts of an entity', () => {
    testRender(<Drafts entityId="entity-1" />, { userContext });
    expect(queryVariables().search).toBeUndefined();
  });
});
