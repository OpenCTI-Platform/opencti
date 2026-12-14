import { beforeEach, describe, expect, it, vi } from 'vitest';
import { up } from '../../../src/migrations/1796909494925-add-color-to-severity-and-priority-vocabularies';
import { logMigration } from '../../../src/config/conf';
import { elReplace } from '../../../src/database/engine';
import { fullEntitiesList } from '../../../src/database/middleware-loader';
import { VocabularyCategory } from '../../../src/generated/graphql';
import { ENTITY_TYPE_VOCABULARY } from '../../../src/modules/vocabulary/vocabulary-types';
import { openVocabularies } from '../../../src/modules/vocabulary/vocabulary-utils';
import { SYSTEM_USER } from '../../../src/utils/access';

vi.mock('../../../src/config/conf', async (importOriginal) => {
  const actual = await importOriginal<any>();
  return { ...actual, logMigration: { info: vi.fn(), error: vi.fn(), warn: vi.fn(), debug: vi.fn() } };
});
vi.mock('../../../src/utils/access', async (importOriginal) => {
  const actual = await importOriginal<any>();
  return { ...actual, executionContext: vi.fn(() => ({ source: 'migration' })) };
});
vi.mock('../../../src/database/middleware-loader', async (importOriginal) => {
  const actual = await importOriginal<any>();
  return { ...actual, fullEntitiesList: vi.fn() };
});
vi.mock('../../../src/database/engine', async (importOriginal) => {
  const actual = await importOriginal<any>();
  return { ...actual, elReplace: vi.fn() };
});

const vocabulary = (id: string, category: VocabularyCategory, name: string, color?: string) => (
  { id, _index: 'opencti_stix_meta_objects-000001', category, name, ...(color ? { color } : {}) }
);
const seededColor = (category: VocabularyCategory, key: string) => openVocabularies[category]?.find((entry) => entry.key === key)?.color;

const runMigration = async () => {
  const next = vi.fn();
  await up(next);
  return next;
};

describe('migration add-color-to-severity-and-priority-vocabularies (TAS-1466)', () => {
  beforeEach(() => {
    vi.resetAllMocks();
  });

  it('should only read the vocabularies of the case and incident severities and of the case priority', async () => {
    vi.mocked(fullEntitiesList).mockResolvedValue([]);
    const next = await runMigration();
    expect(fullEntitiesList).toHaveBeenCalledTimes(1);
    const [, user, types, opts] = vi.mocked(fullEntitiesList).mock.calls[0] as any[];
    expect(user).toBe(SYSTEM_USER);
    expect(types).toEqual([ENTITY_TYPE_VOCABULARY]);
    expect(opts.filters.filters).toEqual([{
      key: ['category'],
      values: [VocabularyCategory.CaseSeverityOv, VocabularyCategory.IncidentSeverityOv, VocabularyCategory.CasePriorityOv],
    }]);
    expect(elReplace).not.toHaveBeenCalled();
    expect(next).toHaveBeenCalledWith();
  });

  it('should give each built-in entry without colour its seeded colour', async () => {
    vi.mocked(fullEntitiesList).mockResolvedValue([
      vocabulary('v1', VocabularyCategory.CaseSeverityOv, 'critical'),
      vocabulary('v2', VocabularyCategory.IncidentSeverityOv, 'low'),
      vocabulary('v3', VocabularyCategory.CasePriorityOv, 'P2'),
    ] as any);
    const next = await runMigration();
    expect(vi.mocked(elReplace).mock.calls.map(([, index, id, patch]) => [index, id, patch])).toEqual([
      ['opencti_stix_meta_objects-000001', 'v1', { doc: { color: seededColor(VocabularyCategory.CaseSeverityOv, 'critical') } }],
      ['opencti_stix_meta_objects-000001', 'v2', { doc: { color: seededColor(VocabularyCategory.IncidentSeverityOv, 'low') } }],
      ['opencti_stix_meta_objects-000001', 'v3', { doc: { color: seededColor(VocabularyCategory.CasePriorityOv, 'P2') } }],
    ]);
    expect(seededColor(VocabularyCategory.CaseSeverityOv, 'critical')).toMatch(/^#[0-9a-f]{6}$/);
    expect(next).toHaveBeenCalledWith();
  });

  it('should keep a colour an administrator already set', async () => {
    vi.mocked(fullEntitiesList).mockResolvedValue([vocabulary('v1', VocabularyCategory.CaseSeverityOv, 'high', '#123456')] as any);
    const next = await runMigration();
    expect(elReplace).not.toHaveBeenCalled();
    expect(next).toHaveBeenCalledWith();
  });

  it('should leave an entry added by a user, which has no seeded colour, without colour', async () => {
    vi.mocked(fullEntitiesList).mockResolvedValue([vocabulary('v1', VocabularyCategory.CaseSeverityOv, 'catastrophic')] as any);
    const next = await runMigration();
    expect(elReplace).not.toHaveBeenCalled();
    expect(next).toHaveBeenCalledWith();
  });

  it('should fail the migration so it is replayed on the next start when a write fails', async () => {
    const error = new Error('elastic is down');
    vi.mocked(fullEntitiesList).mockResolvedValue([vocabulary('v1', VocabularyCategory.CaseSeverityOv, 'low')] as any);
    vi.mocked(elReplace).mockRejectedValue(error);
    const next = await runMigration();
    expect(vi.mocked(logMigration.error).mock.calls.map(([message]) => message).join('\n')).toContain('replayed on the next start');
    expect(next).toHaveBeenCalledTimes(1);
    expect(next).toHaveBeenCalledWith(error);
  });

  it('should wrap a non-Error rejection before failing the migration', async () => {
    vi.mocked(fullEntitiesList).mockRejectedValue('lock timeout');
    const next = await runMigration();
    expect(next).toHaveBeenCalledTimes(1);
    expect(next.mock.calls[0][0]).toBeInstanceOf(Error);
    expect(next.mock.calls[0][0].message).toBe('lock timeout');
  });
});
