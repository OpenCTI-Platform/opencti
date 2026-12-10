import { beforeEach, describe, expect, it, vi } from 'vitest';
import * as loader from '../../../../src/database/middleware-loader';
import { editWorkInvestigationStatus, validateEnrichmentInvestigation } from '../../../../src/modules/workspace/investigation-enrichment';
import { buildStandardUser, testContext } from '../../../utils/testQuery';
import { addInvestigationEnrichmentTriggeredCount } from '../../../../src/manager/telemetryManager';
import { loadWorkById } from '../../../../src/domain/work';
import { elUpdate } from '../../../../src/database/engine';

vi.mock('../../../../src/manager/telemetryManager', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../src/manager/telemetryManager')>();
  return { ...actual, addInvestigationEnrichmentTriggeredCount: vi.fn() };
});
vi.mock('../../../../src/domain/work', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../src/domain/work')>();
  return { ...actual, loadWorkById: vi.fn() };
});
vi.mock('../../../../src/database/engine', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../src/database/engine')>();
  return { ...actual, elUpdate: vi.fn() };
});

/**
 * Build a standard user holding exactly the given capabilities, with an id usable in restricted members.
 */
const userWith = (capabilities: string[], id = '98ec0c6a-13ce-5e39-b486-354fe4a7084f') => {
  const user = buildStandardUser([], [], capabilities.map((name) => ({ name })));
  return { ...user, internal_id: id, id };
};

const ENRICHER = ['INVESTIGATION_INUPDATE', 'KNOWLEDGE_KNENRICHMENT'];

/**
 * Build a fake investigation workspace with the given restricted members.
 */
const investigation = (restricted_members: any[] = []) => ({ id: 'inv-1', entity_type: 'Workspace', type: 'investigation', restricted_members }) as any;

describe('validateEnrichmentInvestigation', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
  });

  it('should refuse an unknown or invisible investigation', async () => {
    vi.spyOn(loader, 'storeLoadById').mockResolvedValue(undefined as any);
    await expect(validateEnrichmentInvestigation(testContext, userWith(ENRICHER), 'inv-1')).rejects.toThrow('Investigation not found');
  });

  it('should refuse a dashboard', async () => {
    vi.spyOn(loader, 'storeLoadById').mockResolvedValue({ ...investigation(), type: 'dashboard' });
    await expect(validateEnrichmentInvestigation(testContext, userWith(ENRICHER), 'inv-1')).rejects.toThrow('Investigation not found');
  });

  it('should refuse a user without the investigation update capability', async () => {
    vi.spyOn(loader, 'storeLoadById').mockResolvedValue(investigation());
    await expect(validateEnrichmentInvestigation(testContext, userWith(['KNOWLEDGE_KNENRICHMENT']), 'inv-1')).rejects.toThrow('You are not allowed to do this.');
  });

  it('should refuse a user without the investigation update capability before loading', async () => {
    const spy = vi.spyOn(loader, 'storeLoadById').mockResolvedValue(undefined as any);
    await expect(validateEnrichmentInvestigation(testContext, userWith(['KNOWLEDGE_KNENRICHMENT']), 'inv-1')).rejects.toThrow('You are not allowed to do this.');
    expect(spy).not.toHaveBeenCalled();
  });

  it('should refuse a view-only member', async () => {
    const user = userWith(ENRICHER);
    vi.spyOn(loader, 'storeLoadById').mockResolvedValue(investigation([{ id: user.id, access_right: 'view' }]));
    await expect(validateEnrichmentInvestigation(testContext, user, 'inv-1')).rejects.toThrow('You are not allowed to do this.');
  });

  it('should accept an edit member', async () => {
    const user = userWith(ENRICHER);
    vi.spyOn(loader, 'storeLoadById').mockResolvedValue(investigation([{ id: user.id, access_right: 'edit' }]));
    await expect(validateEnrichmentInvestigation(testContext, user, 'inv-1')).resolves.toMatchObject({ id: 'inv-1' });
  });

  it('should refuse a user without the enrichment capability before loading', async () => {
    const spy = vi.spyOn(loader, 'storeLoadById').mockResolvedValue(investigation());
    await expect(validateEnrichmentInvestigation(testContext, userWith(['INVESTIGATION_INUPDATE']), 'inv-1')).rejects.toThrow('You are not allowed to do this.');
    expect(spy).not.toHaveBeenCalled();
  });
});

/**
 * The enrichment telemetry counts the enrichments started from an investigation. Reviewing a work is not one of them,
 * and it goes through the same rights check: counting inside that check would report every review as an enrichment.
 */
describe('Enrichment telemetry of a review', () => {
  beforeEach(() => {
    vi.restoreAllMocks();
    vi.mocked(addInvestigationEnrichmentTriggeredCount).mockReset();
  });

  it('should not count the review of a work as an enrichment', async () => {
    const user = userWith(ENRICHER);
    vi.spyOn(loader, 'storeLoadById').mockResolvedValue(investigation([{ id: user.id, access_right: 'edit' }]));
    vi.mocked(loadWorkById).mockResolvedValue({ id: 'work-1', _index: 'history', investigation_id: 'inv-1', investigation_status: 'to_review' } as any);
    vi.mocked(elUpdate).mockResolvedValue(undefined as any);

    await editWorkInvestigationStatus(testContext, user, 'work-1', 'reviewed' as any);

    expect(elUpdate).toHaveBeenCalledOnce();
    expect(addInvestigationEnrichmentTriggeredCount).not.toHaveBeenCalled();
  });
});
