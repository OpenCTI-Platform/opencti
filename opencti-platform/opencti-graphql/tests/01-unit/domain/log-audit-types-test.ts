import { beforeEach, describe, expect, it, vi } from 'vitest';

const elPaginate = vi.fn().mockResolvedValue({ edges: [] });

vi.mock('../../../src/database/engine', () => ({
  elCount: vi.fn().mockResolvedValue(0),
  elCardinalityCount: vi.fn().mockResolvedValue(0),
  elPaginate: (...args: any[]) => elPaginate(...args),
}));

vi.mock('../../../src/database/middleware', () => ({
  distributionHistory: vi.fn().mockResolvedValue([]),
  timeSeriesHistory: vi.fn().mockResolvedValue([]),
}));

const storeLoadById = vi.fn().mockResolvedValue({ id: 'log-id' });

vi.mock('../../../src/database/middleware-loader', () => ({
  pageEntitiesConnection: vi.fn().mockResolvedValue({ edges: [] }),
  storeLoadById: (...args: any[]) => storeLoadById(...args),
}));

import { computeAuditTypes, findAuditById, findAudits } from '../../../src/domain/log';
import type { AuthContext, AuthUser } from '../../../src/types/user';

const ENTITY_TYPE_ACTIVITY = 'Activity';
const ENTITY_TYPE_HISTORY = 'History';

const buildUser = (capabilityNames: string[]): AuthUser => ({
  capabilities: capabilityNames.map((name) => ({ name })),
} as unknown as AuthUser);

const orgAdmin = buildUser(['KNOWLEDGE_KNUPDATE', 'VIRTUAL_ORGANIZATION_ADMIN']); // no SETTINGS_SECURITYACTIVITY
const securityUser = buildUser(['SETTINGS_SECURITYACTIVITY']); // no KNOWLEDGE
const knowledgeAndSecurityUser = buildUser(['KNOWLEDGE', 'SETTINGS_SECURITYACTIVITY']);
const noCapabilityUser = buildUser([]);

const context = {} as AuthContext;

describe('computeAuditTypes — audit log-type authorization', () => {
  it('defaults to Activity for a security user and History otherwise', () => {
    expect(computeAuditTypes(securityUser)).toEqual([ENTITY_TYPE_ACTIVITY]);
    expect(computeAuditTypes(orgAdmin, [])).toEqual([ENTITY_TYPE_HISTORY]);
    expect(() => computeAuditTypes(noCapabilityUser)).toThrowError();
  });

  it('removes the types the user cannot see', () => {
    expect(() => computeAuditTypes(orgAdmin, [ENTITY_TYPE_ACTIVITY])).toThrowError();
    expect(() => computeAuditTypes(securityUser, [ENTITY_TYPE_HISTORY])).toThrowError();
    expect(computeAuditTypes(orgAdmin, [ENTITY_TYPE_HISTORY, ENTITY_TYPE_ACTIVITY])).toEqual([ENTITY_TYPE_HISTORY]);
  });

  it('ignores unknown requested types but keeps allowed ones', () => {
    expect(computeAuditTypes(knowledgeAndSecurityUser, ['Unknown', ENTITY_TYPE_ACTIVITY]))
      .toEqual([ENTITY_TYPE_ACTIVITY]);
  });

  it('reads the requested types whatever their case', () => {
    expect(() => computeAuditTypes(orgAdmin, ['activity'])).toThrowError();
    expect(() => computeAuditTypes(orgAdmin, ['ACTIVITY'])).toThrowError();
    expect(() => computeAuditTypes(orgAdmin, ['aCtIvItY'])).toThrowError();
    expect(computeAuditTypes(orgAdmin, ['history', 'activity'])).toEqual([ENTITY_TYPE_HISTORY]);
  });

  it('reads History whatever its case for a user without knowledge access', () => {
    expect(() => computeAuditTypes(securityUser, ['history'])).toThrowError();
  });

  it('does not accept abstract types in place of the log types', () => {
    expect(() => computeAuditTypes(orgAdmin, ['Internal-Object'])).toThrowError();
    expect(() => computeAuditTypes(orgAdmin, ['basic-object'])).toThrowError();
    expect(computeAuditTypes(knowledgeAndSecurityUser, ['Internal-Object', ENTITY_TYPE_HISTORY])).toEqual([ENTITY_TYPE_HISTORY]);
  });

  it('ignores the null requested types', () => {
    expect(computeAuditTypes(securityUser, [null, ENTITY_TYPE_ACTIVITY])).toEqual([ENTITY_TYPE_ACTIVITY]);
    expect(computeAuditTypes(orgAdmin, [null, undefined])).toEqual([ENTITY_TYPE_HISTORY]);
  });

  it('removes the types that are not audit types', () => {
    expect(computeAuditTypes(knowledgeAndSecurityUser, ['test', 'Report', ENTITY_TYPE_HISTORY])).toEqual([ENTITY_TYPE_HISTORY]);
    // Nothing left to query
    expect(() => computeAuditTypes(knowledgeAndSecurityUser, ['test', 'Report'])).toThrowError();
  });

  it('gives back the log types as registered, once each', () => {
    expect(computeAuditTypes(knowledgeAndSecurityUser, ['activity', 'HISTORY', 'Activity']))
      .toEqual([ENTITY_TYPE_ACTIVITY, ENTITY_TYPE_HISTORY]);
  });
});

describe('findAudits — applies computeAuditTypes', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('reads the requested types whatever their case before querying', () => {
    expect(() => findAudits(context, orgAdmin, { types: ['activity'] } as any)).toThrowError();
    expect(elPaginate).not.toHaveBeenCalled();
  });

  it('paginates the history index with the resolved types', async () => {
    await findAudits(context, securityUser, { types: ['activity'] } as any);
    expect(elPaginate).toHaveBeenCalledTimes(1);
    expect(elPaginate.mock.calls[0][3].types).toEqual([ENTITY_TYPE_ACTIVITY]);
  });
});

describe('findAuditById — applies computeAuditTypes', () => {
  beforeEach(() => {
    vi.clearAllMocks();
  });

  it('loads the audit with the types the user can see', async () => {
    await findAuditById(context, knowledgeAndSecurityUser, 'audit-1');
    expect(storeLoadById.mock.calls[0][3]).toEqual([ENTITY_TYPE_HISTORY, ENTITY_TYPE_ACTIVITY]);
    await findAuditById(context, orgAdmin, 'audit-2');
    expect(storeLoadById.mock.calls[1][3]).toEqual([ENTITY_TYPE_HISTORY]);
  });

  it('throws for a user who can see no audit type', async () => {
    await expect(findAuditById(context, noCapabilityUser, 'audit-1')).rejects.toThrowError();
    expect(storeLoadById).not.toHaveBeenCalled();
  });
});
