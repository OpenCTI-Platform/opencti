// TEMPORARY investigation test for filigran-private#258, do not commit.
import { appendFileSync } from 'node:fs';
import { afterAll, describe, expect, it } from 'vitest';
import { addIntrusionSet } from '../../../src/domain/intrusionSet';
import { addIdentity } from '../../../src/domain/identity';
import { IdentityType } from '../../../src/generated/graphql';
import { createInferredRelation, createRelation, deleteElementById } from '../../../src/database/middleware';
import { elLoadById, elUpdate } from '../../../src/database/engine';
import { generateStandardId } from '../../../src/schema/identifier';
import { SYSTEM_USER } from '../../../src/utils/access';
import { STIX_SIGHTING_RELATIONSHIP } from '../../../src/schema/stixSightingRelationship';
import { ENTITY_TYPE_IDENTITY_SECTOR, ENTITY_TYPE_INTRUSION_SET } from '../../../src/schema/stixDomainObject';
import { createRuleContent } from '../../../src/rules/rules-utils';
import SightingIndicatorRule from '../../../src/rules/sighting-indicator/SightingIndicatorRule';
import { testContext } from '../../utils/testQuery';

const LOG = '/Users/gabrielebonadiman/.claude/jobs/e76d1ef4/tmp/tmp258-sighting.log';
const log = (m: string) => appendFileSync(LOG, `${m}\n`);

describe('TMP #258 sighting standard_id collision', () => {
  const cleanup: { id: string; t: string }[] = [];
  afterAll(async () => {
    for (const c of cleanup) await deleteElementById(testContext, SYSTEM_USER, c.id, c.t);
  });

  it('pre-fix formula gives the inferred sighting the direct one standard_id', async () => {
    const first = '2025-09-25T00:00:00.000Z';
    const last = '2025-10-25T00:00:00.000Z';
    const is = await addIntrusionSet(testContext, SYSTEM_USER, { name: 'TMP258 sighting IS' });
    const sec = await addIdentity(testContext, SYSTEM_USER, { name: 'TMP258 sighting Sector', type: IdentityType.Sector });
    cleanup.push({ id: is.internal_id, t: ENTITY_TYPE_INTRUSION_SET }, { id: sec.internal_id, t: ENTITY_TYPE_IDENTITY_SECTOR });
    const direct = await createRelation(testContext, SYSTEM_USER, {
      fromId: is.internal_id, toId: sec.internal_id, relationship_type: STIX_SIGHTING_RELATIONSHIP, first_seen: first, last_seen: last,
    });
    // Current code: inferred sighting gets sighting--<internal_id>
    const rc = createRuleContent(SightingIndicatorRule.id, [is.internal_id, sec.internal_id, direct.internal_id], [direct.internal_id], { first_seen: first, last_seen: last });
    const inferred = await createInferredRelation(testContext, { fromId: is.internal_id, toId: sec.internal_id, relationship_type: STIX_SIGHTING_RELATIONSHIP }, rc);
    const inf = inferred?.element as any;
    // Pre-fix formula (data-builder before 3f22b940d5): generateStandardId(type, input) on the inferred input
    const preFixId = generateStandardId(STIX_SIGHTING_RELATIONSHIP, { ...inf, from: is, to: sec });
    log(`direct.standard_id=${direct.standard_id}`);
    log(`inferred.standard_id(current)=${inf.standard_id} index=${inf._index} first_seen=${inf.first_seen} last_seen=${inf.last_seen}`);
    log(`inferred.standard_id(pre-fix formula)=${preFixId} equalToDirect=${preFixId === direct.standard_id}`);
    expect(preFixId).toBe(direct.standard_id);
    // Current behaviour: loading the direct STIX id returns one element
    const ok = await elLoadById(testContext, SYSTEM_USER, direct.standard_id);
    log(`current load by direct standard_id -> ${(ok as any)?.internal_id === direct.internal_id ? 'direct, single hit' : 'unexpected'}`);
    // Simulate data written before the fix: store the pre-fix standard_id on the inferred doc
    await elUpdate(testContext, inf._index, inf.internal_id, { doc: { standard_id: preFixId } });
    let err = 'none';
    try { await elLoadById(testContext, SYSTEM_USER, direct.standard_id); } catch (e: any) { err = e.message; }
    log(`pre-fix data load by direct standard_id -> error: ${err}`);
    expect(err).toContain('only one response');
  });
});
