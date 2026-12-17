import { describe, expect, it, vi } from 'vitest';
import { collectCandidates, containerChangedObjectIds, containerMembershipChangedObjectIds, prepareBatch } from '../../../../../src/modules/pir/engine/pir-engine-batch';
import { STIX_EXT_OCTI } from '../../../../../src/types/stix-2-1-extensions';
import { logApp } from '../../../../../src/config/conf';
import {
  ATTACK_PATTERN,
  buildCriterion,
  buildEntityStix,
  buildEvent,
  buildFilterGroup,
  buildPir,
  buildRelationshipStix,
  buildRule,
  buildSightingStix,
  buildUpdateEvent,
  INTRUSION_SET,
  MALWARE,
  REPORT,
  SECTOR,
} from './pir-engine-fixtures';

const MALWARE_TYPES = buildRule('entity', buildFilterGroup('malware_types', ['ransomware']));
const REPORT_TYPES = buildRule('container', buildFilterGroup('report_types', ['threat-report']));

describe('Pir engine: prepareBatch()', () => {
  it('keeps only the last event per element', () => {
    const uses = buildRelationshipStix('uses-internal-id', 'uses', INTRUSION_SET, MALWARE);
    const elements = prepareBatch([
      buildEvent('create', uses),
      buildEvent('delete', uses),
    ]);

    expect(elements).toHaveLength(1);
    expect(elements[0]).toMatchObject({
      id: 'uses-internal-id',
      kind: 'relationship',
      entityType: 'uses',
      relationshipType: 'uses',
      deleted: true,
      fromId: INTRUSION_SET.id,
      fromType: INTRUSION_SET.type,
      toId: MALWARE.id,
      toType: MALWARE.type,
    });
  });

  it('marks an element as created only when its single event in the batch is its create', () => {
    const uses = buildRelationshipStix('uses-internal-id', 'uses', INTRUSION_SET, MALWARE);
    const updatedUses = buildRelationshipStix('uses-internal-id', 'uses', INTRUSION_SET, MALWARE, { confidence: 90 });

    expect(prepareBatch([buildEvent('create', uses)])[0].created).toBe(true);
    // Created then changed in the batch: its payload is no longer its creation state.
    expect(prepareBatch([
      buildEvent('create', uses),
      buildUpdateEvent(uses, updatedUses),
    ])[0].created).toBe(false);
    expect(prepareBatch([
      buildEvent('create', uses),
      buildEvent('delete', uses),
    ])[0].created).toBe(false);
    // Restored from the trash: the restore is a create event of the same id, after other events in the batch.
    expect(prepareBatch([
      buildEvent('delete', uses),
      buildEvent('create', uses),
    ])[0].created).toBe(false);
    expect(prepareBatch([
      buildUpdateEvent(uses, updatedUses),
      buildEvent('delete', updatedUses),
      buildEvent('create', updatedUses),
    ])[0].created).toBe(false);
  });

  it('does not mark an element that existed before the batch as created', () => {
    const uses = buildRelationshipStix('uses-internal-id', 'uses', INTRUSION_SET, MALWARE);
    const updatedUses = buildRelationshipStix('uses-internal-id', 'uses', INTRUSION_SET, MALWARE, { confidence: 90 });

    expect(prepareBatch([buildUpdateEvent(uses, updatedUses)])[0].created).toBe(false);
    expect(prepareBatch([buildEvent('delete', uses)])[0].created).toBe(false);
    expect(prepareBatch([
      buildUpdateEvent(uses, updatedUses),
      buildEvent('delete', updatedUses),
    ])[0].created).toBe(false);
  });

  it('negative sighting is deleted', () => {
    const sighting = buildSightingStix('sighting-internal-id', MALWARE, SECTOR, false);
    const negativeSighting = buildSightingStix('sighting-internal-id', MALWARE, SECTOR, true);
    const elements = prepareBatch([
      buildEvent('create', sighting),
      buildUpdateEvent(sighting, negativeSighting),
    ]);

    expect(elements).toHaveLength(1);
    expect(elements[0]).toMatchObject({
      id: 'sighting-internal-id',
      kind: 'sighting',
      entityType: 'stix-sighting-relationship',
      relationshipType: 'stix-sighting-relationship',
      deleted: true,
      fromId: MALWARE.id,
      fromType: MALWARE.type,
      toId: SECTOR.id,
      toType: SECTOR.type,
    });
  });

  it('drops in-pir and other internal relationships', () => {
    const pir = { id: 'pir-internal-id', type: 'Pir', standardId: 'pir--6ba2385c-7d3d-4bc1-85ec-9e6a3a527f07' };
    const elements = prepareBatch([
      buildEvent('create', buildRelationshipStix('in-pir-internal-id', 'in-pir', MALWARE, pir)),
      buildEvent('create', buildRelationshipStix('object-internal-id', 'object', REPORT, MALWARE)),
      buildEvent('create', buildEntityStix(pir)),
      buildEvent('create', buildEntityStix(MALWARE)),
    ]);

    expect(elements.map((element) => element.id)).toEqual([MALWARE.id]);
  });

  it('ignores a payload without the OpenCTI extension', () => {
    const stix = buildEntityStix(MALWARE);
    const elements = prepareBatch([
      buildEvent('create', {
        ...stix,
        extensions: {},
      } as unknown as typeof stix),
      buildEvent('create', buildEntityStix(SECTOR)),
    ]);

    expect(elements.map((element) => element.id)).toEqual([SECTOR.id]);
  });

  it('keeps inferred relationships', () => {
    const inferred = buildRelationshipStix('targets-internal-id', 'targets', INTRUSION_SET, SECTOR, { is_inferred: true });
    const elements = prepareBatch([buildEvent('create', inferred)]);

    expect(elements).toHaveLength(1);
    expect(elements[0]).toMatchObject({ id: 'targets-internal-id', kind: 'relationship', deleted: false });
  });

  it('container objects-only update lists added and removed objects and attributesChanged false', () => {
    const previous = buildEntityStix(REPORT, { object_refs: [MALWARE.standardId, SECTOR.standardId], modified: '2026-11-01T00:00:00.000Z' });
    const current = buildEntityStix(
      REPORT,
      { object_refs: [MALWARE.standardId], modified: '2026-11-02T00:00:00.000Z' },
      { object_refs_inferred: [ATTACK_PATTERN.standardId] },
    );
    const elements = prepareBatch([buildUpdateEvent(previous, current)]);

    expect(elements).toHaveLength(1);
    expect(elements[0].kind).toBe('container');
    expect(elements[0].attributesChanged).toBe(false);
    expect([...(elements[0].objectIdsChanged ?? [])].sort()).toEqual([ATTACK_PATTERN.standardId, SECTOR.standardId].sort());
  });

  it('container attribute update sets attributesChanged', () => {
    const previous = buildEntityStix(REPORT, { object_refs: [MALWARE.standardId], report_types: ['internal-report'] });
    const current = buildEntityStix(REPORT, { object_refs: [MALWARE.standardId], report_types: ['threat-report'] });
    const elements = prepareBatch([buildUpdateEvent(previous, current)]);

    expect(elements[0].attributesChanged).toBe(true);
    expect(elements[0].objectIdsChanged).toEqual([]);
  });

  it('container updates of one batch accumulate their changed objects', () => {
    const first = buildEntityStix(REPORT, { object_refs: [MALWARE.standardId] });
    const second = buildEntityStix(REPORT, { object_refs: [MALWARE.standardId, SECTOR.standardId] });
    const third = buildEntityStix(REPORT, { object_refs: [SECTOR.standardId] });
    const elements = prepareBatch([
      buildUpdateEvent(first, second),
      buildUpdateEvent(second, third),
    ]);

    expect(elements).toHaveLength(1);
    expect(elements[0].attributesChanged).toBe(false);
    expect([...(elements[0].objectIdsChanged ?? [])].sort()).toEqual([MALWARE.standardId, SECTOR.standardId].sort());
  });

  it('does not replay the reverse patch of an update of an element that is not a container', () => {
    const stix = buildEntityStix(MALWARE, { name: 'renamed' });
    // A reverse patch that cannot apply: replaying it would throw.
    const elements = prepareBatch([buildEvent('update', stix, {
      patch: [{ op: 'replace', path: '/name', value: 'renamed' }],
      reverse_patch: [{ op: 'test', path: '/name', value: 'never' }],
    })]);

    expect(elements).toHaveLength(1);
    expect(elements[0].attributesChanged).toBe(true);
    expect(elements[0].objectIdsChanged).toBeUndefined();
  });

  it('a container update whose reverse patch cannot be replayed changes its attributes and all its objects, with a warning', () => {
    const warnSpy = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    try {
      const stix = buildEntityStix(REPORT, { object_refs: [MALWARE.standardId, SECTOR.standardId] });
      const elements = prepareBatch([buildEvent('update', stix, {
        patch: [{ op: 'add', path: '/object_refs/1', value: SECTOR.standardId }],
        reverse_patch: [{ op: 'remove', path: '/missing/path' }],
      })]);

      expect(elements).toHaveLength(1);
      expect(elements[0].attributesChanged).toBe(true);
      expect([...(elements[0].objectIdsChanged ?? [])].sort()).toEqual([MALWARE.standardId, SECTOR.standardId].sort());
      expect(warnSpy).toHaveBeenCalledTimes(1);
      expect(warnSpy.mock.calls[0][1]).toMatchObject({ id: REPORT.id });
    } finally {
      warnSpy.mockRestore();
    }
  });

  it('keeps the payload of the last event', () => {
    const elements = prepareBatch([
      buildEvent('create', buildEntityStix(MALWARE, { name: 'first' })),
      buildEvent('update', buildEntityStix(MALWARE, { name: 'second' }), { patch: [], reverse_patch: [] }),
    ]);

    expect(elements).toHaveLength(1);
    expect((elements[0].stix as unknown as { name: string }).name).toBe('second');
    expect(elements[0].stix.extensions[STIX_EXT_OCTI].id).toBe(MALWARE.id);
  });
});

describe('Pir engine: collectCandidates()', () => {
  it('drops candidates outside every entity_types_to_flag', () => {
    const pir = buildPir([buildCriterion('c1', 'or', ['Malware'], [MALWARE_TYPES])]);
    const elements = prepareBatch([
      buildEvent('create', buildRelationshipStix('uses-internal-id', 'uses', INTRUSION_SET, MALWARE)),
      buildEvent('update', buildEntityStix(SECTOR)),
    ]);
    const {
      direct,
      containerObjectStandardIds,
    } = collectCandidates(elements, pir);

    expect([...direct.values()]).toEqual([{ id: MALWARE.id, entityType: MALWARE.type }]);
    expect(containerObjectStandardIds.size).toBe(0);
  });

  it('matches entity_types_to_flag through parent types', () => {
    const pir = buildPir([buildCriterion('c1', 'or', ['Stix-Domain-Object'], [MALWARE_TYPES])]);
    const elements = prepareBatch([buildEvent('create', buildRelationshipStix('uses-internal-id', 'uses', INTRUSION_SET, MALWARE))]);
    const { direct } = collectCandidates(elements, pir);

    expect([...direct.keys()].sort()).toEqual([INTRUSION_SET.id, MALWARE.id].sort());
  });

  it('a container create gives all its objects, inferred included, when a criterion has a container rule', () => {
    const pir = buildPir([buildCriterion('c1', 'or', ['Malware', 'Attack-Pattern'], [REPORT_TYPES])]);
    const report = buildEntityStix(
      REPORT,
      { object_refs: [MALWARE.standardId, SECTOR.standardId] },
      { object_refs_inferred: [ATTACK_PATTERN.standardId] },
    );
    const {
      direct,
      containerObjectStandardIds,
    } = collectCandidates(prepareBatch([buildEvent('create', report)]), pir);

    expect(direct.size).toBe(0);
    // The sector is dropped from its STIX id prefix (identity--), which no entity type to flag fits.
    expect([...containerObjectStandardIds].sort()).toEqual([ATTACK_PATTERN.standardId, MALWARE.standardId].sort());
  });

  it('keeps the container objects whose STIX prefix fits an abstract entity type to flag', () => {
    const pir = buildPir([buildCriterion('c1', 'or', ['Stix-Domain-Object'], [REPORT_TYPES])]);
    const report = buildEntityStix(REPORT, { object_refs: [MALWARE.standardId, SECTOR.standardId] });
    const { containerObjectStandardIds } = collectCandidates(prepareBatch([buildEvent('create', report)]), pir);

    expect([...containerObjectStandardIds].sort()).toEqual([MALWARE.standardId, SECTOR.standardId].sort());
  });

  it('a container objects-only update gives its added and removed objects only', () => {
    const pir = buildPir([buildCriterion('c1', 'or', ['Malware', 'Sector'], [REPORT_TYPES])]);
    const previous = buildEntityStix(REPORT, { object_refs: [MALWARE.standardId] });
    const current = buildEntityStix(REPORT, { object_refs: [MALWARE.standardId, SECTOR.standardId] });
    const { containerObjectStandardIds } = collectCandidates(prepareBatch([buildUpdateEvent(previous, current)]), pir);

    expect([...containerObjectStandardIds]).toEqual([SECTOR.standardId]);
  });

  it('ignores container objects when no criterion has a container rule', () => {
    const pir = buildPir([buildCriterion('c1', 'or', ['Malware'], [MALWARE_TYPES])]);
    const report = buildEntityStix(REPORT, { object_refs: [MALWARE.standardId] });
    const { containerObjectStandardIds } = collectCandidates(prepareBatch([buildEvent('create', report)]), pir);

    expect(containerObjectStandardIds.size).toBe(0);
  });
});

describe('Pir engine: containerMembershipChangedObjectIds()', () => {
  const previous = buildEntityStix(
    REPORT,
    {
      description: 'before',
      object_refs: [MALWARE.standardId],
    },
  );

  it('a description-only update changes no membership', () => {
    const current = buildEntityStix(
      REPORT,
      {
        description: 'after',
        object_refs: [MALWARE.standardId],
      },
    );
    const [report] = prepareBatch([buildUpdateEvent(previous, current)]);

    expect(report.membershipKnown).toBe(true);
    expect(containerMembershipChangedObjectIds(report)).toEqual([]);
  });

  it('an update with an object patch changes only the patched objects, even with an attribute change', () => {
    const current = buildEntityStix(
      REPORT,
      {
        description: 'after',
        object_refs: [MALWARE.standardId, SECTOR.standardId],
      },
    );
    const [report] = prepareBatch([buildUpdateEvent(previous, current)]);

    expect(containerMembershipChangedObjectIds(report)).toEqual([SECTOR.standardId]);
  });

  it('a create changes all the objects, inferred included', () => {
    const report = buildEntityStix(
      REPORT,
      { object_refs: [MALWARE.standardId] },
      { object_refs_inferred: [ATTACK_PATTERN.standardId] },
    );
    const [element] = prepareBatch([buildEvent('create', report)]);

    expect(element.membershipKnown).toBe(false);
    expect(containerMembershipChangedObjectIds(element).sort()).toEqual([ATTACK_PATTERN.standardId, MALWARE.standardId].sort());
  });

  it('a delete changes all the objects', () => {
    const [report] = prepareBatch([buildEvent('delete', previous)]);

    expect(containerMembershipChangedObjectIds(report)).toEqual([MALWARE.standardId]);
  });

  it('an update without patches changes all the objects (membership unknown)', () => {
    const [report] = prepareBatch([buildEvent('update', previous)]);

    expect(report.membershipKnown).toBe(false);
    expect(containerMembershipChangedObjectIds(report)).toEqual([MALWARE.standardId]);
  });

  it('an update whose reverse patch cannot be replayed changes all the objects (membership unknown)', () => {
    const warn = vi.spyOn(logApp, 'warn').mockImplementation(() => {});
    const event = buildEvent(
      'update',
      previous,
      {
        patch: [{
          op: 'replace',
          path: '/description',
          value: 'before',
        }],
        reverse_patch: [{
          op: 'remove',
          path: '/missing/path',
        }],
      },
    );
    const [report] = prepareBatch([event]);
    warn.mockRestore();

    expect(report.membershipKnown).toBe(false);
    expect(containerMembershipChangedObjectIds(report)).toEqual([MALWARE.standardId]);
  });

  it('a create then an update in one batch changes all the objects', () => {
    const current = buildEntityStix(
      REPORT,
      {
        description: 'after',
        object_refs: [MALWARE.standardId],
      },
    );
    const [report] = prepareBatch([
      buildEvent('create', previous),
      buildUpdateEvent(previous, current),
    ]);

    expect(report.membershipKnown).toBe(false);
    expect(containerMembershipChangedObjectIds(report)).toEqual([MALWARE.standardId]);
  });

  it('two updates with patches in one batch keep the membership known', () => {
    const middle = buildEntityStix(
      REPORT,
      {
        description: 'before',
        object_refs: [MALWARE.standardId, SECTOR.standardId],
      },
    );
    const current = buildEntityStix(
      REPORT,
      {
        description: 'after',
        object_refs: [MALWARE.standardId, SECTOR.standardId],
      },
    );
    const [report] = prepareBatch([
      buildUpdateEvent(previous, middle),
      buildUpdateEvent(middle, current),
    ]);

    expect(report.membershipKnown).toBe(true);
    expect(containerMembershipChangedObjectIds(report)).toEqual([SECTOR.standardId]);
  });

  it('a non-container element has no membership', () => {
    const [malware] = prepareBatch([buildEvent('create', buildEntityStix(MALWARE))]);

    expect(malware.membershipKnown).toBeUndefined();
  });
});

describe('Pir engine: containerChangedObjectIds()', () => {
  const previous = buildEntityStix(
    REPORT,
    {
      description: 'before',
      object_refs: [MALWARE.standardId],
    },
  );

  it('a description-only update changes all the objects (container rules read the attributes)', () => {
    const current = buildEntityStix(
      REPORT,
      {
        description: 'after',
        object_refs: [MALWARE.standardId],
      },
    );
    const [report] = prepareBatch([buildUpdateEvent(previous, current)]);

    expect(containerChangedObjectIds(report)).toEqual([MALWARE.standardId]);
  });

  it('an objects-only update changes the added and removed objects, without duplicates', () => {
    const current = buildEntityStix(
      REPORT,
      {
        description: 'before',
        object_refs: [SECTOR.standardId],
      },
    );
    const [report] = prepareBatch([buildUpdateEvent(previous, current)]);

    expect(report.attributesChanged).toBe(false);
    expect(containerChangedObjectIds(report).sort()).toEqual([MALWARE.standardId, SECTOR.standardId].sort());
  });
});
