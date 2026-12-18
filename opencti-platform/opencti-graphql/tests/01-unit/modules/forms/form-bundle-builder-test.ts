import type { StixObject } from '../../../../src/types/stix-2-1-common';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { AuthContext } from '../../../../src/types/user';
import { loadFormEntity } from '../../../../src/modules/form/form-utils';
import { convertStoreToStix_2_1 } from '../../../../src/database/stix-2-1-converter';
import { isStixDomainObjectContainer } from '../../../../src/schema/stixDomainObject';
import { refangValues } from '../../../../src/utils/observable';
import { isStixCyberObservable } from '../../../../src/schema/stixCyberObservable';
import { checkObservableSyntax } from '../../../../src/utils/syntax';
import { transformSpecialFields } from '../../../../src/modules/form/form-fields-converter';
import { completeEntity } from '../../../../src/modules/form/form-entity-builder';
import { buildAdditionalEntities, buildMainStixEntities, buildRelationships, wrapInContainerOrPush } from '../../../../src/modules/form/form-bundle-builder';
import { SYSTEM_USER } from '../../../../src/utils/access';
import { schemaAttributesDefinition } from '../../../../src/schema/schema-attributes';
import { schemaRelationsRefDefinition } from '../../../../src/schema/schema-relationsRef';
import { Stix2Splitter } from '../../../../src/utils/stix2-splitter';

vi.mock('../../../../src/modules/form/form-utils', () => ({
  loadFormEntity: vi.fn(),
  convertIdentityClass: vi.fn(),
}));

vi.mock('../../../../src/database/middleware-loader', () => ({
  storeLoadById: vi.fn(),
  internalLoadById: vi.fn(),
}));

vi.mock('../../../../src/database/stix-2-1-converter', () => ({
  convertStoreToStix_2_1: vi.fn((entity: any) => {
    return {
      id: entity.standard_id ?? `stix--${entity.entity_type}`,
      type: entity.entity_type?.toLowerCase() ?? 'unknown',
      ...entity,
    };
  }),
}));

vi.mock('../../../../src/schema/stixDomainObject', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../src/schema/stixDomainObject')>();
  return {
    ...actual,
    isStixDomainObjectContainer: vi.fn(() => false),
  };
});

vi.mock('../../../../src/database/utils', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../src/database/utils')>();
  return {
    ...actual,
    isEmptyField: vi.fn((v: any) => v === null || v === undefined || v === '' || (Array.isArray(v) && v.length === 0)),
    isNotEmptyField: vi.fn((v: any) => v !== null && v !== undefined && v !== '' && !(Array.isArray(v) && v.length === 0)),
  };
});

vi.mock('../../../../src/utils/observable', () => ({
  refangValues: vi.fn((v: string[]) => v),
  detectObservableType: vi.fn(() => 'Domain-Name'),
}));

vi.mock('../../../../src/python/pythonBridge', () => ({
  createStixPattern: vi.fn(async () => "[domain-name:value = 'evil.com']"),
}));

vi.mock('../../../../src/schema/stixCyberObservable', async (importOriginal) => {
  const actual = await importOriginal<typeof import('../../../../src/schema/stixCyberObservable')>();
  return {
    ...actual,
    isStixCyberObservable: vi.fn(() => false), // ← override avec un vrai mock
  };
});

vi.mock('../../../../src/utils/syntax', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/utils/syntax')>()),
  checkObservableSyntax: vi.fn(() => true),
}));

vi.mock('../../../../src/modules/grouping/grouping-types', () => ({
  ENTITY_TYPE_CONTAINER_GROUPING: 'Grouping',
}));

vi.mock('../../../../src/modules/form/form-fields-converter', () => ({
  transformSpecialFields: vi.fn(async (_context: any, _user: any, entity: any) => entity),
  convertFieldType: vi.fn((value: any) => value),
}));

vi.mock('../../../../src/modules/form/form-entity-builder', () => ({
  completeEntity: vi.fn((_type: string, entity: any) => {
    return {
      ...entity,
      standard_id: `${_type.toLowerCase()}--completed-id`,
      internal_id: 'test-internal-id',
      id: 'test-internal-id',
    };
  }),
}));

// ─── Imports after mocks ──────────────────────────────────────────────────

const context = {} as AuthContext;
const user = SYSTEM_USER;

// The schema is not registered in this test: the attributes of the pending objects are checked in form-pending-test
vi.spyOn(schemaAttributesDefinition, 'getAttribute').mockReturnValue({ type: 'string' } as any);
vi.spyOn(schemaRelationsRefDefinition, 'getRelationRef').mockReturnValue(null);

const makeField = (overrides = {}): any => ({
  id: 'f1',
  name: 'name',
  label: 'Name',
  type: 'text',
  attributeMapping: { entity: 'main_entity', attributeName: 'name' },
  ...overrides,
});

const makeSchema = (overrides = {}): any => ({
  fields: [],
  ...overrides,
});

const makeBundle = () => ({ objects: [] as any[] });

// ─── buildMainStixEntities ────────────────────────────────────────────────────

describe('buildMainStixEntities', () => {
  beforeEach(() => vi.clearAllMocks());
  describe('mainEntityLookup', () => {
    it('should load entity by id and push its stix conversion', async () => {
      const schema = makeSchema({ mainEntityLookup: true });

      vi.mocked(loadFormEntity).mockResolvedValue({ standard_id: 'malware--00000000-0000-0000-0000-000000000001', name: 'Emotet' } as any);
      const values = { mainEntityLookup: 'entity-id-1' };

      const result = await buildMainStixEntities(context, user, schema, values, 'Malware');
      const { mainStixEntities, mainEntityStixId } = result;
      expect(loadFormEntity).toHaveBeenCalledWith(context, user, 'entity-id-1', 'Malware');
      expect(mainStixEntities).toHaveLength(1);
      expect(mainEntityStixId).toBe('malware--00000000-0000-0000-0000-000000000001');
      expect(result.isExistingMain).toEqual([true]);
    });

    it('should handle an array of lookup ids', async () => {
      vi.mocked(loadFormEntity).mockResolvedValue({ standard_id: 'malware--abc' } as any);

      const schema = makeSchema({ mainEntityLookup: true });
      const values = { mainEntityLookup: ['id-1', 'id-2'] };

      const { mainStixEntities } = await buildMainStixEntities(context, user, schema, values, 'Malware');

      expect(loadFormEntity).toHaveBeenCalledTimes(2);
      expect(mainStixEntities).toHaveLength(2);
    });

    it('should set mainEntityStixId to the last loaded entity standard_id', async () => {
      vi.mocked(loadFormEntity)
        .mockResolvedValueOnce({ standard_id: 'malware--first' } as any)
        .mockResolvedValueOnce({ standard_id: 'malware--last' } as any);

      const schema = makeSchema({ mainEntityLookup: true });
      const values = { mainEntityLookup: ['id-1', 'id-2'] };

      const { mainEntityStixId } = await buildMainStixEntities(context, user, schema, values, 'Malware');

      expect(mainEntityStixId).toBe('malware--last');
    });
  });

  describe('mainEntityLookup - pending (deferred) creation', () => {
    it('should materialise a pending entity without calling loadFormEntity when no existing id is selected', async () => {
      const schema = makeSchema({ mainEntityLookup: true });
      const values = {
        mainEntityLookupPending: [
          { entityType: 'Intrusion-Set', input: { name: 'APT-Pending', description: 'desc', aliases: ['a1', 'a2'] } },
        ],
      };

      const { mainStixEntities, mainEntityStixId } = await buildMainStixEntities(context, user, schema, values, 'Intrusion-Set');

      expect(loadFormEntity).not.toHaveBeenCalled();
      expect(mainStixEntities).toHaveLength(1);
      expect(mainStixEntities[0].name).toBe('APT-Pending');
      expect(mainStixEntities[0].aliases).toEqual(['a1', 'a2']);
      expect(mainEntityStixId).toBe('intrusion-set--completed-id');
    });

    it('should copy scalar attributes but drop reference fields (createdBy, objectMarking, objectLabel)', async () => {
      const schema = makeSchema({ mainEntityLookup: true });
      const values = {
        mainEntityLookupPending: [
          {
            entityType: 'Intrusion-Set',
            input: {
              name: 'APT-Pending',
              confidence: 80,
              createdBy: 'identity-id-1',
              objectMarking: ['marking-id-1'],
              objectLabel: ['label-id-1'],
              externalReferences: ['ref-1'],
              file: null,
              // injected by useMarkdownCreationFilesInput(): not real entity attributes
              files: [{ name: 'img.png' }],
              embedded: [true, false],
            },
          },
        ],
      };

      await buildMainStixEntities(context, user, schema, values, 'Intrusion-Set');

      const entityPassedToComplete = vi.mocked(completeEntity).mock.calls[0][1] as any;
      expect(entityPassedToComplete.name).toBe('APT-Pending');
      expect(entityPassedToComplete.confidence).toBe(80);
      expect(entityPassedToComplete.createdBy).toBeUndefined();
      expect(entityPassedToComplete.objectMarking).toBeUndefined();
      expect(entityPassedToComplete.objectLabel).toBeUndefined();
      expect(entityPassedToComplete.externalReferences).toBeUndefined();
      expect(entityPassedToComplete.file).toBeUndefined();
      // markdown file-upload helper fields must not pollute the bundle
      expect(entityPassedToComplete.files).toBeUndefined();
      expect(entityPassedToComplete.embedded).toBeUndefined();
    });

    it('should combine existing lookup entities with pending creations', async () => {
      vi.mocked(loadFormEntity).mockResolvedValue({ standard_id: 'intrusion-set--existing' } as any);

      const schema = makeSchema({ mainEntityLookup: true });
      const values = {
        mainEntityLookup: ['existing-id-1'],
        mainEntityLookupPending: [
          { entityType: 'Intrusion-Set', input: { name: 'APT-Pending' } },
        ],
      };

      const { mainStixEntities, isExistingMain } = await buildMainStixEntities(context, user, schema, values, 'Intrusion-Set');

      expect(loadFormEntity).toHaveBeenCalledTimes(1);
      expect(mainStixEntities).toHaveLength(2);
      expect(isExistingMain).toEqual([true, false]);
    });

    it('should map an observable pending creation from its flat variable format', async () => {
      const schema = makeSchema({ mainEntityLookup: true });
      const values = {
        mainEntityLookupPending: [
          {
            entityType: 'IPv4-Addr',
            input: { type: 'IPv4-Addr', IPv4Addr: { value: '1.2.3.4' }, x_opencti_description: 'malicious ip', x_opencti_score: 50 },
          },
        ],
      };

      const { mainStixEntities } = await buildMainStixEntities(context, user, schema, values, 'IPv4-Addr');

      expect(mainStixEntities).toHaveLength(1);
      expect(mainStixEntities[0].value).toBe('1.2.3.4');
      expect(mainStixEntities[0].name).toBe('1.2.3.4');
      // observables use x_opencti_description, not description
      expect(mainStixEntities[0].x_opencti_description).toBe('malicious ip');
      expect(mainStixEntities[0].description).toBeUndefined();
      expect(mainStixEntities[0].x_opencti_score).toBe(50);
    });
  });

  describe('fieldMode: multiple', () => {
    it('should build one entity per group', async () => {
      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'multiple',
        fields: [makeField()],
      });
      const values = { mainEntityGroups: [{ name: 'Malware A' }, { name: 'Malware B' }] };

      const { mainStixEntities } = await buildMainStixEntities(context, user, schema, values, 'Malware');

      expect(mainStixEntities).toHaveLength(2);
    });

    it('should set is_family=true for Malware when is_family is empty', async () => {
      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'multiple',
        fields: [makeField()],
      });
      const values = { mainEntityGroups: [{ name: 'Emotet' }] };

      await buildMainStixEntities(context, user, schema, values, 'Malware');

      const entityPassedToComplete = vi.mocked(completeEntity).mock.calls[0][1];
      expect(entityPassedToComplete.is_family).toBe(true);
    });

    it('should not override is_family when already set', async () => {
      vi.mocked(transformSpecialFields).mockResolvedValueOnce({
        entity_type: 'Malware',
        is_family: false,
      } as any);

      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'multiple',
        fields: [makeField()],
      });
      const values = { mainEntityGroups: [{ name: 'Emotet' }] };

      await buildMainStixEntities(context, user, schema, values, 'Malware');

      const entityPassedToComplete = vi.mocked(completeEntity).mock.calls[0][1];
      expect(entityPassedToComplete.is_family).toBe(false);
    });

    it('should set context="form" for Grouping when context is empty', async () => {
      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'multiple',
        fields: [makeField()],
      });
      const values = { mainEntityGroups: [{ name: 'Group A' }] };

      await buildMainStixEntities(context, user, schema, values, 'Grouping');

      const entityPassedToComplete = vi.mocked(completeEntity).mock.calls[0][1];
      expect(entityPassedToComplete.context).toBe('form');
    });

    it('should throw when observable syntax is invalid', async () => {
      vi.mocked(isStixCyberObservable).mockReturnValue(true);
      vi.mocked(checkObservableSyntax).mockReturnValue('Invalid syntax' as any);
      vi.mocked(completeEntity).mockImplementationOnce((_type: string, entity: any) => ({
        ...entity,
        value: 'bad',
        standard_id: 'domain-name--completed-id',
        internal_id: 'test-internal-id',
        id: 'test-internal-id',
      }));

      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'multiple',
        fields: [makeField()],
      });
      const values = { mainEntityGroups: [{ name: 'bad' }] };

      await expect(buildMainStixEntities(context, user, schema, values, 'Domain-Name'))
        .rejects.toThrow('Main entity observable is not correctly formatted');
    });

    it('should not throw when observable syntax is valid', async () => {
      vi.mocked(isStixCyberObservable).mockReturnValue(true);
      vi.mocked(checkObservableSyntax).mockReturnValue(true);
      vi.mocked(completeEntity).mockImplementationOnce((_type: string, entity: any) => ({
        ...entity,
        value: 'evil.com',
        standard_id: 'domain-name--completed-id',
        internal_id: 'test-internal-id',
        id: 'test-internal-id',
      }));

      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'multiple',
        fields: [makeField()],
      });
      const values = { mainEntityGroups: [{ name: 'evil.com' }] };

      await expect(buildMainStixEntities(context, user, schema, values, 'Domain-Name'))
        .resolves.not.toThrow();
    });
  });

  describe('fieldMode: parsed', () => {
    it('should build one entity per parsed value', async () => {
      vi.mocked(refangValues).mockReturnValue(['evil.com', 'bad.org']);

      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'parsed',
        mainEntityParseFieldMapping: 'value',
        fields: [],
      });
      const values = { mainEntityParsed: ['evil.com', 'bad.org'] };

      const { mainStixEntities } = await buildMainStixEntities(context, user, schema, values, 'Domain-Name');

      expect(mainStixEntities).toHaveLength(2);
    });

    it('should apply autoConvertToStixPattern when configured', async () => {
      vi.mocked(refangValues).mockReturnValue(['evil.com']);
      vi.mocked(completeEntity).mockImplementationOnce((_type: string, entity: any) => ({
        ...entity,
        standard_id: 'indicator--id',
        id: 'test-id',
      }));

      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'parsed',
        mainEntityParseFieldMapping: 'pattern',
        mainEntityAutoConvertToStixPattern: true,
        fields: [],
      });
      const values = { mainEntityParsed: ['evil.com'] };

      const { mainStixEntities } = await buildMainStixEntities(context, user, schema, values, 'Indicator');

      expect(mainStixEntities[0].pattern).toBe("[domain-name:value = 'evil.com']");
      expect(mainStixEntities[0].pattern_type).toBe('stix');
      expect(mainStixEntities[0].x_opencti_main_observable_type).toBe('Domain-Name');
    });

    it('should map the parsed value to the configured field when no autoConvert', async () => {
      vi.mocked(refangValues).mockReturnValue(['evil.com']);
      vi.mocked(completeEntity).mockImplementationOnce((_type: string, entity: any) => ({
        ...entity,
        standard_id: 'domain-name--id',
        id: 'test-id',
      }));

      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'parsed',
        mainEntityParseFieldMapping: 'value',
        mainEntityAutoConvertToStixPattern: false,
        fields: [],
      });
      const values = { mainEntityParsed: ['evil.com'] };

      const { mainStixEntities } = await buildMainStixEntities(context, user, schema, values, 'Domain-Name');

      expect(mainStixEntities[0].value).toBe('evil.com');
    });

    it('should merge mainEntityFields when provided', async () => {
      vi.mocked(refangValues).mockReturnValue(['evil.com']);

      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'parsed',
        mainEntityParseFieldMapping: 'value',
        fields: [makeField({ attributeMapping: { entity: 'main_entity', attributeName: 'name' } })],
      });
      const values = {
        mainEntityParsed: ['evil.com'],
        mainEntityFields: { name: 'My Observable' },
      };

      const { mainStixEntities } = await buildMainStixEntities(context, user, schema, values, 'Domain-Name');

      expect(mainStixEntities).toHaveLength(1);
    });

    it('should skip empty mainEntityFields values', async () => {
      vi.mocked(refangValues).mockReturnValue(['evil.com']);

      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'parsed',
        mainEntityParseFieldMapping: 'value',
        fields: [makeField({ attributeMapping: { entity: 'main_entity', attributeName: 'name' } })],
      });
      const values = {
        mainEntityParsed: ['evil.com'],
        mainEntityFields: { name: '' },
      };

      await buildMainStixEntities(context, user, schema, values, 'Domain-Name');

      const entityPassedToComplete = vi.mocked(completeEntity).mock.calls[0][1];
      expect(entityPassedToComplete.name).toBeUndefined();
    });

    it('should ask the import to create the indicator of each observable when autoCreateIndicatorFromObservable is on', async () => {
      vi.mocked(refangValues).mockReturnValue(['1.1.1.1', '2.2.2.2']);
      vi.mocked(isStixCyberObservable).mockReturnValue(true);

      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'parsed',
        mainEntityParseFieldMapping: 'value',
        autoCreateIndicatorFromObservable: true,
        fields: [],
      });
      const values = { mainEntityParsed: ['1.1.1.1', '2.2.2.2'] };

      const { mainStixEntities } = await buildMainStixEntities(context, user, schema, values, 'IPv4-Addr');

      expect(mainStixEntities).toHaveLength(2);
      expect(mainStixEntities.every((stixEntity) => stixEntity.x_opencti_create_indicator === true)).toBe(true);
      expect(mainStixEntities.some((stixEntity) => 'x_opencti_create_observables' in stixEntity)).toBe(false);
    });

    it('should not ask for indicators when autoCreateIndicatorFromObservable is off', async () => {
      vi.mocked(refangValues).mockReturnValue(['1.1.1.1']);
      vi.mocked(isStixCyberObservable).mockReturnValue(true);

      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'parsed',
        mainEntityParseFieldMapping: 'value',
        autoCreateIndicatorFromObservable: false,
        fields: [],
      });
      const values = { mainEntityParsed: ['1.1.1.1'] };

      const { mainStixEntities } = await buildMainStixEntities(context, user, schema, values, 'IPv4-Addr');

      expect('x_opencti_create_indicator' in mainStixEntities[0]).toBe(false);
    });

    it('should ask the import to create the observables of each indicator when autoCreateObservableFromIndicator is on', async () => {
      vi.mocked(refangValues).mockReturnValue(['evil.com']);
      vi.mocked(isStixCyberObservable).mockReturnValue(false);

      const schema = makeSchema({
        mainEntityMultiple: true,
        mainEntityFieldMode: 'parsed',
        mainEntityParseFieldMapping: 'pattern',
        mainEntityAutoConvertToStixPattern: true,
        autoCreateObservableFromIndicator: true,
        autoCreateIndicatorFromObservable: true,
        fields: [],
      });
      const values = { mainEntityParsed: ['evil.com'] };

      const { mainStixEntities } = await buildMainStixEntities(context, user, schema, values, 'Indicator');

      expect(mainStixEntities[0].x_opencti_create_observables).toBe(true);
      expect('x_opencti_create_indicator' in mainStixEntities[0]).toBe(false);
    });
  });

  describe('simple entity (no lookup, no multiple)', () => {
    it('should build a single entity from flat values', async () => {
      const schema = makeSchema({ fields: [makeField()] });
      const values = { name: 'Emotet' };

      const { mainStixEntities, mainEntityStixId } = await buildMainStixEntities(context, user, schema, values, 'Malware');

      expect(mainStixEntities).toHaveLength(1);
      expect(mainEntityStixId).toBeDefined();
    });

    it('should only map fields belonging to main_entity', async () => {
      const schema = makeSchema({
        fields: [
          makeField({ name: 'name', attributeMapping: { entity: 'main_entity', attributeName: 'name' } }),
          makeField({ id: 'f2', name: 'description', attributeMapping: { entity: 'other_entity', attributeName: 'description' } }),
        ],
      });
      const values = { name: 'Emotet', description: 'should be ignored' };

      await buildMainStixEntities(context, user, schema, values, 'Malware');

      const entityPassedToComplete = vi.mocked(completeEntity).mock.calls[0][1];
      expect(entityPassedToComplete.name).toBe('Emotet');
      expect(entityPassedToComplete.description).toBeUndefined();
    });

    it('should throw when observable syntax is invalid', async () => {
      vi.mocked(isStixCyberObservable).mockReturnValue(true);
      vi.mocked(checkObservableSyntax).mockReturnValue('Invalid syntax' as any);
      vi.mocked(completeEntity).mockImplementationOnce((_type: string, entity: any) => ({
        ...entity,
        value: 'bad-observable',
        standard_id: 'domain-name--completed-id',
        internal_id: 'test-internal-id',
        id: 'test-internal-id',
      }));

      const schema = makeSchema({ fields: [makeField()] });
      const values = { name: 'bad-observable' };

      await expect(buildMainStixEntities(context, user, schema, values, 'Domain-Name'))
        .rejects.toThrow('Main entity observable is not correctly formatted');
    });
  });
});

describe('buildMainStixEntities entity-source adapters', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(isStixCyberObservable).mockReturnValue(false);
  });

  it('routes to the lookup adapter when schema.mainEntityLookup is set and values.mainEntityLookup is present', async () => {
    vi.mocked(loadFormEntity).mockResolvedValue({ standard_id: 'report--entity-1' } as any);

    const schema = makeSchema({ mainEntityLookup: true });
    const values = { mainEntityLookup: 'entity-1' };

    const result = await buildMainStixEntities(context, user, schema, values, 'Report', false);

    expect(result.mainStixEntities).toHaveLength(1);
    expect(result.mainEntityStixId).toBe('report--entity-1');
  });

  it('routes to the default adapter when mainEntityLookup is not set and mainEntityMultiple is false', async () => {
    const schema = makeSchema({
      mainEntityMultiple: false,
      fields: [makeField()],
    });
    const values = { name: 'Report A' };

    const result = await buildMainStixEntities(context, user, schema, values, 'Report', false);

    expect(result.mainStixEntities).toHaveLength(1);
    expect(result.mainEntityStixId).toBeDefined();
  });
});

// ─── buildAdditionalEntities ──────────────────────────────────────────────────

describe('buildAdditionalEntities', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    vi.mocked(isStixCyberObservable).mockReturnValue(false);
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(false);
    vi.mocked(completeEntity).mockImplementation((_type: string, entity: any) => ({
      ...entity,
      standard_id: `${_type.toLowerCase()}--completed-id`,
      internal_id: 'test-internal-id',
      id: 'test-internal-id',
    }));
  });

  it('should return empty map when no additionalEntities in schema', async () => {
    const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, makeSchema(), {}, makeBundle(), { canUpdateKnowledge: true });
    expect(result).toEqual({});
  });

  describe('lookup', () => {
    // An existing entity is only referenced by its id: sent as an object, it would be re-created from an entity loaded without its refs
    it('should load entity by id and map its id without pushing it to the bundle', async () => {
      vi.mocked(loadFormEntity).mockResolvedValue({ standard_id: 'identity--abc' } as any);

      const schema = makeSchema({
        additionalEntities: [{ id: 'victim', lookup: true, entityType: 'Identity' }],
      });
      const bundle = makeBundle();
      const values = { additional_victim_lookup: 'identity-id-1' };

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects).toHaveLength(0);
      expect(result.victim).toEqual(['identity--abc']);
    });

    // A task, note or opinion references its entity itself: kept to add the main entities to its refs
    it('should keep an existing task, note or opinion to attach, out of the bundle', async () => {
      vi.mocked(loadFormEntity)
        .mockResolvedValueOnce({ standard_id: 'task--abc', entity_type: 'Task' } as any)
        .mockResolvedValueOnce({ standard_id: 'malware--abc', entity_type: 'Malware' } as any);
      const schema = makeSchema({
        additionalEntities: [{ id: 't', lookup: true, entityType: 'Task' }, { id: 'm', lookup: true, entityType: 'Malware' }],
      });
      const bundle = makeBundle();

      const { additionalEntitiesMap: result, existingToAttach } = await buildAdditionalEntities(context, user, schema, { additional_t_lookup: 'id-1', additional_m_lookup: 'id-2' }, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects).toHaveLength(0);
      expect(existingToAttach.map((o) => o.id)).toEqual(['task--abc']);
      expect(result).toEqual({ t: ['task--abc'], m: ['malware--abc'] });
    });

    // The import would use it as it is (isCreateOnlyFormImport) and the submission would report a success with nothing attached
    it('should refuse to attach an existing task, note or opinion for an applicant who cannot update knowledge', async () => {
      vi.mocked(loadFormEntity).mockResolvedValueOnce({ standard_id: 'task--abc', entity_type: 'Task' } as any);
      const schema = makeSchema({ additionalEntities: [{ id: 't', lookup: true, entityType: 'Task' }] });

      await expect(buildAdditionalEntities(context, user, schema, { additional_t_lookup: 'id-1' }, makeBundle(), { canUpdateKnowledge: false }))
        .rejects.toThrow('You are not allowed to attach an existing task, note or opinion');
    });

    it('should still reference any other existing entity for an applicant who cannot update knowledge', async () => {
      vi.mocked(loadFormEntity).mockResolvedValueOnce({ standard_id: 'malware--abc', entity_type: 'Malware' } as any);
      const schema = makeSchema({ additionalEntities: [{ id: 'm', lookup: true, entityType: 'Malware' }] });

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, { additional_m_lookup: 'id-2' }, makeBundle(), { canUpdateKnowledge: false });

      expect(result).toEqual({ m: ['malware--abc'] });
    });

    // The upsert adds no ref above the applicant's confidence, unless the entity has none yet (generateRefsInputsForUpsert)
    describe('applicant confidence below the existing note', () => {
      const lowConfidenceUser = { ...user, effective_confidence_level: { max_confidence: 20, overrides: [] } } as any;
      const schema = makeSchema({ additionalEntities: [{ id: 'n', lookup: true, entityType: 'Note' }] });

      it('should refuse to attach it when it already has refs', async () => {
        vi.mocked(loadFormEntity).mockResolvedValueOnce({ standard_id: 'note--abc', entity_type: 'Note', confidence: 80, object: ['malware-internal-id'] } as any);

        await expect(buildAdditionalEntities(context, lowConfidenceUser, schema, { additional_n_lookup: 'id-1' }, makeBundle(), { canUpdateKnowledge: true }))
          .rejects.toThrow('User effective max confidence level is insufficient to update this element');
      });

      it('should attach it when it has no refs yet', async () => {
        vi.mocked(loadFormEntity).mockResolvedValueOnce({ standard_id: 'note--abc', entity_type: 'Note', confidence: 80 } as any);

        const { existingToAttach } = await buildAdditionalEntities(context, lowConfidenceUser, schema, { additional_n_lookup: 'id-1' }, makeBundle(), { canUpdateKnowledge: true });

        expect(existingToAttach.map((o) => o.id)).toEqual(['note--abc']);
      });
    });

    it('should handle an array of lookup ids', async () => {
      vi.mocked(loadFormEntity)
        .mockResolvedValueOnce({ standard_id: 'identity--abc' } as any)
        .mockResolvedValueOnce({ standard_id: 'identity--def' } as any);

      const schema = makeSchema({
        additionalEntities: [{ id: 'victim', lookup: true, entityType: 'Identity' }],
      });
      const bundle = makeBundle();
      const values = { additional_victim_lookup: ['id-1', 'id-2'] };

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects).toHaveLength(0);
      expect(result.victim).toEqual(['identity--abc', 'identity--def']);
    });

    it('should skip when lookup value is empty', async () => {
      const schema = makeSchema({
        additionalEntities: [{ id: 'victim', lookup: true, entityType: 'Identity' }],
      });
      const bundle = makeBundle();

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, {}, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects).toHaveLength(0);
      expect(result.victim).toBeUndefined();
    });

    it('should materialise a pending (deferred) creation and add it to the bundle and map', async () => {
      const schema = makeSchema({
        additionalEntities: [{ id: 'threat', lookup: true, entityType: 'Malware' }],
      });
      const bundle = makeBundle();
      const values = {
        additional_threat_lookup_pending: [
          { entityType: 'Malware', input: { name: 'EvilBot', is_family: true, objectMarking: ['marking-1'] } },
        ],
      };

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

      expect(loadFormEntity).not.toHaveBeenCalled();
      expect(bundle.objects).toHaveLength(1);
      expect(result.threat).toHaveLength(1);
      const entityPassedToComplete = vi.mocked(completeEntity).mock.calls[0][1] as any;
      expect(entityPassedToComplete.entity_type).toBe('Malware');
      expect(entityPassedToComplete.name).toBe('EvilBot');
      expect(entityPassedToComplete.is_family).toBe(true);
      // reference fields are dropped from the pending payload
      expect(entityPassedToComplete.objectMarking).toBeUndefined();
    });

    it('should combine existing lookup entities with pending creations in the same field', async () => {
      vi.mocked(loadFormEntity).mockResolvedValue({ standard_id: 'malware--existing' } as any);

      const schema = makeSchema({
        additionalEntities: [{ id: 'threat', lookup: true, entityType: 'Malware' }],
      });
      const bundle = makeBundle();
      const values = {
        additional_threat_lookup: 'malware-id-1',
        additional_threat_lookup_pending: [
          { entityType: 'Malware', input: { name: 'NewBot' } },
        ],
      };

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

      expect(loadFormEntity).toHaveBeenCalledTimes(1);
      // Only the pending creation is sent, the existing entity is referenced
      expect(bundle.objects).toHaveLength(1);
      expect(result.threat).toEqual(['malware--existing', bundle.objects[0].id]);
    });
  });

  describe('multiple / fieldMode: multiple', () => {
    it('should build one entity per group and push to bundle', async () => {
      const schema = makeSchema({
        fields: [makeField({ attributeMapping: { entity: 'victim', attributeName: 'name' } })],
        additionalEntities: [{ id: 'victim', lookup: false, multiple: true, fieldMode: 'multiple', entityType: 'Identity' }],
      });
      const bundle = makeBundle();
      const values = { additional_victim_groups: [{ name: 'Victim A' }, { name: 'Victim B' }] };

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects).toHaveLength(2);
      expect(result.victim).toHaveLength(2);
    });

    it('should skip when groups value is empty', async () => {
      const schema = makeSchema({
        fields: [],
        additionalEntities: [{ id: 'victim', lookup: false, multiple: true, fieldMode: 'multiple', entityType: 'Identity' }],
      });
      const bundle = makeBundle();

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, {}, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects).toHaveLength(0);
      expect(result.victim).toBeUndefined();
    });

    it('should set is_family=true for Malware additional entities', async () => {
      const schema = makeSchema({
        fields: [makeField({ attributeMapping: { entity: 'mal', attributeName: 'name' } })],
        additionalEntities: [{ id: 'mal', lookup: false, multiple: true, fieldMode: 'multiple', entityType: 'Malware' }],
      });
      const bundle = makeBundle();
      const values = { additional_mal_groups: [{ name: 'Emotet' }] };

      await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

      const entityPassedToComplete = vi.mocked(completeEntity).mock.calls[0][1];
      expect(entityPassedToComplete.is_family).toBe(true);
    });

    it('should set context="form" for Grouping additional entities', async () => {
      const schema = makeSchema({
        fields: [makeField({ attributeMapping: { entity: 'grp', attributeName: 'name' } })],
        additionalEntities: [{ id: 'grp', lookup: false, multiple: true, fieldMode: 'multiple', entityType: 'Grouping' }],
      });
      const bundle = makeBundle();
      const values = { additional_grp_groups: [{ name: 'Group A' }] };

      await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

      const entityPassedToComplete = vi.mocked(completeEntity).mock.calls[0][1];
      expect(entityPassedToComplete.context).toBe('form');
    });

    it('should throw when observable syntax is invalid', async () => {
      vi.mocked(isStixCyberObservable).mockReturnValue(true);
      vi.mocked(checkObservableSyntax).mockReturnValue('Invalid' as any);
      vi.mocked(completeEntity).mockImplementationOnce((_type: string, entity: any) => ({
        ...entity,
        value: 'bad',
        standard_id: 'domain-name--completed-id',
        internal_id: 'test-internal-id',
        id: 'test-internal-id',
      }));

      const schema = makeSchema({
        fields: [makeField({ attributeMapping: { entity: 'obs', attributeName: 'value' } })],
        additionalEntities: [{ id: 'obs', lookup: false, multiple: true, fieldMode: 'multiple', entityType: 'Domain-Name', label: 'Observable' }],
      });
      const bundle = makeBundle();
      const values = { additional_obs_groups: [{ value: 'bad' }] };

      await expect(buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true }))
        .rejects.toThrow('Observable Observable is not correctly formatted');
    });
  });

  describe('multiple / fieldMode: parsed', () => {
    it('should build one entity per parsed value', async () => {
      vi.mocked(refangValues).mockReturnValue(['evil.com', 'bad.org']);

      const schema = makeSchema({
        fields: [],
        additionalEntities: [{
          id: 'observable',
          lookup: false,
          multiple: true,
          fieldMode: 'parsed',
          parseFieldMapping: 'value',
          entityType: 'Domain-Name',
        }],
      });
      const bundle = makeBundle();
      const values = { additional_observable_parsed: ['evil.com', 'bad.org'] };

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects).toHaveLength(2);
      expect(result.observable).toHaveLength(2);
    });

    it('should skip when parsed value is empty', async () => {
      const schema = makeSchema({
        fields: [],
        additionalEntities: [{
          id: 'observable',
          lookup: false,
          multiple: true,
          fieldMode: 'parsed',
          parseFieldMapping: 'value',
          entityType: 'Domain-Name',
        }],
      });
      const bundle = makeBundle();

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, {}, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects).toHaveLength(0);
      expect(result.observable).toBeUndefined();
    });

    it('should apply autoConvertToStixPattern when configured', async () => {
      vi.mocked(completeEntity).mockImplementationOnce((_type: string, entity: any) => {
        return {
          ...entity,
          standard_id: 'indicator--id',
          id: 'test-id',
        };
      });
      vi.mocked(convertStoreToStix_2_1).mockImplementationOnce((entity: any) => {
        return entity;
      });

      const schema = makeSchema({
        fields: [],
        additionalEntities: [{
          id: 'indicator',
          lookup: false,
          multiple: true,
          fieldMode: 'parsed',
          parseFieldMapping: 'pattern',
          autoConvertToStixPattern: true,
          entityType: 'Indicator',
        }],
      });
      const bundle = makeBundle();
      const values = { additional_indicator_parsed: ['evil.com'] };

      await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects[0].pattern).toBe("[domain-name:value = 'evil.com']");
      expect(bundle.objects[0].pattern_type).toBe('stix');
    });

    it('should merge additional fields when provided', async () => {
      vi.mocked(refangValues).mockReturnValue(['evil.com']);

      const schema = makeSchema({
        fields: [makeField({ attributeMapping: { entity: 'observable', attributeName: 'name' } })],
        additionalEntities: [{
          id: 'observable',
          lookup: false,
          multiple: true,
          fieldMode: 'parsed',
          parseFieldMapping: 'value',
          entityType: 'Domain-Name',
        }],
      });
      const bundle = makeBundle();
      const values = {
        additional_observable_parsed: ['evil.com'],
        additional_observable_fields: { name: 'My Observable' },
      };

      await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects).toHaveLength(1);
    });
  });

  describe('single entity', () => {
    it('should skip when entityData is absent', async () => {
      const schema = makeSchema({
        fields: [makeField({ attributeMapping: { entity: 'victim', attributeName: 'name' } })],
        additionalEntities: [{ id: 'victim', lookup: false, multiple: false, required: false, entityType: 'Identity' }],
      });
      const bundle = makeBundle();

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, {}, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects).toHaveLength(0);
      expect(result.victim).toBeUndefined();
    });

    it('should skip when no field is filled and entity is not required', async () => {
      const schema = makeSchema({
        fields: [makeField({ attributeMapping: { entity: 'victim', attributeName: 'name' } })],
        additionalEntities: [{ id: 'victim', lookup: false, multiple: false, required: false, entityType: 'Identity' }],
      });
      const bundle = makeBundle();
      const values = { additional_victim: { name: '' } };

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects).toHaveLength(0);
      expect(result.victim).toBeUndefined();
    });

    it('should build entity when required even if fields are empty', async () => {
      const schema = makeSchema({
        fields: [makeField({ attributeMapping: { entity: 'victim', attributeName: 'name' } })],
        additionalEntities: [{ id: 'victim', lookup: false, multiple: false, required: true, entityType: 'Identity' }],
      });
      const bundle = makeBundle();
      const values = { additional_victim: {} };

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects).toHaveLength(1);
      expect(result.victim).toHaveLength(1);
    });

    it('should build entity when at least one field is filled', async () => {
      const schema = makeSchema({
        fields: [makeField({ attributeMapping: { entity: 'victim', attributeName: 'name' } })],
        additionalEntities: [{ id: 'victim', lookup: false, multiple: false, required: false, entityType: 'Identity' }],
      });
      const bundle = makeBundle();
      const values = { additional_victim: { name: 'Victim Corp' } };

      const { additionalEntitiesMap: result } = await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

      expect(bundle.objects).toHaveLength(1);
      expect(result.victim).toHaveLength(1);
    });
  });

  it('should skip field values that are empty string, null or undefined', async () => {
    const schema = makeSchema({
      fields: [
        makeField({ id: 'f1', name: 'name', attributeMapping: { entity: 'victim', attributeName: 'name' } }),
        makeField({ id: 'f2', name: 'description', attributeMapping: { entity: 'victim', attributeName: 'description' } }),
      ],
      additionalEntities: [{ id: 'victim', lookup: false, multiple: false, required: true, entityType: 'Identity' }],
    });
    const bundle = makeBundle();
    const values = { additional_victim: { name: '', description: null } };

    await buildAdditionalEntities(context, user, schema, values, bundle, { canUpdateKnowledge: true });

    const entityPassedToComplete = vi.mocked(completeEntity).mock.calls[0][1];
    expect(entityPassedToComplete.name).toBeUndefined();
    expect(entityPassedToComplete.description).toBeUndefined();
  });
});

// ─── buildRelationships ───────────────────────────────────────────────────────

describe('buildRelationships', () => {
  beforeEach(() => vi.clearAllMocks());

  it('should return early when no relationships in schema', async () => {
    const bundle = makeBundle();
    await buildRelationships(context, user, makeSchema(), {}, [], {}, bundle);
    expect(bundle.objects).toHaveLength(0);
  });

  it('should return early when relationships array is empty', async () => {
    const schema = makeSchema({ relationships: [] });
    const bundle = makeBundle();
    await buildRelationships(context, user, schema, { relationships: [] }, [], {}, bundle);
    expect(bundle.objects).toHaveLength(0);
  });

  it('should return early when values.relationships is absent', async () => {
    const schema = makeSchema({
      relationships: [{ id: 'r1', fromEntity: 'main_entity', toEntity: 'victim', relationshipType: 'targets' }],
    });
    const bundle = makeBundle();

    await buildRelationships(context, user, schema, {}, [{ id: 'main--id' }], { victim: ['identity--id'] }, bundle);

    expect(bundle.objects).toHaveLength(0);
  });

  describe('main_entity → additional entity', () => {
    it('should build a relationship from main entity to additional entity', async () => {
      const schema = makeSchema({
        relationships: [{ id: 'r1', fromEntity: 'main_entity', toEntity: 'victim', relationshipType: 'targets' }],
      });
      const bundle = makeBundle();
      const mainStixEntities = [{ id: 'malware--main' }];
      const additionalEntitiesMap = { victim: ['identity--victim'] };
      const values = { relationships: [{ id: 'r1' }] };

      await buildRelationships(context, user, schema, values, mainStixEntities, additionalEntitiesMap, bundle);

      expect(bundle.objects).toHaveLength(1);
      expect(bundle.objects[0].relationship_type).toBe('targets');
      expect(bundle.objects[0].source_ref).toBe('malware--main');
      expect(bundle.objects[0].target_ref).toBe('identity--victim');
      expect(bundle.objects[0].id).toMatch(/^relationship--/);
      expect(bundle.objects[0].spec_version).toBe('2.1');
    });

    it('should build N×M relationships for multiple main and additional entities', async () => {
      const schema = makeSchema({
        relationships: [{ id: 'r1', fromEntity: 'main_entity', toEntity: 'victim', relationshipType: 'targets' }],
      });
      const bundle = makeBundle();
      const mainStixEntities = [{ id: 'malware--1' }, { id: 'malware--2' }];
      const additionalEntitiesMap = { victim: ['identity--1', 'identity--2'] };
      const values = { relationships: [{ id: 'r1' }] };

      await buildRelationships(context, user, schema, values, mainStixEntities, additionalEntitiesMap, bundle);

      expect(bundle.objects).toHaveLength(4);
    });

    it('should skip when additionalEntitiesMap has no matching entity', async () => {
      const schema = makeSchema({
        relationships: [{ id: 'r1', fromEntity: 'main_entity', toEntity: 'victim', relationshipType: 'targets' }],
      });
      const bundle = makeBundle();
      const values = { relationships: [{ id: 'r1' }] };

      await buildRelationships(context, user, schema, values, [{ id: 'malware--main' }], {}, bundle);

      expect(bundle.objects).toHaveLength(0);
    });
  });

  describe('additional entity → main_entity', () => {
    it('should build a relationship from additional entity to main entity', async () => {
      const schema = makeSchema({
        relationships: [{ id: 'r1', fromEntity: 'victim', toEntity: 'main_entity', relationshipType: 'attributed-to' }],
      });
      const bundle = makeBundle();
      const mainStixEntities = [{ id: 'malware--main' }];
      const additionalEntitiesMap = { victim: ['identity--victim'] };
      const values = { relationships: [{ id: 'r1' }] };

      await buildRelationships(context, user, schema, values, mainStixEntities, additionalEntitiesMap, bundle);

      expect(bundle.objects).toHaveLength(1);
      expect(bundle.objects[0].source_ref).toBe('identity--victim');
      expect(bundle.objects[0].target_ref).toBe('malware--main');
      expect(bundle.objects[0].relationship_type).toBe('attributed-to');
    });

    it('should skip when additionalEntitiesMap has no matching fromEntity', async () => {
      const schema = makeSchema({
        relationships: [{ id: 'r1', fromEntity: 'victim', toEntity: 'main_entity', relationshipType: 'attributed-to' }],
      });
      const bundle = makeBundle();
      const values = { relationships: [{ id: 'r1' }] };

      await buildRelationships(context, user, schema, values, [{ id: 'malware--main' }], {}, bundle);

      expect(bundle.objects).toHaveLength(0);
    });
  });

  describe('additional entity → additional entity', () => {
    it('should build a relationship between two additional entities', async () => {
      const schema = makeSchema({
        relationships: [{ id: 'r1', fromEntity: 'victim', toEntity: 'infra', relationshipType: 'uses' }],
      });
      const bundle = makeBundle();
      const additionalEntitiesMap = {
        victim: ['identity--victim'],
        infra: ['infrastructure--infra'],
      };
      const values = { relationships: [{ id: 'r1' }] };

      await buildRelationships(context, user, schema, values, [], additionalEntitiesMap, bundle);

      expect(bundle.objects).toHaveLength(1);
      expect(bundle.objects[0].source_ref).toBe('identity--victim');
      expect(bundle.objects[0].target_ref).toBe('infrastructure--infra');
    });

    it('should build N×M relationships between two additional entity lists', async () => {
      const schema = makeSchema({
        relationships: [{ id: 'r1', fromEntity: 'victim', toEntity: 'infra', relationshipType: 'uses' }],
      });
      const bundle = makeBundle();
      const additionalEntitiesMap = {
        victim: ['identity--1', 'identity--2'],
        infra: ['infra--1', 'infra--2', 'infra--3'],
      };
      const values = { relationships: [{ id: 'r1' }] };

      await buildRelationships(context, user, schema, values, [], additionalEntitiesMap, bundle);

      expect(bundle.objects).toHaveLength(6);
    });
  });

  describe('relationship metadata', () => {
    it('should generate unique ids for each relationship', async () => {
      const schema = makeSchema({
        relationships: [{ id: 'r1', fromEntity: 'main_entity', toEntity: 'victim', relationshipType: 'targets' }],
      });
      const bundle = makeBundle();
      const mainStixEntities = [{ id: 'malware--1' }, { id: 'malware--2' }];
      const additionalEntitiesMap = { victim: ['identity--1'] };
      const values = { relationships: [{ id: 'r1' }] };

      await buildRelationships(context, user, schema, values, mainStixEntities, additionalEntitiesMap, bundle);

      const ids = bundle.objects.map((o: any) => o.id);
      expect(new Set(ids).size).toBe(ids.length);
    });

    it('should set created and modified as valid ISO dates', async () => {
      const schema = makeSchema({
        relationships: [{ id: 'r1', fromEntity: 'main_entity', toEntity: 'victim', relationshipType: 'targets' }],
      });
      const bundle = makeBundle();
      const values = { relationships: [{ id: 'r1' }] };

      await buildRelationships(context, user, schema, values, [{ id: 'malware--1' }], { victim: ['identity--1'] }, bundle);

      const rel = bundle.objects[0];
      expect(() => new Date(rel.created).toISOString()).not.toThrow();
      expect(() => new Date(rel.modified).toISOString()).not.toThrow();
    });

    it('should build multiple relationship types in a single call', async () => {
      const schema = makeSchema({
        relationships: [
          { id: 'r1', fromEntity: 'main_entity', toEntity: 'victim', relationshipType: 'targets' },
          { id: 'r2', fromEntity: 'main_entity', toEntity: 'infra', relationshipType: 'uses' },
        ],
      });
      const bundle = makeBundle();
      const mainStixEntities = [{ id: 'malware--main' }];
      const additionalEntitiesMap = {
        victim: ['identity--victim'],
        infra: ['infrastructure--infra'],
      };
      const values = { relationships: [{ id: 'r1' }, { id: 'r2' }] };

      await buildRelationships(context, user, schema, values, mainStixEntities, additionalEntitiesMap, bundle);

      expect(bundle.objects).toHaveLength(2);
      expect(bundle.objects.map((o: any) => o.relationship_type)).toContain('targets');
      expect(bundle.objects.map((o: any) => o.relationship_type)).toContain('uses');
    });
  });
});

// ─── wrapInContainerOrPush ────────────────────────────────────────────────────

describe('wrapInContainerOrPush', () => {
  beforeEach(() => vi.clearAllMocks());

  it('should push entities directly when includeInContainer is false', () => {
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);

    const bundle = makeBundle();
    const mainStixEntities = [{ id: 'report--1' }, { id: 'report--2' }];

    wrapInContainerOrPush('Report', mainStixEntities, bundle, false);

    expect(bundle.objects).toHaveLength(2);
    expect((bundle.objects[0]).object_refs).toBeUndefined();
  });

  it('should push entities directly when entityType is not a container', () => {
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(false);

    const bundle = makeBundle();
    const mainStixEntities = [{ id: 'malware--1' }];

    wrapInContainerOrPush('Malware', mainStixEntities, bundle, true);

    expect(bundle.objects).toHaveLength(1);
    expect((bundle.objects[0]).object_refs).toBeUndefined();
  });

  it('should wrap entity as container with object_refs pointing to existing bundle objects', () => {
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);

    const bundle = { objects: [{ id: 'malware--existing' }] as unknown as StixObject[] };
    const mainStixEntities = [{ id: 'report--1' }];

    wrapInContainerOrPush('Report', mainStixEntities, bundle, true);

    expect(bundle.objects).toHaveLength(2);
    const container = bundle.objects[1];
    expect(container.id).toBe('report--1');
    expect(container.object_refs).toContain('malware--existing');
  });

  it('should set object_refs to all existing bundle objects at time of wrapping', () => {
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);

    const bundle = { objects: [{ id: 'obj-1' }, { id: 'obj-2' }, { id: 'obj-3' }] as unknown as StixObject[] };
    const mainStixEntities = [{ id: 'report--1' }];

    wrapInContainerOrPush('Report', mainStixEntities, bundle, true);

    const container = bundle.objects[3];
    expect(container.object_refs).toEqual(['obj-1', 'obj-2', 'obj-3']);
  });

  it('should handle multiple main entities as containers, each with the same object_refs', () => {
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);

    const bundle = { objects: [{ id: 'malware--1' }] as unknown as StixObject[] };
    const mainStixEntities = [{ id: 'report--1' }, { id: 'report--2' }];

    wrapInContainerOrPush('Report', mainStixEntities, bundle, true);

    expect(bundle.objects).toHaveLength(3);
    expect((bundle.objects[1]).object_refs).toContain('malware--1');
    expect((bundle.objects[2]).object_refs).toContain('malware--1');
  });

  it('should handle empty bundle objects when wrapping as container', () => {
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);

    const bundle = makeBundle();
    const mainStixEntities = [{ id: 'report--1' }];

    wrapInContainerOrPush('Report', mainStixEntities, bundle, true);

    const container = bundle.objects[0];
    expect(container.object_refs).toEqual([]);
  });

  it('should not push an existing main entity that is not a container', () => {
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(false);

    const bundle = { objects: [{ id: 'relationship--1' }] as unknown as StixObject[] };
    const mainStixEntities = [{ id: 'observed-data--existing' }, { id: 'observed-data--new' }];

    wrapInContainerOrPush('Observed-Data', mainStixEntities, bundle, false, { isExistingMain: [true, false] });

    expect(bundle.objects.map((o) => o.id)).toEqual(['relationship--1', 'observed-data--new']);
  });

  it('should push a main entity created in the form with the same id as an existing one picked in the lookup', () => {
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(false);

    const bundle = makeBundle();
    const mainStixEntities = [{ id: 'malware--emotet' }, { id: 'malware--emotet', description: 'typed in the form' }];

    wrapInContainerOrPush('Malware', mainStixEntities, bundle, false, { isExistingMain: [true, false] });

    expect(bundle.objects).toEqual([{ id: 'malware--emotet', description: 'typed in the form' }]);
  });

  it('should not push an existing container when there is nothing to add into it', () => {
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);

    const bundle = makeBundle();

    wrapInContainerOrPush('Report', [{ id: 'report--existing' }], bundle, true, { isExistingMain: [true] });

    expect(bundle.objects).toHaveLength(0);
  });

  it('should push an existing container to add the submitted and existing additional entities into it', () => {
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);

    const bundle = { objects: [{ id: 'malware--new' }] as unknown as StixObject[] };

    wrapInContainerOrPush('Report', [{ id: 'report--existing' }], bundle, true, { additionalEntitiesMap: { threat: ['malware--new', 'malware--existing'] }, isExistingMain: [true] });

    expect(bundle.objects.map((o) => o.id)).toEqual(['malware--new', 'report--existing']);
    expect(bundle.objects[1].object_refs).toEqual(['malware--new', 'malware--existing']);
  });

  it('should reference the existing additional entities in a new container, without duplicates', () => {
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);

    const bundle = { objects: [{ id: 'malware--new' }] as unknown as StixObject[] };

    wrapInContainerOrPush('Report', [{ id: 'report--new' }], bundle, true, { additionalEntitiesMap: { threat: ['malware--new', 'malware--existing'], obs: ['observed-data--existing'] } });

    expect(bundle.objects[1].object_refs).toEqual(['malware--new', 'malware--existing', 'observed-data--existing']);
  });

  it('should handle empty mainStixEntities without throwing', () => {
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);

    const bundle = makeBundle();

    expect(() => wrapInContainerOrPush('Report', [], bundle, true)).not.toThrow();
    expect(bundle.objects).toHaveLength(0);
  });

  describe('entities attached through their own object_refs (Task, Note, Opinion)', () => {
    it('should attach the created tasks, notes and opinions to every main entity, whatever its type', () => {
      vi.mocked(isStixDomainObjectContainer).mockReturnValue(false);
      const bundle = { objects: [{ id: 'task--1', type: 'task' }, { id: 'note--1', type: 'note' }, { id: 'opinion--1', type: 'opinion' }, { id: 'malware--1', type: 'malware' }] as unknown as StixObject[] };

      wrapInContainerOrPush('Incident', [{ id: 'incident--1' }, { id: 'incident--2' }], bundle, false, { additionalEntitiesMap: { t: ['task--1'], n: ['note--1'], o: ['opinion--1'], m: ['malware--1'] } });

      expect(bundle.objects.slice(0, 3).map((o) => o.object_refs)).toEqual([['incident--1', 'incident--2'], ['incident--1', 'incident--2'], ['incident--1', 'incident--2']]);
      expect(bundle.objects[3].object_refs).toBeUndefined();
    });

    it('should keep the attached entities out of the container they reference', () => {
      vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);
      const bundle = { objects: [{ id: 'task--1', type: 'task' }, { id: 'malware--1', type: 'malware' }] as unknown as StixObject[] };

      wrapInContainerOrPush('Case-Incident', [{ id: 'case-incident--1' }], bundle, true, { additionalEntitiesMap: { t: ['task--1'], m: ['malware--1'] } });

      expect(bundle.objects[0].object_refs).toEqual(['case-incident--1']);
      expect(bundle.objects[2].object_refs).toEqual(['malware--1']);
    });

    it('should keep out of the container a relationship that reaches it only through an attached task', () => {
      vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);
      const relationship = { id: 'relationship--1', type: 'relationship', source_ref: 'task--1', target_ref: 'malware--1' };
      const bundle = { objects: [{ id: 'task--1', type: 'task' }, { id: 'malware--1', type: 'malware' }, relationship] as unknown as StixObject[] };

      wrapInContainerOrPush('Case-Incident', [{ id: 'case-incident--1' }], bundle, true, { additionalEntitiesMap: { t: ['task--1'], m: ['malware--1'] } });

      expect(bundle.objects[3].object_refs).toEqual(['malware--1']);
    });

    it('should attach to an existing main entity picked in the lookup', () => {
      vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);
      const bundle = { objects: [{ id: 'task--1', type: 'task' }] as unknown as StixObject[] };

      wrapInContainerOrPush('Case-Incident', [{ id: 'case-incident--existing' }], bundle, false, { additionalEntitiesMap: { t: ['task--1'] }, isExistingMain: [true] });

      expect(bundle.objects.map((o) => o.id)).toEqual(['task--1']);
      expect(bundle.objects[0].object_refs).toEqual(['case-incident--existing']);
    });

    // #19876: picked in a lookup, it went into the container's objects and never showed in the case's tasks
    it('should attach an existing task picked in a lookup to the main entities, out of the container', () => {
      vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);
      const bundle = makeBundle();
      const existingTask = { id: 'task--existing', type: 'task', object_refs: ['case-incident--old'] } as unknown as StixObject;

      wrapInContainerOrPush('Case-Incident', [{ id: 'case-incident--1' }], bundle, true, { additionalEntitiesMap: { t: ['task--existing'] }, existingToAttach: [existingTask] });

      expect(bundle.objects.map((o) => o.id)).toEqual(['task--existing', 'case-incident--1']);
      expect(bundle.objects[0].object_refs).toEqual(['case-incident--old', 'case-incident--1']);
      expect(bundle.objects[1].object_refs).toEqual([]);
    });

    it('should not send an existing task picked in a lookup when there is no main entity', () => {
      const bundle = makeBundle();

      wrapInContainerOrPush('Case-Incident', [], bundle, true, { additionalEntitiesMap: { t: ['task--existing'] }, existingToAttach: [{ id: 'task--existing', type: 'task' }] as unknown as StixObject[] });

      expect(bundle.objects).toHaveLength(0);
    });

    it('should not attach anything when there is no main entity', () => {
      const bundle = { objects: [{ id: 'task--1', type: 'task' }] as unknown as StixObject[] };

      wrapInContainerOrPush('Incident', [], bundle, false, { additionalEntitiesMap: { t: ['task--1'] } });

      expect(bundle.objects[0].object_refs).toBeUndefined();
    });

    it('should keep the notes and opinions out of the container they are about', () => {
      vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);
      const bundle = { objects: [{ id: 'note--1', type: 'note' }, { id: 'opinion--1', type: 'opinion' }, { id: 'malware--1', type: 'malware' }] as unknown as StixObject[] };

      wrapInContainerOrPush('Report', [{ id: 'report--1' }], bundle, true, { additionalEntitiesMap: { n: ['note--1'], o: ['opinion--1'], m: ['malware--1'] } });

      expect(bundle.objects.slice(0, 2).map((o) => o.object_refs)).toEqual([['report--1'], ['report--1']]);
      expect(bundle.objects[3].object_refs).toEqual(['malware--1']);
    });

    it('should attach a task to every main container, none of them holding it', () => {
      vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);
      const bundle = { objects: [{ id: 'task--1', type: 'task' }, { id: 'malware--1', type: 'malware' }] as unknown as StixObject[] };

      wrapInContainerOrPush('Case-Incident', [{ id: 'case-incident--1' }, { id: 'case-incident--2' }], bundle, true, { additionalEntitiesMap: { t: ['task--1'], m: ['malware--1'] } });

      expect(bundle.objects[0].object_refs).toEqual(['case-incident--1', 'case-incident--2']);
      const containers = bundle.objects.slice(2);
      expect(containers.map((o) => o.id)).toEqual(['case-incident--1', 'case-incident--2']);
      containers.forEach((container) => expect(container.object_refs).not.toContain('task--1'));
    });

    // Pushed one by one, the first container held the relationships of the second one, and the second one held the first
    it('should give every main container the same objects, without the relationships to any of them nor the other containers', () => {
      vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);
      const bundle = { objects: [
        { id: 'malware--1', type: 'malware' },
        { id: 'relationship--1', type: 'relationship', source_ref: 'case-incident--1', target_ref: 'malware--1' },
        { id: 'relationship--2', type: 'relationship', source_ref: 'case-incident--2', target_ref: 'malware--1' },
      ] as unknown as StixObject[] };

      wrapInContainerOrPush('Case-Incident', [{ id: 'case-incident--1' }, { id: 'case-incident--2' }], bundle, true, { additionalEntitiesMap: { m: ['malware--1'] } });

      expect(bundle.objects.slice(3).map((o) => [o.id, o.object_refs])).toEqual([['case-incident--1', ['malware--1']], ['case-incident--2', ['malware--1']]]);
    });

    // The worker's splitter drops a ref that closes a cycle: the relationship lost an endpoint and was not imported
    describe('relationships to the container, through the worker splitter', () => {
      const split = (relationship: Record<string, string>) => {
        vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);
        const bundle = { id: 'bundle--1', objects: [{ id: 'task--1', type: 'task' }, { id: 'malware--1', type: 'malware' }, { type: 'relationship', ...relationship }] as unknown as StixObject[] };
        wrapInContainerOrPush('Case-Incident', [{ id: 'case-incident--1', type: 'case-incident' }], bundle, true, { additionalEntitiesMap: { t: ['task--1'], m: ['malware--1'] } });
        const { incompatibleItems, bundles } = new Stix2Splitter().splitBundleWithExpectations(structuredClone(bundle), false);
        return { incompatibleItems, imported: (bundles as any[]).flatMap((b) => b.objects) };
      };

      it('should import a relationship from the container while a task is attached to it', () => {
        const { incompatibleItems, imported } = split({ id: 'relationship--1', relationship_type: 'related-to', source_ref: 'case-incident--1', target_ref: 'malware--1' });

        expect(incompatibleItems).toEqual([]);
        expect(imported.find((o) => o.id === 'relationship--1')).toMatchObject({ source_ref: 'case-incident--1', target_ref: 'malware--1' });
        expect(imported.find((o) => o.id === 'task--1').object_refs).toEqual(['case-incident--1']);
      });

      it('should import a relationship from an attached task to the container', () => {
        const { incompatibleItems, imported } = split({ id: 'relationship--1', relationship_type: 'related-to', source_ref: 'task--1', target_ref: 'case-incident--1' });

        expect(incompatibleItems).toEqual([]);
        expect(imported.find((o) => o.id === 'relationship--1')).toMatchObject({ source_ref: 'task--1', target_ref: 'case-incident--1' });
        expect(imported.find((o) => o.id === 'task--1').object_refs).toEqual(['case-incident--1']);
      });
    });

    it('should keep the object_refs an attached entity already has', () => {
      const bundle = { objects: [{ id: 'note--1', type: 'note', object_refs: ['malware--1'] }] as unknown as StixObject[] };

      wrapInContainerOrPush('Malware', [{ id: 'malware--1' }, { id: 'malware--2' }], bundle, false, { additionalEntitiesMap: { n: ['note--1'] } });

      expect(bundle.objects[0].object_refs).toEqual(['malware--1', 'malware--2']);
    });
  });

  it('should handle undefined includeInContainer as falsy', () => {
    vi.mocked(isStixDomainObjectContainer).mockReturnValue(true);

    const bundle = makeBundle();
    const mainStixEntities = [{ id: 'report--1' }];

    wrapInContainerOrPush('Report', mainStixEntities, bundle, undefined);

    expect(bundle.objects).toHaveLength(1);
    expect((bundle.objects[0]).object_refs).toBeUndefined();
  });
});
