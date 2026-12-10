import { afterAll, afterEach, assert, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';
import { STIX_EXT_OCTI } from '../../../../../src/types/stix-2-1-extensions';
import type { StixReport, StixThreatActor } from '../../../../../src/types/stix-2-1-sdo';
import { ENTITY_TYPE_THREAT_ACTOR } from '../../../../../src/schema/general';
import { ENTITY_TYPE_CONTAINER_REPORT, ENTITY_TYPE_INCIDENT, ENTITY_TYPE_MALWARE } from '../../../../../src/schema/stixDomainObject';
import { ENTITY_TYPE_CONTAINER_CASE_INCIDENT } from '../../../../../src/modules/case/case-incident/case-incident-types';
import { ENTITY_TYPE_CONTAINER_CASE_RFI } from '../../../../../src/modules/case/case-rfi/case-rfi-types';
import { ENTITY_TYPE_CONTAINER_CASE_RFT } from '../../../../../src/modules/case/case-rft/case-rft-types';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../../../src/modules/organization/organization-types';
import {
  assertCreatorActionsAllowed,
  PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT,
  type ManipulateConfiguration,
} from '../../../../../src/modules/playbook/components/manipulate-knowledge-component';
import { assertDefinitionCreatorActionsAllowed, playbookAddNode, playbookEdit, playbookInsertNode, playbookReplaceNode } from '../../../../../src/modules/playbook/playbook-domain';
import * as enterpriseEdition from '../../../../../src/enterprise-edition/ee';
import { addMalware } from '../../../../../src/domain/malware';
import { storeLoadById } from '../../../../../src/database/middleware-loader';
import { deleteElementById } from '../../../../../src/database/middleware';
import type { AuthUser } from '../../../../../src/types/user';
import type { PlaybookAddNodeInput } from '../../../../../src/generated/graphql';
import { ADMIN_USER, getUserIdByEmail, testContext, USER_EDITOR, USER_PARTICIPATE } from '../../../../utils/testQuery';
import { testBundleObject, testExecutor } from './playbook-components-test-utils';
import type { StixDomainObject } from '../../../../../src/types/stix-2-1-common';
import * as workflowDomain from '../../../../../src/modules/workflow/domain/workflow-domain';
import { AUTOMATION_MANAGER_USER } from '../../../../../src/utils/access';

describe('PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT', () => {
  const THREAT_ACTOR_ID = 'threat--09bd862a-f030-55f2-920a-900c4913d9fd';
  const MALWARE_ID = 'malware--09bd862a-f030-55f2-920a-900c4913d9ff';
  const CAMPAIGN_ID = 'campaign--6bcf59ca-70c8-55ae-ac7d-a6f9b107a35b';
  const LABEL_ID = '98d475ca-0f72-4878-8d64-de2e094f007e';

  const BUNDLE_OBJECTS = () => [
    testBundleObject<StixDomainObject>({
      id: MALWARE_ID,
      type: 'Malware',
      labels: [LABEL_ID],
    }),
    testBundleObject({
      id: CAMPAIGN_ID,
      type: 'Campaign',
    }),
  ];

  const componentConfig = (config?: Partial<ManipulateConfiguration>) => {
    return {
      applyToElements: 'only-main' as const,
      actions: [{
        op: 'add' as const,
        attribute: 'objectLabel',
        value: [{
          label: 'Duck',
          value: 'duck-id',
          patch_value: 'duck',
        }],
      }],
      ...config,
    };
  };

  it('should replace labels by field patch', async () => {
    const bundleObjects = [testBundleObject<StixThreatActor>({
      id: THREAT_ACTOR_ID,
      type: ENTITY_TYPE_THREAT_ACTOR,
      labels: ['unicorn', 'honey badger', 'pangolin'],
      octiExtension: {
        labels_ids: ['unicorn-id', 'honey-badger-id', 'pangolin-id'],
      },
    })];

    const configuration: ManipulateConfiguration = {
      applyToElements: 'only-main',
      actions: [{
        op: 'replace' as const,
        attribute: 'objectLabel',
        value: [
          {
            label: 'Unicorn',
            value: 'unicorn-id',
            patch_value: 'unicorn',
          },
          {
            label: 'Honey badger',
            value: 'honey-badger-id',
            patch_value: 'honey badger',
          },
        ],
      }],
    };

    const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
      mainId: THREAT_ACTOR_ID,
      bundleObjects,
      configuration,
    }));

    const updatedActor = result.bundle.objects.find((o) => o.id === THREAT_ACTOR_ID) as StixThreatActor;
    const objectExtensions = result.bundle.objects[0].extensions[STIX_EXT_OCTI];
    if (!objectExtensions.opencti_upsert_operations || !objectExtensions.opencti_upsert_operations[0]) {
      assert.fail('Field patch missing');
    }
    expect(objectExtensions.opencti_upsert_operations[0].operation).toBe('replace');
    expect(objectExtensions.opencti_upsert_operations[0].key).toBe('objectLabel');
    expect(objectExtensions.opencti_upsert_operations[0].value[0]).toBe('unicorn-id');
    expect(objectExtensions.opencti_upsert_operations[0].value[1]).toBe('honey-badger-id');
    expect(updatedActor.labels).toEqual(['unicorn', 'honey badger']);
  });

  it('should remove labels by field patch', async () => {
    const bundleObjects = [testBundleObject<StixThreatActor>({
      id: THREAT_ACTOR_ID,
      type: ENTITY_TYPE_THREAT_ACTOR,
      labels: ['unicorn', 'honey badger', 'pangolin'],
      octiExtension: {
        labels_ids: ['unicorn-id', 'honey-badger-id', 'pangolin-id'],
      },
    })];

    const configuration: ManipulateConfiguration = {
      applyToElements: 'only-main',
      actions: [{
        op: 'remove' as const,
        attribute: 'objectLabel',
        value: [
          {
            label: 'Unicorn',
            value: 'unicorn-id',
            patch_value: 'unicorn',
          },
          {
            label: 'Honey badger',
            value: 'honey-badger-id',
            patch_value: 'honey badger',
          },
        ],
      }],
    };

    const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
      mainId: THREAT_ACTOR_ID,
      bundleObjects,
      configuration,
    }));

    const updatedActor = result.bundle.objects.find((o) => o.id === THREAT_ACTOR_ID) as StixThreatActor;
    const objectExtensions = result.bundle.objects[0].extensions[STIX_EXT_OCTI];
    if (!objectExtensions.opencti_upsert_operations || !objectExtensions.opencti_upsert_operations[0]) {
      assert.fail('Field patch missing');
    }
    expect(objectExtensions.opencti_upsert_operations[0].operation).toBe('remove');
    expect(objectExtensions.opencti_upsert_operations[0].key).toBe('objectLabel');
    expect(objectExtensions.opencti_upsert_operations[0].value[0]).toBe('unicorn-id');
    expect(objectExtensions.opencti_upsert_operations[0].value[1]).toBe('honey-badger-id');
    expect(updatedActor.labels).toEqual(['pangolin']);
  });

  it('should update 2 attributes in successive playbook nodes using field patches (confidence & marking definitions)', async () => {
    const bundleObjects = [testBundleObject<StixThreatActor>({
      id: THREAT_ACTOR_ID,
      type: ENTITY_TYPE_THREAT_ACTOR,
      confidence: 15,
    })];

    const result1 = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
      mainId: THREAT_ACTOR_ID,
      bundleObjects,
      configuration: {
        applyToElements: 'only-main',
        actions: [{
          op: 'replace' as const,
          attribute: 'confidence',
          value: [
            {
              label: 'Set confidence to 75',
              value: '75',
              patch_value: '75',
            },
          ],
        }],
      },
    }));

    const result2 = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
      mainId: THREAT_ACTOR_ID,
      bundle: result1.bundle,
      configuration: {
        applyToElements: 'only-main',
        actions: [{
          op: 'add' as const,
          attribute: 'objectMarking',
          value: [
            {
              label: 'PAP:GREEN',
              value: 'pap-green-id',
              patch_value: 'pap-green-id',
            },
          ],
        }],
      },
    }));

    const objectExtensions = result2.bundle.objects[0].extensions[STIX_EXT_OCTI];
    if (!objectExtensions.opencti_upsert_operations || !objectExtensions.opencti_upsert_operations[0]) {
      assert.fail('Field patch missing');
    }
    expect(objectExtensions.opencti_upsert_operations[0].operation).toBe('replace');
    expect(objectExtensions.opencti_upsert_operations[0].key).toBe('confidence');
    expect(objectExtensions.opencti_upsert_operations[0].value[0]).toBe('75');
    expect(objectExtensions.opencti_upsert_operations[1].operation).toBe('add');
    expect(objectExtensions.opencti_upsert_operations[1].key).toBe('objectMarking');
    expect(objectExtensions.opencti_upsert_operations[1].value[0]).toBe('pap-green-id');

    const updatedActor = result2.bundle.objects.find((o) => o.id === THREAT_ACTOR_ID) as StixThreatActor;
    expect(updatedActor.confidence).toBe(75);
    expect(updatedActor.object_marking_refs).toEqual(['pap-green-id']);
  });

  it('should replace score on Malware by field patch', async () => {
    const bundleObjects = [testBundleObject<StixDomainObject>({
      id: MALWARE_ID,
      type: 'Malware',
    })];

    const configuration: ManipulateConfiguration = {
      applyToElements: 'only-main',
      actions: [{
        op: 'replace' as const,
        attribute: 'x_opencti_score',
        value: [
          {
            label: 'Set score to 42',
            value: '42',
            patch_value: '42',
          },
        ],
      }],
    };

    const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
      mainId: MALWARE_ID,
      bundleObjects,
      configuration,
    }));

    const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID) as StixDomainObject;
    const objectExtensions = malwareResult.extensions[STIX_EXT_OCTI];
    if (!objectExtensions.opencti_upsert_operations || !objectExtensions.opencti_upsert_operations[0]) {
      assert.fail('Field patch missing');
    }
    expect(objectExtensions.opencti_upsert_operations[0].operation).toBe('replace');
    expect(objectExtensions.opencti_upsert_operations[0].key).toBe('x_opencti_score');
    expect(objectExtensions.opencti_upsert_operations[0].value[0]).toBe('42');
  });

  it('should update x_opencti_score on an Incident', async () => {
    const INCIDENT_ID = 'incident--09bd862a-f030-55f2-920a-900c4913d9aa';
    const bundleObjects = [testBundleObject<StixDomainObject>({
      id: INCIDENT_ID,
      type: ENTITY_TYPE_INCIDENT,
    })];

    const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
      mainId: INCIDENT_ID,
      bundleObjects,
      configuration: {
        applyToElements: 'only-main',
        actions: [{
          op: 'replace' as const,
          attribute: 'x_opencti_score',
          value: [{
            label: 'Set score to 88',
            value: '88',
            patch_value: '88',
          }],
        }],
      },
    }));

    const updatedIncident = result.bundle.objects.find((o) => o.id === INCIDENT_ID);
    const objectExtensions = updatedIncident?.extensions[STIX_EXT_OCTI] as Record<string, any>;
    if (!objectExtensions.opencti_upsert_operations || !objectExtensions.opencti_upsert_operations[0]) {
      assert.fail('Field patch missing');
    }
    expect(objectExtensions.opencti_upsert_operations[0].operation).toBe('replace');
    expect(objectExtensions.opencti_upsert_operations[0].key).toBe('x_opencti_score');
    expect(objectExtensions.opencti_upsert_operations[0].value[0]).toBe('88');
    expect(objectExtensions.score).toBe(88);
  });

  it('should replace score on Organization identity by field patch', async () => {
    const organizationId = 'identity--09bd862a-f030-55f2-920a-900c4913d9fe';
    const organization = testBundleObject<StixDomainObject>({
      id: organizationId,
      type: 'identity',
      octiExtension: {
        type: ENTITY_TYPE_IDENTITY_ORGANIZATION,
      },
    });
    (organization as any).identity_class = 'organization';
    const bundleObjects = [organization];

    const configuration: ManipulateConfiguration = {
      applyToElements: 'only-main',
      actions: [{
        op: 'replace' as const,
        attribute: 'x_opencti_score',
        value: [
          {
            label: 'Set score to 42',
            value: '42',
            patch_value: '42',
          },
        ],
      }],
    };

    const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
      mainId: organizationId,
      bundleObjects,
      configuration,
    }));

    const organizationResult = result.bundle.objects.find((o) => o.id === organizationId) as StixDomainObject;
    const objectExtensions = organizationResult.extensions[STIX_EXT_OCTI];
    if (!objectExtensions.opencti_upsert_operations || !objectExtensions.opencti_upsert_operations[0]) {
      assert.fail('Field patch missing');
    }
    expect(objectExtensions.opencti_upsert_operations[0].operation).toBe('replace');
    expect(objectExtensions.opencti_upsert_operations[0].key).toBe('x_opencti_score');
    expect(objectExtensions.opencti_upsert_operations[0].value[0]).toBe('42');
    expect((organizationResult.extensions[STIX_EXT_OCTI] as any).score).toBe(42);
  });

  describe('Report and case types', () => {
    // otherType: a type without the attribute
    const TYPE_FIELDS = [
      { entityType: ENTITY_TYPE_CONTAINER_REPORT, otherType: ENTITY_TYPE_MALWARE, attribute: 'report_types', first: 'internal-report', second: 'threat-report' },
      { entityType: ENTITY_TYPE_CONTAINER_CASE_INCIDENT, otherType: ENTITY_TYPE_CONTAINER_CASE_RFI, attribute: 'response_types', first: 'ransomware', second: 'data-leak' },
      { entityType: ENTITY_TYPE_CONTAINER_CASE_RFI, otherType: ENTITY_TYPE_CONTAINER_CASE_RFT, attribute: 'information_types', first: 'internal', second: 'external' },
      { entityType: ENTITY_TYPE_CONTAINER_CASE_RFT, otherType: ENTITY_TYPE_CONTAINER_CASE_INCIDENT, attribute: 'takedown_types', first: 'phishing', second: 'brand-abuse' },
    ];

    const run = async (entityType: string, attribute: string, op: 'add' | 'replace' | 'remove', values: string[], current: string[]) => {
      const id: `${string}--${string}` = `${entityType.toLowerCase()}--09bd862a-f030-55f2-920a-900c4913d9bb`;
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: id,
        bundleObjects: [testBundleObject<StixDomainObject>({ id, type: entityType, [attribute]: current })],
        configuration: {
          applyToElements: 'only-main',
          actions: [{ op, attribute, value: values.map((v) => ({ label: v, value: v, patch_value: v })) }],
        },
      }));
      const element = result.bundle.objects.find((o) => o.id === id) as Record<string, any>;
      return { values: element[attribute], operations: element.extensions[STIX_EXT_OCTI].opencti_upsert_operations };
    };

    it.each(TYPE_FIELDS)('should add $attribute on $entityType', async ({ entityType, attribute, first, second }) => {
      const added = await run(entityType, attribute, 'add', [second], [first]);
      expect(added.values).toEqual([first, second]);
      expect(added.operations).toEqual([{ key: attribute, value: [second], operation: 'add' }]);
    });

    it.each(TYPE_FIELDS)('should replace $attribute on $entityType', async ({ entityType, attribute, first, second }) => {
      const replaced = await run(entityType, attribute, 'replace', [second], [first]);
      expect(replaced.values).toEqual([second]);
      expect(replaced.operations).toEqual([{ key: attribute, value: [second], operation: 'replace' }]);
    });

    it.each(TYPE_FIELDS)('should remove $attribute on $entityType', async ({ entityType, attribute, first, second }) => {
      const removed = await run(entityType, attribute, 'remove', [first], [first, second]);
      expect(removed.values).toEqual([second]);
      expect(removed.operations).toEqual([{ key: attribute, value: [first], operation: 'remove' }]);
    });

    it.each(TYPE_FIELDS)('should add $attribute on $entityType when the entity has none yet', async ({ entityType, attribute, first }) => {
      const id: `${string}--${string}` = `${entityType.toLowerCase()}--09bd862a-f030-55f2-920a-900c4913d9cc`;
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: id,
        bundleObjects: [testBundleObject<StixDomainObject>({ id, type: entityType })],
        configuration: {
          applyToElements: 'only-main',
          actions: [{ op: 'add', attribute, value: [{ label: first, value: first, patch_value: first }] }],
        },
      }));
      const element = result.bundle.objects.find((o) => o.id === id) as Record<string, any>;
      expect(element[attribute]).toEqual([first]);
      expect(element.extensions[STIX_EXT_OCTI].opencti_upsert_operations).toEqual([{ key: attribute, value: [first], operation: 'add' }]);
    });

    it.each(TYPE_FIELDS)('should leave $otherType unchanged by $attribute', async ({ otherType, attribute, first }) => {
      const result = await run(otherType, attribute, 'add', [first], []);
      expect(result.values).toEqual([]);
      expect(result.operations).toBeUndefined();
    });
  });

  describe('Creator', () => {
    const CREATOR_ID = '88ec0c6a-13ce-5e39-b486-354fe4a7084f';
    const NEW_CREATOR_ID = '6a4b11e1-90ca-4e42-ba42-db7bc7f7d505';

    const run = async (type: string, op: 'add' | 'replace') => {
      const id: `${string}--${string}` = `${type.toLowerCase()}--09bd862a-f030-55f2-920a-900c4913d9dd`;
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: id,
        bundleObjects: [testBundleObject({ id, type, octiExtension: { creator_ids: [CREATOR_ID] } })],
        configuration: {
          applyToElements: 'only-main',
          actions: [{ op, attribute: 'creator_id', value: [{ label: 'New creator', value: NEW_CREATOR_ID, patch_value: NEW_CREATOR_ID }] }],
        },
      }));
      return result.bundle.objects[0].extensions[STIX_EXT_OCTI];
    };

    it.each(['Malware', 'IPv4-Addr', 'uses'])('should add and replace the creator on %s', async (type) => {
      const added = await run(type, 'add');
      expect(added.creator_ids).toEqual([CREATOR_ID, NEW_CREATOR_ID]);
      expect(added.opencti_upsert_operations).toEqual([{ key: 'creator_id', value: [NEW_CREATOR_ID], operation: 'add' }]);

      const replaced = await run(type, 'replace');
      expect(replaced.creator_ids).toEqual([NEW_CREATOR_ID]);
      expect(replaced.opencti_upsert_operations).toEqual([{ key: 'creator_id', value: [NEW_CREATOR_ID], operation: 'replace' }]);
    });

    it('should keep the creator operation, and only it, on an element without an internal id', async () => {
      const id: `${string}--${string}` = 'report--09bd862a-f030-55f2-920a-900c4913d9ee';
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: id,
        bundleObjects: [testBundleObject({ id, type: ENTITY_TYPE_CONTAINER_REPORT, octiExtension: { id: undefined } })],
        configuration: {
          applyToElements: 'all-elements',
          actions: [
            { op: 'replace', attribute: 'creator_id', value: [{ label: 'New creator', value: NEW_CREATOR_ID, patch_value: NEW_CREATOR_ID }] },
            { op: 'add', attribute: 'objectLabel', value: [{ label: 'Duck', value: 'duck-id', patch_value: 'duck' }] },
          ],
        },
      }));
      const element = result.bundle.objects[0] as StixReport;
      expect(element.labels).toEqual(['duck']);
      expect(element.extensions[STIX_EXT_OCTI].creator_ids).toEqual([NEW_CREATOR_ID]);
      expect(element.extensions[STIX_EXT_OCTI].opencti_upsert_operations).toEqual([{ key: 'creator_id', value: [NEW_CREATOR_ID], operation: 'replace' }]);
    });

    describe('saved as the worker saves a playbook bundle', () => {
      const MALWARE_NAME = 'Playbook creator malware';
      let malware: { id: string; standard_id: string };
      let editorId: string;

      beforeAll(async () => {
        malware = await addMalware(testContext, ADMIN_USER, { name: MALWARE_NAME });
        editorId = (await getUserIdByEmail(USER_EDITOR.email)) as string;
      });

      afterAll(async () => {
        await deleteElementById(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE);
      });

      // The worker saves the bundle of a playbook as the automation user, without update, which adds no creator of its own
      const runAndSave = async (op: 'add' | 'replace', creatorId: string, withInternalId = true) => {
        const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
          mainId: malware.standard_id,
          bundleObjects: [testBundleObject<StixDomainObject>({
            id: malware.standard_id as StixDomainObject['id'],
            type: ENTITY_TYPE_MALWARE,
            octiExtension: { id: withInternalId ? malware.id : undefined } as any,
          })],
          configuration: {
            applyToElements: 'only-main',
            actions: [{ op, attribute: 'creator_id', value: [{ label: 'Creator', value: creatorId, patch_value: creatorId }] }],
          },
        }));
        const extension = result.bundle.objects[0].extensions[STIX_EXT_OCTI] as Record<string, any>;
        await addMalware(testContext, AUTOMATION_MANAGER_USER, {
          name: MALWARE_NAME,
          stix_id: malware.standard_id,
          update: false,
          upsertOperations: extension.opencti_upsert_operations,
        });
        const stored = await storeLoadById<any>(testContext, ADMIN_USER, malware.id, ENTITY_TYPE_MALWARE);
        return stored.creator_id;
      };

      it('should add the creator to the creators of the stored entity', async () => {
        expect(await runAndSave('add', editorId)).toEqual([ADMIN_USER.id, editorId]);
      });

      it('should leave only the selected creator on the stored entity after a replace', async () => {
        expect(await runAndSave('replace', editorId)).toEqual([editorId]);
      });

      it('should set the creator of the stored entity from an element without an internal id', async () => {
        const participantId = (await getUserIdByEmail(USER_PARTICIPATE.email)) as string;
        expect(await runAndSave('replace', participantId, false)).toEqual([participantId]);
      });
    });

    describe('who may set it', () => {
      const userWith = (capability: string) => ({ ...ADMIN_USER, capabilities: [{ name: capability }] }) as AuthUser;
      const creatorActions = (op: 'add' | 'replace' | 'remove') => ({ actions: [{ op, attribute: 'creator_id', value: [] }] });
      // An entry point followed by one Manipulate knowledge step
      const definition = (stepConfiguration: object, entryConfiguration: object = {}) => JSON.stringify({
        nodes: [
          { id: 'entry', name: 'entry', component_id: 'PLAYBOOK_INTERNAL_DATA_CRON', configuration: JSON.stringify(entryConfiguration) },
          { id: 'step', name: 'step', component_id: PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.id, configuration: JSON.stringify(stepConfiguration) },
        ],
        links: [{ id: 'link', from: { id: 'entry', port: 'out' }, to: { id: 'step' } }],
      });

      afterEach(() => {
        vi.restoreAllMocks();
      });

      it.each(['SETTINGS_SETACCESSES', 'BYPASS'])('should let a user with %s add or replace the creator', (capability) => {
        expect(() => assertCreatorActionsAllowed(userWith(capability), creatorActions('add'))).not.toThrow();
        expect(() => assertCreatorActionsAllowed(userWith(capability), creatorActions('replace'))).not.toThrow();
      });

      it('should refuse the creator, and only it, to a user who can only manage playbooks', () => {
        const playbookManager = userWith('AUTOMATION_AUTMANAGE');
        expect(() => assertCreatorActionsAllowed(playbookManager, creatorActions('add'))).toThrow('Setting the creator requires the Manage credentials capability');
        expect(() => assertCreatorActionsAllowed(playbookManager, componentConfig())).not.toThrow();
      });

      it('should refuse to remove the creator', () => {
        expect(() => assertCreatorActionsAllowed(userWith('BYPASS'), creatorActions('remove'))).toThrow('The creator can only be added or replaced');
      });

      it('should check the manipulate knowledge nodes of a whole definition', () => {
        const playbookManager = userWith('AUTOMATION_AUTMANAGE');
        expect(() => assertDefinitionCreatorActionsAllowed(playbookManager, definition(creatorActions('add'))))
          .toThrow('Setting the creator requires the Manage credentials capability');
        expect(() => assertDefinitionCreatorActionsAllowed(userWith('SETTINGS_SETACCESSES'), definition(creatorActions('add')))).not.toThrow();
        expect(() => assertDefinitionCreatorActionsAllowed(playbookManager, definition(componentConfig(), creatorActions('add')))).not.toThrow();
      });

      it.each([
        ['add', (user: AuthUser, input: PlaybookAddNodeInput) => playbookAddNode(testContext, user, 'playbook-id', input)],
        ['replace', (user: AuthUser, input: PlaybookAddNodeInput) => playbookReplaceNode(testContext, user, 'playbook-id', 'step', input)],
        ['insert', (user: AuthUser, input: PlaybookAddNodeInput) => playbookInsertNode(testContext, user, 'playbook-id', 'entry', 'out', 'step', input)],
      ])('should refuse to %s a node that sets the creator', async (_, saveNode) => {
        vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
        const input = {
          name: 'step',
          position: { x: 0, y: 0 },
          component_id: PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.id,
          configuration: JSON.stringify(creatorActions('add')),
        };
        await expect(saveNode(userWith('AUTOMATION_AUTMANAGE'), input)).rejects.toThrow('Setting the creator requires the Manage credentials capability');
      });

      it('should check every definition of a playbook field patch, the last one being stored', async () => {
        vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
        const input = [definition(componentConfig()), definition(creatorActions('add'))].map((value) => ({ key: 'playbook_definition', value: [value] }));
        await expect(playbookEdit(testContext, userWith('AUTOMATION_AUTMANAGE'), 'playbook-id', input))
          .rejects.toThrow('Setting the creator requires the Manage credentials capability');
      });
    });
  });

  describe('Bundle scope', () => {
    it('should add label only on main element', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: MALWARE_ID,
        bundleObjects: BUNDLE_OBJECTS(),
        configuration: componentConfig(),
      }));

      const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID);
      const malwareExtensions = malwareResult?.extensions[STIX_EXT_OCTI];
      const campaignResult = result.bundle.objects.find((o) => o.id === CAMPAIGN_ID);
      const campaignExtensions = campaignResult?.extensions[STIX_EXT_OCTI];
      expect(malwareExtensions?.opencti_upsert_operations?.length).toEqual(1);
      expect(campaignExtensions?.opencti_upsert_operations).toBeUndefined();
    });

    it('should add label to all elements', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: MALWARE_ID,
        bundleObjects: BUNDLE_OBJECTS(),
        configuration: componentConfig({ applyToElements: 'all-elements' }),
      }));

      const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID);
      const malwareExtensions = malwareResult?.extensions[STIX_EXT_OCTI];
      const campaignResult = result.bundle.objects.find((o) => o.id === CAMPAIGN_ID);
      const campaignExtensions = campaignResult?.extensions[STIX_EXT_OCTI];
      expect(malwareExtensions?.opencti_upsert_operations?.length).toEqual(1);
      expect(campaignExtensions?.opencti_upsert_operations?.length).toEqual(1);
    });

    it('should add label to all elements except main', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: MALWARE_ID,
        bundleObjects: BUNDLE_OBJECTS(),
        configuration: componentConfig({ applyToElements: 'all-except-main' }),
      }));

      const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID);
      const malwareExtensions = malwareResult?.extensions[STIX_EXT_OCTI];
      const campaignResult = result.bundle.objects.find((o) => o.id === CAMPAIGN_ID);
      const campaignExtensions = campaignResult?.extensions[STIX_EXT_OCTI];
      expect(malwareExtensions?.opencti_upsert_operations).toBeUndefined();
      expect(campaignExtensions?.opencti_upsert_operations?.length).toEqual(1);
    });
  });

  describe('Filter elements manipulated', () => {
    const filterGrouping = '{"mode":"and","filters":[{"key":["entity_type"],"operator":"eq","values":["Grouping"],"mode":"or"}],"filterGroups":[]}';
    const filterCampaign = '{"mode":"and","filters":[{"key":["entity_type"],"operator":"eq","values":["Campaign"],"mode":"or"}],"filterGroups":[]}';
    const filterMalware = '{"mode":"and","filters":[{"key":["entity_type"],"operator":"eq","values":["Malware"],"mode":"or"}],"filterGroups":[]}';
    const filterMalwareCampaign = '{"mode":"and","filters":[{"key":["entity_type"],"operator":"eq","values":["Malware","Campaign"],"mode":"or"}],"filterGroups":[]}';
    const filterLabel = JSON.stringify({ mode: 'or', filters: [{ key: ['objectLabel'], operator: 'eq', values: [LABEL_ID], mode: 'or' }], filterGroups: [] });

    it('should manipulate nothing if no match (only-main)', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: MALWARE_ID,
        bundleObjects: BUNDLE_OBJECTS(),
        configuration: componentConfig({ applyWithFilters: filterGrouping }),
      }));

      const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID);
      const malwareExtensions = malwareResult?.extensions[STIX_EXT_OCTI];
      const campaignResult = result.bundle.objects.find((o) => o.id === CAMPAIGN_ID);
      const campaignExtensions = campaignResult?.extensions[STIX_EXT_OCTI];
      expect(malwareExtensions?.opencti_upsert_operations).toBeUndefined();
      expect(campaignExtensions?.opencti_upsert_operations).toBeUndefined();
    });

    it('should manipulate only main if match (only-main)', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: MALWARE_ID,
        bundleObjects: BUNDLE_OBJECTS(),
        configuration: componentConfig({ applyWithFilters: filterMalwareCampaign }),
      }));

      const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID);
      const malwareExtensions = malwareResult?.extensions[STIX_EXT_OCTI];
      const campaignResult = result.bundle.objects.find((o) => o.id === CAMPAIGN_ID);
      const campaignExtensions = campaignResult?.extensions[STIX_EXT_OCTI];
      expect(malwareExtensions?.opencti_upsert_operations?.length).toEqual(1);
      expect(campaignExtensions?.opencti_upsert_operations).toBeUndefined();
    });

    it('should manipulate nothing if no match (all-elements)', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: MALWARE_ID,
        bundleObjects: BUNDLE_OBJECTS(),
        configuration: componentConfig({
          applyToElements: 'all-elements',
          applyWithFilters: filterGrouping,
        }),
      }));

      const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID);
      const malwareExtensions = malwareResult?.extensions[STIX_EXT_OCTI];
      const campaignResult = result.bundle.objects.find((o) => o.id === CAMPAIGN_ID);
      const campaignExtensions = campaignResult?.extensions[STIX_EXT_OCTI];
      expect(malwareExtensions?.opencti_upsert_operations).toBeUndefined();
      expect(campaignExtensions?.opencti_upsert_operations).toBeUndefined();
    });

    it('should manipulate only campaign if partial match (all-elements)', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: MALWARE_ID,
        bundleObjects: BUNDLE_OBJECTS(),
        configuration: componentConfig({
          applyToElements: 'all-elements',
          applyWithFilters: filterCampaign,
        }),
      }));

      const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID);
      const malwareExtensions = malwareResult?.extensions[STIX_EXT_OCTI];
      const campaignResult = result.bundle.objects.find((o) => o.id === CAMPAIGN_ID);
      const campaignExtensions = campaignResult?.extensions[STIX_EXT_OCTI];
      expect(malwareExtensions?.opencti_upsert_operations).toBeUndefined();
      expect(campaignExtensions?.opencti_upsert_operations?.length).toEqual(1);
    });

    it('should manipulate only matching label element if partial match (all-elements)', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: MALWARE_ID,
        bundleObjects: BUNDLE_OBJECTS(),
        configuration: componentConfig({
          applyToElements: 'all-elements',
          applyWithFilters: filterLabel,
        }),
      }));

      const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID);
      const malwareExtensions = malwareResult?.extensions[STIX_EXT_OCTI];
      const campaignResult = result.bundle.objects.find((o) => o.id === CAMPAIGN_ID);
      const campaignExtensions = campaignResult?.extensions[STIX_EXT_OCTI];
      expect(malwareExtensions?.opencti_upsert_operations?.length).toEqual(1);
      expect(campaignExtensions?.opencti_upsert_operations).toBeUndefined();
    });

    it('should manipulate all elements if full match (all-elements)', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: MALWARE_ID,
        bundleObjects: BUNDLE_OBJECTS(),
        configuration: componentConfig({
          applyToElements: 'all-elements',
          applyWithFilters: filterMalwareCampaign,
        }),
      }));

      const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID);
      const malwareExtensions = malwareResult?.extensions[STIX_EXT_OCTI];
      const campaignResult = result.bundle.objects.find((o) => o.id === CAMPAIGN_ID);
      const campaignExtensions = campaignResult?.extensions[STIX_EXT_OCTI];
      expect(malwareExtensions?.opencti_upsert_operations?.length).toEqual(1);
      expect(campaignExtensions?.opencti_upsert_operations?.length).toEqual(1);
    });

    it('should manipulate nothing if no match (all-except-main)', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: MALWARE_ID,
        bundleObjects: BUNDLE_OBJECTS(),
        configuration: componentConfig({
          applyToElements: 'all-except-main',
          applyWithFilters: filterGrouping,
        }),
      }));

      const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID);
      const malwareExtensions = malwareResult?.extensions[STIX_EXT_OCTI];
      const campaignResult = result.bundle.objects.find((o) => o.id === CAMPAIGN_ID);
      const campaignExtensions = campaignResult?.extensions[STIX_EXT_OCTI];
      expect(malwareExtensions?.opencti_upsert_operations).toBeUndefined();
      expect(campaignExtensions?.opencti_upsert_operations).toBeUndefined();
    });

    it('should manipulate nothing if match only main (all-except-main)', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: MALWARE_ID,
        bundleObjects: BUNDLE_OBJECTS(),
        configuration: componentConfig({
          applyToElements: 'all-except-main',
          applyWithFilters: filterMalware,
        }),
      }));

      const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID);
      const malwareExtensions = malwareResult?.extensions[STIX_EXT_OCTI];
      const campaignResult = result.bundle.objects.find((o) => o.id === CAMPAIGN_ID);
      const campaignExtensions = campaignResult?.extensions[STIX_EXT_OCTI];
      expect(malwareExtensions?.opencti_upsert_operations).toBeUndefined();
      expect(campaignExtensions?.opencti_upsert_operations).toBeUndefined();
    });

    it('should manipulate only campaign if partial match (all-except-main)', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: MALWARE_ID,
        bundleObjects: BUNDLE_OBJECTS(),
        configuration: componentConfig({
          applyToElements: 'all-except-main',
          applyWithFilters: filterCampaign,
        }),
      }));

      const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID);
      const malwareExtensions = malwareResult?.extensions[STIX_EXT_OCTI];
      const campaignResult = result.bundle.objects.find((o) => o.id === CAMPAIGN_ID);
      const campaignExtensions = campaignResult?.extensions[STIX_EXT_OCTI];
      expect(malwareExtensions?.opencti_upsert_operations).toBeUndefined();
      expect(campaignExtensions?.opencti_upsert_operations?.length).toEqual(1);
    });

    it('should manipulate all elements except main if full match (all-except-main)', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: MALWARE_ID,
        bundleObjects: BUNDLE_OBJECTS(),
        configuration: componentConfig({
          applyToElements: 'all-except-main',
          applyWithFilters: filterMalwareCampaign,
        }),
      }));

      const malwareResult = result.bundle.objects.find((o) => o.id === MALWARE_ID);
      const malwareExtensions = malwareResult?.extensions[STIX_EXT_OCTI];
      const campaignResult = result.bundle.objects.find((o) => o.id === CAMPAIGN_ID);
      const campaignExtensions = campaignResult?.extensions[STIX_EXT_OCTI];
      expect(malwareExtensions?.opencti_upsert_operations).toBeUndefined();
      expect(campaignExtensions?.opencti_upsert_operations?.length).toEqual(1);
    });
  });

  describe('Workflow status', () => {
    const TARGET_STATUS_ID = 'status-id';
    const statusAction = (applyTransitionActions?: boolean, entityType?: string): ManipulateConfiguration['actions'][number] => ({
      op: 'replace',
      attribute: 'x_opencti_workflow_id',
      value: [{ label: 'In progress', value: TARGET_STATUS_ID, patch_value: TARGET_STATUS_ID }],
      apply_transition_actions: applyTransitionActions,
      entity_type: entityType,
    });

    beforeEach(() => {
      vi.spyOn(workflowDomain, 'setWorkflowStatus').mockResolvedValue({ success: true, executionStatus: 'completed' });
    });

    afterEach(() => {
      vi.restoreAllMocks();
    });

    it('should change the status through the workflow engine when transition actions are requested', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: THREAT_ACTOR_ID,
        bundleObjects: [testBundleObject<StixThreatActor>({ id: THREAT_ACTOR_ID, type: ENTITY_TYPE_THREAT_ACTOR })],
        configuration: { applyToElements: 'only-main', actions: [statusAction(true)] },
      }));

      expect(workflowDomain.setWorkflowStatus).toHaveBeenCalledWith(expect.anything(), AUTOMATION_MANAGER_USER, THREAT_ACTOR_ID, TARGET_STATUS_ID, true);
      expect(result.output_port).toEqual('out');
      expect(result.bundle.objects[0].extensions[STIX_EXT_OCTI].workflow_id).toEqual(TARGET_STATUS_ID);
      expect(result.bundle.objects[0].extensions[STIX_EXT_OCTI].opencti_upsert_operations).toBeUndefined();
    });

    it('should keep the bundle unmodified while the transition actions are still running', async () => {
      vi.mocked(workflowDomain.setWorkflowStatus).mockResolvedValue({ success: true, executionStatus: 'pending' });
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: THREAT_ACTOR_ID,
        bundleObjects: [testBundleObject<StixThreatActor>({ id: THREAT_ACTOR_ID, type: ENTITY_TYPE_THREAT_ACTOR })],
        configuration: { applyToElements: 'only-main', actions: [statusAction(true)] },
      }));

      expect(result.output_port).toEqual('unmodified');
      expect(result.bundle.objects[0].extensions[STIX_EXT_OCTI].workflow_id).toBeUndefined();
    });

    it('should keep the bundle unmodified when the entity is already in the target status', async () => {
      vi.mocked(workflowDomain.setWorkflowStatus).mockResolvedValue({ success: true, executionStatus: 'completed', unchanged: true });
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: THREAT_ACTOR_ID,
        bundleObjects: [testBundleObject<StixThreatActor>({ id: THREAT_ACTOR_ID, type: ENTITY_TYPE_THREAT_ACTOR })],
        configuration: { applyToElements: 'only-main', actions: [statusAction(true)] },
      }));

      expect(result.output_port).toEqual('unmodified');
      expect(result.bundle.objects[0].extensions[STIX_EXT_OCTI].workflow_id).toBeUndefined();
    });

    it('should keep the bundle unmodified when the workflow engine rejects the status', async () => {
      vi.mocked(workflowDomain.setWorkflowStatus).mockResolvedValue({ success: false, reason: 'not mapped' });
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: THREAT_ACTOR_ID,
        bundleObjects: [testBundleObject<StixThreatActor>({ id: THREAT_ACTOR_ID, type: ENTITY_TYPE_THREAT_ACTOR })],
        configuration: { applyToElements: 'only-main', actions: [statusAction(true)] },
      }));

      expect(result.output_port).toEqual('unmodified');
      expect(result.bundle.objects[0].extensions[STIX_EXT_OCTI].workflow_id).toBeUndefined();
    });

    it('should keep the bundle unmodified when the workflow engine fails', async () => {
      vi.mocked(workflowDomain.setWorkflowStatus).mockRejectedValue(new Error('boom'));
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: THREAT_ACTOR_ID,
        bundleObjects: [testBundleObject<StixThreatActor>({ id: THREAT_ACTOR_ID, type: ENTITY_TYPE_THREAT_ACTOR })],
        configuration: { applyToElements: 'only-main', actions: [statusAction(true)] },
      }));

      expect(result.output_port).toEqual('unmodified');
      expect(result.bundle.objects[0].extensions[STIX_EXT_OCTI].workflow_id).toBeUndefined();
    });

    it.each([undefined, false])('should patch the status in the bundle when transition actions are %s', async (applyTransitionActions) => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: THREAT_ACTOR_ID,
        bundleObjects: [testBundleObject<StixThreatActor>({ id: THREAT_ACTOR_ID, type: ENTITY_TYPE_THREAT_ACTOR })],
        configuration: { applyToElements: 'only-main', actions: [statusAction(applyTransitionActions)] },
      }));

      expect(workflowDomain.setWorkflowStatus).not.toHaveBeenCalled();
      const upsertOperations = result.bundle.objects[0].extensions[STIX_EXT_OCTI].opencti_upsert_operations;
      if (!upsertOperations?.[0]) {
        assert.fail('Field patch missing');
      }
      expect(upsertOperations[0]).toMatchObject({ key: 'x_opencti_workflow_id', operation: 'replace', value: [TARGET_STATUS_ID] });
    });

    describe('Target entity type', () => {
      const MIXED_BUNDLE = () => [
        testBundleObject<StixThreatActor>({ id: THREAT_ACTOR_ID, type: ENTITY_TYPE_THREAT_ACTOR }),
        testBundleObject<StixDomainObject>({ id: MALWARE_ID, type: 'Malware' }),
      ];

      it('should change the status through the workflow engine only on elements of the target type', async () => {
        await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
          mainId: THREAT_ACTOR_ID,
          bundleObjects: MIXED_BUNDLE(),
          configuration: { applyToElements: 'all-elements', actions: [statusAction(true, 'Malware')] },
        }));

        expect(workflowDomain.setWorkflowStatus).toHaveBeenCalledTimes(1);
        expect(workflowDomain.setWorkflowStatus).toHaveBeenCalledWith(expect.anything(), AUTOMATION_MANAGER_USER, MALWARE_ID, TARGET_STATUS_ID, true);
      });

      it('should patch the status only on elements of the target type', async () => {
        const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
          mainId: THREAT_ACTOR_ID,
          bundleObjects: MIXED_BUNDLE(),
          configuration: { applyToElements: 'all-elements', actions: [statusAction(false, 'Malware')] },
        }));

        const [threatActor, malware] = result.bundle.objects;
        expect(threatActor.extensions[STIX_EXT_OCTI].opencti_upsert_operations).toBeUndefined();
        expect(malware.extensions[STIX_EXT_OCTI].opencti_upsert_operations?.[0]).toMatchObject({ key: 'x_opencti_workflow_id', value: [TARGET_STATUS_ID] });
      });

      it('should leave the bundle unmodified when no element has the target type', async () => {
        const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
          mainId: THREAT_ACTOR_ID,
          bundleObjects: MIXED_BUNDLE(),
          configuration: { applyToElements: 'all-elements', actions: [statusAction(false, 'Report')] },
        }));

        expect(result.output_port).toEqual('unmodified');
      });
    });
  });

  describe('report_types', () => {
    const REPORT_ID = 'report--09bd862a-f030-55f2-920a-900c4913d9ab';
    const reportTypesAction = (op: 'add' | 'replace' | 'remove', values: string[]) => ({
      op,
      attribute: 'report_types',
      value: values.map((v) => ({ label: v, value: v, patch_value: v })),
    });
    const reportBundleObjects = () => [testBundleObject<StixReport>({
      id: REPORT_ID,
      type: ENTITY_TYPE_CONTAINER_REPORT,
      report_types: ['threat-report', 'internal-report'],
    })];

    it('should replace report types on a Report', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: REPORT_ID,
        bundleObjects: reportBundleObjects(),
        configuration: { applyToElements: 'only-main', actions: [reportTypesAction('replace', ['malware'])] },
      }));

      expect(result.output_port).toBe('out');
      const report = result.bundle.objects.find((o) => o.id === REPORT_ID) as StixReport;
      expect(report.report_types).toEqual(['malware']);
      const upsertOperations = report.extensions[STIX_EXT_OCTI].opencti_upsert_operations;
      if (!upsertOperations?.[0]) {
        assert.fail('Field patch missing');
      }
      expect(upsertOperations[0]).toMatchObject({ key: 'report_types', operation: 'replace', value: ['malware'] });
    });

    it('should add report types on a Report without duplicates', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: REPORT_ID,
        bundleObjects: reportBundleObjects(),
        configuration: { applyToElements: 'only-main', actions: [reportTypesAction('add', ['threat-report', 'malware'])] },
      }));

      expect(result.output_port).toBe('out');
      const report = result.bundle.objects.find((o) => o.id === REPORT_ID) as StixReport;
      expect(report.report_types).toEqual(['threat-report', 'internal-report', 'malware']);
    });

    it('should remove report types on a Report', async () => {
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: REPORT_ID,
        bundleObjects: reportBundleObjects(),
        configuration: { applyToElements: 'only-main', actions: [reportTypesAction('remove', ['internal-report'])] },
      }));

      expect(result.output_port).toBe('out');
      const report = result.bundle.objects.find((o) => o.id === REPORT_ID) as StixReport;
      expect(report.report_types).toEqual(['threat-report']);
    });

    it('should leave a non-Report element unmodified', async () => {
      const bundleObjects = [testBundleObject<StixThreatActor>({ id: THREAT_ACTOR_ID, type: ENTITY_TYPE_THREAT_ACTOR })];
      const result = await PLAYBOOK_MANIPULATE_KNOWLEDGE_COMPONENT.executor(testExecutor({
        mainId: THREAT_ACTOR_ID,
        bundleObjects,
        configuration: { applyToElements: 'only-main', actions: [reportTypesAction('replace', ['malware'])] },
      }));

      expect(result.output_port).toBe('unmodified');
      const actor = result.bundle.objects[0] as unknown as Record<string, unknown>;
      expect(actor.report_types).toBeUndefined();
      expect(result.bundle.objects[0].extensions[STIX_EXT_OCTI].opencti_upsert_operations).toBeUndefined();
    });
  });
});
