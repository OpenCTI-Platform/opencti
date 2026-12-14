import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { ADMIN_USER, testContext, USER_EDITOR, USER_PARTICIPATE } from '../../utils/testQuery';
import { queryAsAdmin } from '../../utils/testQueryHelper';
import { ENTITY_TYPE_DATA_COMPONENT, ENTITY_TYPE_INCIDENT, ENTITY_TYPE_MALWARE } from '../../../src/schema/stixDomainObject';
import { MARKING_TLP_AMBER, MARKING_TLP_CLEAR, MARKING_TLP_GREEN } from '../../../src/schema/identifier';
import { SYSTEM_USER } from '../../../src/utils/access';
import { type AttributeConfiguration, type BasicStoreEntityEntitySetting, ENTITY_TYPE_ENTITY_SETTING } from '../../../src/modules/entitySetting/entitySetting-types';
import { validateInputCreation, validateInputUpdate } from '../../../src/schema/schema-validator';
import { resetCacheForEntity } from '../../../src/database/cache';
import { queryAsAdminWithSuccess, queryAsUser, queryAsUserWithSuccess } from '../../utils/testQueryHelper';
import { type EditInput, EditOperation } from '../../../src/generated/graphql';
import { VALIDATION_ERROR } from '../../../src/config/errors';

const CREATE_DATA_COMPONENT_QUERY = gql`
  mutation DataComponentAdd($input: DataComponentAddInput!) {
    dataComponentAdd(input: $input) {
      id
      standard_id
      name
      description
    }
  }
`;

const UPDATE_DATA_COMPONENT_QUERY = gql`
  mutation DataComponentEdit($id: ID!, $input: [EditInput]!) {
    dataComponentFieldPatch(id: $id, input: $input) {
      id
      name
      description
    }
  }
`;
const DELETE_DATA_COMPONENT_QUERY = gql`
  mutation dataComponentDelete($id: ID!) {
    dataSourceDelete(id: $id)
  }
`;

const READ_ENTITY_SETTING_QUERY_BY = gql`
  query entitySettingsByTargetType($targetType: String!) {
    entitySettingByType(targetType: $targetType) {
      id
    }
  }
`;

const UPDATE_ENTITY_SETTING_QUERY = gql`
  mutation entitySettingsEdit($ids: [ID!]!, $input: [EditInput!]!) {
    entitySettingsFieldPatch(ids: $ids, input: $input) {
      id
    }
  }
`;

const updateEntitySetting = async (attributesConfiguration: AttributeConfiguration[], targetType = ENTITY_TYPE_DATA_COMPONENT) => {
  const queryResult = await queryAsAdmin({
    query: READ_ENTITY_SETTING_QUERY_BY,
    variables: { targetType },
  });
  const entitySettingIdDataComponent = queryResult.data?.entitySettingByType.id;

  await queryAsAdmin({
    query: UPDATE_ENTITY_SETTING_QUERY,
    variables: {
      ids: [entitySettingIdDataComponent],
      input: { key: 'attributes_configuration', value: [JSON.stringify(attributesConfiguration)] },
    },
  });
  resetCacheForEntity(ENTITY_TYPE_ENTITY_SETTING);
};

describe('Create and Update Validation', () => {
  const dataComponentStixId = 'data-component--934ab9db-49a9-4adb-9f1f-823d586928c0';
  it('should validate format schema attribute at creation', async () => {
    const attributesConfiguration = JSON.stringify([{ name: 'description', mandatory: true }]); // Valid JSON format for Entity Setting
    const entitySetting = { target_type: 'Data-Component', attributes_configuration: attributesConfiguration };
    const settings: Partial<BasicStoreEntityEntitySetting> = {};
    await validateInputCreation(testContext, SYSTEM_USER, ENTITY_TYPE_ENTITY_SETTING, entitySetting, settings as BasicStoreEntityEntitySetting);
  });

  it('should validate mandatory attributes at creation', async () => {
    // With value and without default value - description
    await updateEntitySetting([{ name: 'description', mandatory: true }]);

    let dataComponent = { name: 'entity name', description: 'My beautiful description', stix_id: dataComponentStixId };
    let queryResult = await queryAsAdmin({ query: CREATE_DATA_COMPONENT_QUERY, variables: { input: dataComponent } });
    expect(queryResult.data?.dataComponentAdd.description).toEqual('My beautiful description');
    await queryAsAdmin({ query: DELETE_DATA_COMPONENT_QUERY, variables: { id: dataComponentStixId } });

    // Without value and with default value - description
    await updateEntitySetting([{ name: 'description', mandatory: true, default_values: ['test'] }]);

    dataComponent = { name: 'entity name', stix_id: dataComponentStixId, description: 'This is a schema validator test.' };
    queryResult = await queryAsAdmin({ query: CREATE_DATA_COMPONENT_QUERY, variables: { input: dataComponent } });
    expect(queryResult.data?.dataComponentAdd.description).toEqual('This is a schema validator test.');
    await queryAsAdmin({ query: DELETE_DATA_COMPONENT_QUERY, variables: { id: dataComponentStixId } });

    // With value and default value - description
    dataComponent = { name: 'entity name', description: 'description', stix_id: dataComponentStixId };
    queryResult = await queryAsAdmin({ query: CREATE_DATA_COMPONENT_QUERY, variables: { input: dataComponent } });
    expect(queryResult.data?.dataComponentAdd.description).toEqual('description');
    await queryAsAdmin({ query: DELETE_DATA_COMPONENT_QUERY, variables: { id: dataComponentStixId } });
  });
  it('should verify mandatory attributes at creation for standard users', async () => {
    await updateEntitySetting([{ name: 'description', mandatory: true }]);

    const dataComponent = { name: 'entity name', stix_id: dataComponentStixId }; // Missed description
    const queryResult = await queryAsUser(USER_EDITOR, { query: CREATE_DATA_COMPONENT_QUERY, variables: { input: dataComponent } });
    expect(queryResult.errors?.length).toBe(1);
    expect(queryResult.errors?.[0].message).toEqual('This attribute is mandatory');
    expect(queryResult.errors?.[0].extensions?.code).toEqual(VALIDATION_ERROR);
    expect((queryResult.errors?.[0].extensions?.data as any).field).toEqual('description');
  });

  it('should not verify mandatory attributes at creation for bypass users', async () => {
    await updateEntitySetting([{ name: 'description', mandatory: true }]);

    const dataComponent = { name: 'entity name', stix_id: dataComponentStixId }; // Missed description
    const queryResult = await queryAsAdminWithSuccess({ query: CREATE_DATA_COMPONENT_QUERY, variables: { input: dataComponent } });
    expect(queryResult.data?.dataComponentAdd.id).toBeDefined();
  });

  it('should validate schema at update', async () => {
    const dataComponent: EditInput[] = [{ key: 'description', value: ['description'], operation: EditOperation.Replace }];
    const dataComponentInitial = { name: 'initial name', confidence: 50 };
    const settings: Partial<BasicStoreEntityEntitySetting> = {};
    await validateInputUpdate(testContext, SYSTEM_USER, ENTITY_TYPE_DATA_COMPONENT, dataComponentInitial, dataComponent, settings as BasicStoreEntityEntitySetting);
  });

  it('should check mandatory attributes at update for standard users', async () => {
    await updateEntitySetting([{ name: 'description', mandatory: false }]);
    await queryAsUserWithSuccess(USER_EDITOR, {
      query: CREATE_DATA_COMPONENT_QUERY,
      variables: { input: { name: 'entity name', stix_id: dataComponentStixId } },
    });
    await updateEntitySetting([{ name: 'description', mandatory: true }]);

    const queryResultShouldSucceed = await queryAsUserWithSuccess(USER_EDITOR, {
      query: UPDATE_DATA_COMPONENT_QUERY,
      variables: { id: dataComponentStixId, input: { key: 'description', value: ['50'] } },
    });
    expect(queryResultShouldSucceed.data?.dataComponentFieldPatch.description).toEqual('50');

    const queryResultShouldFail = await queryAsUser(USER_EDITOR, {
      query: UPDATE_DATA_COMPONENT_QUERY,
      variables: { id: dataComponentStixId, input: { key: 'description', value: undefined } },
    });
    expect(queryResultShouldFail.errors?.length).toBe(1);
  });

  it('should not check mandatory attributes at update', async () => {
    await updateEntitySetting([{ name: 'description', mandatory: true }]);

    const queryResult = await queryAsAdminWithSuccess({
      query: UPDATE_DATA_COMPONENT_QUERY,
      variables: { id: dataComponentStixId, input: { key: 'description', value: [''] } },
    });
    expect(queryResult.data?.dataComponentFieldPatch.id).toBeDefined();
  });
  afterAll(async () => {
    await queryAsAdmin({ query: DELETE_DATA_COMPONENT_QUERY, variables: { id: dataComponentStixId } });
    await updateEntitySetting([{ name: 'description', mandatory: false }]);
  });
});

describe('Mandatory attributes when removing values', () => {
  const MALWARE_ADD_QUERY = gql`
    mutation MalwareAdd($input: MalwareAddInput!) {
      malwareAdd(input: $input) { id }
    }
  `;
  const MALWARE_EDIT_QUERY = gql`
    mutation MalwareEdit($id: ID!, $input: [EditInput]!) {
      malwareEdit(id: $id) {
        fieldPatch(input: $input) {
          id
          malware_types
          objectMarking { standard_id }
        }
      }
    }
  `;
  const MALWARE_DELETE_QUERY = gql`
    mutation MalwareDelete($id: ID!) {
      malwareEdit(id: $id) { delete }
    }
  `;
  const INCIDENT_ADD_QUERY = gql`
    mutation IncidentAdd($input: IncidentAddInput!) {
      incidentAdd(input: $input) { id }
    }
  `;
  const INCIDENT_EDIT_QUERY = gql`
    mutation IncidentEdit($id: ID!, $input: [EditInput]!) {
      incidentEdit(id: $id) {
        fieldPatch(input: $input) {
          id
          objectAssignee { id }
        }
      }
    }
  `;
  const INCIDENT_READ_QUERY = gql`
    query IncidentRead($id: String!) {
      incident(id: $id) { objectAssignee { id } }
    }
  `;
  const INCIDENT_DELETE_QUERY = gql`
    mutation IncidentDelete($id: ID!) {
      incidentEdit(id: $id) { delete }
    }
  `;
  let malwareId: string;
  let amberMalwareId: string;
  let incidentId: string;
  const editIncidentAssigneesAsEditor = (input: EditInput[]) => queryAsUser(USER_EDITOR, {
    query: INCIDENT_EDIT_QUERY,
    variables: { id: incidentId, input },
  });
  const removeAsEditor = (key: string, value: string[]) => queryAsUser(USER_EDITOR, {
    query: MALWARE_EDIT_QUERY,
    variables: { id: malwareId, input: { key, value, operation: EditOperation.Remove } },
  });
  const expectMandatoryError = (queryResult: Awaited<ReturnType<typeof queryAsUser>>, field: string) => {
    expect(queryResult.errors?.length).toBe(1);
    expect(queryResult.errors?.[0].message).toEqual('This attribute is mandatory');
    expect((queryResult.errors?.[0].extensions?.data as any).field).toEqual(field);
  };

  beforeAll(async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: MALWARE_ADD_QUERY,
      variables: { input: { name: 'Malware mandatory remove', malware_types: ['backdoor', 'bot'], objectMarking: [MARKING_TLP_CLEAR] } },
    });
    malwareId = queryResult.data?.malwareAdd.id;
    const amberResult = await queryAsAdminWithSuccess({
      query: MALWARE_ADD_QUERY,
      variables: { input: { name: 'Malware mandatory remove amber', malware_types: ['backdoor'], objectMarking: [MARKING_TLP_AMBER] } },
    });
    amberMalwareId = amberResult.data?.malwareAdd.id;
    await updateEntitySetting([{ name: 'malware_types', mandatory: true }, { name: 'objectMarking', mandatory: true }], ENTITY_TYPE_MALWARE);
    const incidentResult = await queryAsAdminWithSuccess({
      query: INCIDENT_ADD_QUERY,
      variables: { input: { name: 'Incident mandatory remove refs', objectAssignee: [ADMIN_USER.id, USER_EDITOR.id] } },
    });
    incidentId = incidentResult.data?.incidentAdd.id;
    await updateEntitySetting([{ name: 'objectAssignee', mandatory: true }], ENTITY_TYPE_INCIDENT);
  });

  // The removes of the same ref key add up in the write, unlike the ones of an attribute (the last one wins)
  it('should reject the removal of all the refs of a mandatory ref split in several inputs', async () => {
    const queryResult = await editIncidentAssigneesAsEditor([
      { key: 'objectAssignee', value: [ADMIN_USER.id], operation: EditOperation.Remove },
      { key: 'objectAssignee', value: [USER_EDITOR.id], operation: EditOperation.Remove },
    ]);
    expectMandatoryError(queryResult, 'objectAssignee');
  });

  it('should accept the removal of all the refs of a mandatory ref when the same patch adds one', async () => {
    const queryResult = await editIncidentAssigneesAsEditor([
      { key: 'objectAssignee', value: [ADMIN_USER.id, USER_EDITOR.id], operation: EditOperation.Remove },
      { key: 'objectAssignee', value: [USER_PARTICIPATE.id], operation: EditOperation.Add },
    ]);
    expect(queryResult.errors).toBeUndefined();
    expect(queryResult.data?.incidentEdit.fieldPatch.objectAssignee).toHaveLength(1);
  });

  it('should reject the removal of the last ref when the same patch replaces it by itself', async () => {
    const queryResult = await editIncidentAssigneesAsEditor([
      { key: 'objectAssignee', value: [USER_PARTICIPATE.id], operation: EditOperation.Replace },
      { key: 'objectAssignee', value: [USER_PARTICIPATE.id], operation: EditOperation.Remove },
    ]);
    expectMandatoryError(queryResult, 'objectAssignee');
  });

  it('should reject the removal of the last ref when the same patch only adds an unknown ref', async () => {
    const queryResult = await editIncidentAssigneesAsEditor([
      { key: 'objectAssignee', value: [USER_PARTICIPATE.id], operation: EditOperation.Remove },
      { key: 'objectAssignee', value: ['a1b2c3d4-0000-4000-8000-000000000000'], operation: EditOperation.Add },
    ]);
    expectMandatoryError(queryResult, 'objectAssignee');
  });

  it('should reject the removal of the last marking when the same patch adds it back', async () => {
    const queryResult = await queryAsUser(USER_EDITOR, {
      query: MALWARE_EDIT_QUERY,
      variables: {
        id: malwareId,
        input: [
          { key: 'objectMarking', value: [MARKING_TLP_CLEAR], operation: EditOperation.Remove },
          { key: 'objectMarking', value: [MARKING_TLP_CLEAR], operation: EditOperation.Add },
        ],
      },
    });
    expectMandatoryError(queryResult, 'objectMarking');
  });

  // The write drops the lower-ranked marking of the same type, so nothing is left once AMBER is removed
  it('should reject the removal of the last marking when the same patch only adds a lower-ranked one', async () => {
    const queryResult = await queryAsUser(USER_EDITOR, {
      query: MALWARE_EDIT_QUERY,
      variables: {
        id: amberMalwareId,
        input: [
          { key: 'objectMarking', value: [MARKING_TLP_AMBER], operation: EditOperation.Remove },
          { key: 'objectMarking', value: [MARKING_TLP_GREEN], operation: EditOperation.Add },
        ],
      },
    });
    expectMandatoryError(queryResult, 'objectMarking');
  });

  it('should accept the removal of some values of a mandatory attribute', async () => {
    const queryResult = await removeAsEditor('malware_types', ['bot']);
    expect(queryResult.errors).toBeUndefined();
    expect(queryResult.data?.malwareEdit.fieldPatch.malware_types).toEqual(['backdoor']);
  });

  it('should reject the removal of the last value of a mandatory attribute', async () => {
    expectMandatoryError(await removeAsEditor('malware_types', ['backdoor']), 'malware_types');
  });

  it('should reject the removal of the last ref of a mandatory ref', async () => {
    expectMandatoryError(await removeAsEditor('objectMarking', [MARKING_TLP_CLEAR]), 'objectMarking');
  });

  it('should accept the removal of the last value for a user allowed to bypass the mandatory attributes', async () => {
    const queryResult = await queryAsAdminWithSuccess({
      query: MALWARE_EDIT_QUERY,
      variables: { id: malwareId, input: { key: 'malware_types', value: ['backdoor'], operation: EditOperation.Remove } },
    });
    expect(queryResult.data?.malwareEdit.fieldPatch.malware_types ?? []).toEqual([]);
  });

  it('should accept the removal of the last ref when the same patch added another one before a replace', async () => {
    const queryResult = await editIncidentAssigneesAsEditor([
      { key: 'objectAssignee', value: [ADMIN_USER.id], operation: EditOperation.Add },
      { key: 'objectAssignee', value: [], operation: EditOperation.Replace },
      { key: 'objectAssignee', value: [USER_PARTICIPATE.id], operation: EditOperation.Remove },
    ]);
    expect(queryResult.errors).toBeUndefined();
    const stored = await queryAsAdminWithSuccess({ query: INCIDENT_READ_QUERY, variables: { id: incidentId } });
    expect(stored.data?.incident.objectAssignee.map((assignee: { id: string }) => assignee.id)).toEqual([ADMIN_USER.id]);
  });

  // Both requests read [A, B], then wait for the lock one after the other: the second one must see what the first one left
  it('should accept only one of two concurrent removals that would empty a mandatory ref together', async () => {
    const incidentResult = await queryAsAdminWithSuccess({
      query: INCIDENT_ADD_QUERY,
      variables: { input: { name: 'Incident mandatory remove race', objectAssignee: [ADMIN_USER.id, USER_EDITOR.id] } },
    });
    const raceIncidentId = incidentResult.data?.incidentAdd.id;
    try {
      const results = await Promise.all([ADMIN_USER.id, USER_EDITOR.id].map((assigneeId) => queryAsUser(USER_EDITOR, {
        query: INCIDENT_EDIT_QUERY,
        variables: { id: raceIncidentId, input: [{ key: 'objectAssignee', value: [assigneeId], operation: EditOperation.Remove }] },
      })));
      const accepted = results.filter((result) => !result.errors);
      const rejected = results.filter((result) => result.errors);
      expect(accepted).toHaveLength(1);
      expect(accepted[0].data?.incidentEdit.fieldPatch.objectAssignee).toHaveLength(1);
      expect(rejected).toHaveLength(1);
      expectMandatoryError(rejected[0], 'objectAssignee');
    } finally {
      await queryAsAdmin({ query: INCIDENT_DELETE_QUERY, variables: { id: raceIncidentId } });
    }
  });

  // A remove on a single-value attribute clears it with no value or with its current value only
  describe('on a single-value attribute', () => {
    const INCIDENT_SEVERITY_EDIT_QUERY = gql`
      mutation IncidentSeverityEdit($id: ID!, $input: [EditInput]!) {
        incidentEdit(id: $id) {
          fieldPatch(input: $input) { id ... on Incident { severity } }
        }
      }
    `;
    const INCIDENT_SEVERITY_READ_QUERY = gql`
      query IncidentSeverity($id: String!) {
        incident(id: $id) { id severity }
      }
    `;
    let incidentId: string;
    const removeSeverityRequest = (value: string[]) => ({
      query: INCIDENT_SEVERITY_EDIT_QUERY,
      variables: { id: incidentId, input: { key: 'severity', value, operation: EditOperation.Remove } },
    });
    const removeSeverity = (value: string[]) => queryAsUser(USER_EDITOR, removeSeverityRequest(value));
    const readSeverity = async () => (await queryAsAdminWithSuccess({ query: INCIDENT_SEVERITY_READ_QUERY, variables: { id: incidentId } })).data?.incident.severity;

    beforeAll(async () => {
      const created = await queryAsAdminWithSuccess({ query: INCIDENT_ADD_QUERY, variables: { input: { name: 'Incident mandatory remove severity', severity: 'high' } } });
      incidentId = created.data?.incidentAdd.id;
      await updateEntitySetting([{ name: 'severity', mandatory: true }], ENTITY_TYPE_INCIDENT);
    });

    it('should reject the removal of the current value of a mandatory single-value attribute', async () => {
      expectMandatoryError(await removeSeverity(['high']), 'severity');
      expect(await readSeverity()).toEqual('high');
    });

    it('should reject the removal without value of a mandatory single-value attribute', async () => {
      expectMandatoryError(await removeSeverity([]), 'severity');
      expect(await readSeverity()).toEqual('high');
    });

    it('should accept the removal of another value of a mandatory single-value attribute, with no change', async () => {
      expect((await removeSeverity(['low'])).errors).toBeUndefined();
      expect(await readSeverity()).toEqual('high');
    });

    // The request check reads the last input only: the value the inputs leave together is checked
    it('should reject the inputs that leave a mandatory single-value attribute empty before the removal of another value', async () => {
      const patchSeverity = (input: { key: string; value: (string | null)[]; operation: EditOperation }[]) => queryAsUser(USER_EDITOR, {
        query: INCIDENT_SEVERITY_EDIT_QUERY,
        variables: { id: incidentId, input },
      });
      const remove = { key: 'severity', value: ['low'], operation: EditOperation.Remove };
      expectMandatoryError(await patchSeverity([{ key: 'severity', value: [null], operation: EditOperation.Replace }, remove]), 'severity');
      expectMandatoryError(await patchSeverity([{ key: 'severity', value: [''], operation: EditOperation.Replace }, remove]), 'severity');
      expectMandatoryError(await patchSeverity([{ key: 'severity', value: [null], operation: EditOperation.Replace }]), 'severity');
      expectMandatoryError(await patchSeverity([{ key: 'severity', value: [''], operation: EditOperation.Replace }]), 'severity');
      expect(await readSeverity()).toEqual('high');
    });

    it('should clear a mandatory single-value attribute for a user allowed to bypass the mandatory attributes', async () => {
      await queryAsAdminWithSuccess(removeSeverityRequest(['high']));
      expect(await readSeverity()).toBeNull();
    });

    afterAll(async () => {
      await updateEntitySetting([], ENTITY_TYPE_INCIDENT);
      await queryAsAdmin({ query: INCIDENT_DELETE_QUERY, variables: { id: incidentId } });
    });
  });

  afterAll(async () => {
    await updateEntitySetting([], ENTITY_TYPE_MALWARE);
    await queryAsAdmin({ query: MALWARE_DELETE_QUERY, variables: { id: malwareId } });
    await queryAsAdmin({ query: MALWARE_DELETE_QUERY, variables: { id: amberMalwareId } });
    await updateEntitySetting([], ENTITY_TYPE_INCIDENT);
    await queryAsAdmin({ query: INCIDENT_DELETE_QUERY, variables: { id: incidentId } });
  });
});
