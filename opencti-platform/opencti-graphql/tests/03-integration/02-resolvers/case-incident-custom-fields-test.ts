import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import gql from 'graphql-tag';
import { queryAsAdmin } from '../../utils/testQueryHelper';
import * as enterpriseEdition from '../../../src/enterprise-edition/ee';

const CUSTOM_FIELD_ADD_QUERY = gql`
  mutation CustomFieldDefinitionAddForCaseIncidentTest($input: CustomFieldDefinitionAddInput!) {
    customFieldDefinitionAdd(input: $input) {
      id
      name
      label
    }
  }
`;

const CUSTOM_FIELD_ADD_ENTITY_TYPE_QUERY = gql`
  mutation CustomFieldDefinitionAddEntityTypeForCaseIncidentTest($id: ID!, $entityType: String!, $mandatory: Boolean!) {
    customFieldDefinitionAddEntityType(id: $id, entityType: $entityType, mandatory: $mandatory) {
      id
    }
  }
`;

const CUSTOM_FIELD_DELETE_QUERY = gql`
  mutation CustomFieldDefinitionDeleteForCaseIncidentTest($id: ID!) {
    customFieldDefinitionDelete(id: $id)
  }
`;

const CASE_INCIDENT_ADD_QUERY = gql`
  mutation CaseIncidentAddForCustomFieldTest($input: CaseIncidentAddInput!) {
    caseIncidentAdd(input: $input) {
      id
      standard_id
      name
      customFieldValues {
        field_id
        field_name
        int_value
      }
    }
  }
`;

const CASE_INCIDENT_READ_QUERY = gql`
  query CaseIncidentReadForCustomFieldTest($id: String!) {
    caseIncident(id: $id) {
      id
      name
      customFieldValues {
        field_id
        field_name
        int_value
      }
    }
  }
`;

const CASE_INCIDENT_FIELD_PATCH_QUERY = gql`
  mutation CaseIncidentFieldPatchForCustomFieldTest($id: ID!, $input: [EditInput]!) {
    stixDomainObjectEdit(id: $id) {
      fieldPatch(input: $input) {
        id
        ... on CaseIncident {
          customFieldValues {
            field_id
            field_name
            int_value
          }
        }
      }
    }
  }
`;

const CASE_INCIDENT_DELETE_QUERY = gql`
  mutation CaseIncidentDeleteForCustomFieldTest($id: ID!) {
    caseIncidentDelete(id: $id)
  }
`;

// Managing the custom field definitions is an Enterprise Edition feature
beforeAll(() => {
  vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
});
afterAll(() => {
  vi.restoreAllMocks();
});

describe('Custom fields wired on Case-Incident', () => {
  let customFieldId: string;
  let customFieldName: string;
  let caseIncidentId: string;

  it('should create an integer custom field definition attached to Case-Incident', async () => {
    const addResult = await queryAsAdmin({
      query: CUSTOM_FIELD_ADD_QUERY,
      variables: {
        input: {
          name: 'x_opencti_cf_test_case_incident_score',
          label: 'Test Case Incident Score',
          description: 'Test Case Incident Score description',
          field_type: 'integer',
          min_value: 0,
          max_value: 100,
        },
      },
    });
    expect(addResult.errors).toBeUndefined();
    expect(addResult.data).not.toBeNull();
    customFieldId = addResult.data?.customFieldDefinitionAdd.id;
    customFieldName = addResult.data?.customFieldDefinitionAdd.name;
    expect(customFieldId).toBeDefined();

    const attachResult = await queryAsAdmin({
      query: CUSTOM_FIELD_ADD_ENTITY_TYPE_QUERY,
      variables: { id: customFieldId, entityType: 'Case-Incident', mandatory: false },
    });
    expect(attachResult.errors).toBeUndefined();
  });

  it('should set the custom field value when creating a Case-Incident', async () => {
    const createResult = await queryAsAdmin({
      query: CASE_INCIDENT_ADD_QUERY,
      variables: {
        input: {
          name: 'Case Incident with custom field',
          customFieldValues: [
            { field_name: customFieldName, value: [42] },
          ],
        },
      },
    });
    expect(createResult.errors).toBeUndefined();
    expect(createResult.data).not.toBeNull();
    caseIncidentId = createResult.data?.caseIncidentAdd.id;
    const values = createResult.data?.caseIncidentAdd.customFieldValues;
    expect(values).toHaveLength(1);
    expect(values[0].int_value).toEqual(42);
  });

  it('should read back the custom field value on the Case-Incident', async () => {
    const readResult = await queryAsAdmin({ query: CASE_INCIDENT_READ_QUERY, variables: { id: caseIncidentId } });
    expect(readResult.errors).toBeUndefined();
    expect(readResult.data).not.toBeNull();
    const values = readResult.data?.caseIncident.customFieldValues;
    expect(values).toHaveLength(1);
    expect(values[0].field_name).toEqual(customFieldName);
    expect(values[0].int_value).toEqual(42);
  });

  it('should update the custom field value through the generic fieldPatch mutation', async () => {
    const patchResult = await queryAsAdmin({
      query: CASE_INCIDENT_FIELD_PATCH_QUERY,
      variables: {
        id: caseIncidentId,
        input: { key: 'custom_field_values', value: [{ field_id: customFieldId, field_name: customFieldName, int_value: 55 }] },
      },
    });
    expect(patchResult.errors).toBeUndefined();
    expect(patchResult.data).not.toBeNull();
    const values = patchResult.data?.stixDomainObjectEdit.fieldPatch.customFieldValues;
    expect(values).toHaveLength(1);
    expect(values[0].int_value).toEqual(55);
  });

  it('should reject an out-of-bounds custom field value on edit', async () => {
    const patchResult = await queryAsAdmin({
      query: CASE_INCIDENT_FIELD_PATCH_QUERY,
      variables: {
        id: caseIncidentId,
        input: { key: 'custom_field_values', value: [{ field_id: customFieldId, field_name: customFieldName, int_value: 999 }] },
      },
    });
    expect(patchResult.errors).toBeDefined();
  });

  // A remove carrying a value clears a single-value custom field only if it holds that value, as for the attributes
  it('should clear a single-value custom field on remove only if it holds the given value', async () => {
    const removeValue = (intValue: number | string) => queryAsAdmin({
      query: CASE_INCIDENT_FIELD_PATCH_QUERY,
      variables: {
        id: caseIncidentId,
        input: { key: 'custom_field_values', operation: 'remove', value: [{ field_name: customFieldName, int_value: intValue }] },
      },
    });
    const kept = await removeValue(12);
    expect(kept.errors).toBeUndefined();
    expect(kept.data?.stixDomainObjectEdit.fieldPatch.customFieldValues).toHaveLength(1);
    expect(kept.data?.stixDomainObjectEdit.fieldPatch.customFieldValues[0].int_value).toEqual(55);
    const cleared = await removeValue('55');
    expect(cleared.errors).toBeUndefined();
    expect(cleared.data?.stixDomainObjectEdit.fieldPatch.customFieldValues ?? []).toHaveLength(0);
  });

  it('should cleanup the Case-Incident and the custom field definition', async () => {
    const deleteCaseResult = await queryAsAdmin({ query: CASE_INCIDENT_DELETE_QUERY, variables: { id: caseIncidentId } });
    expect(deleteCaseResult.errors).toBeUndefined();
    const deleteCustomFieldResult = await queryAsAdmin({ query: CUSTOM_FIELD_DELETE_QUERY, variables: { id: customFieldId } });
    expect(deleteCustomFieldResult.errors).toBeUndefined();
  });
});

describe('Custom fields multi_select upsert on Case-Incident', () => {
  let multiSelectFieldId: string;
  let multiSelectFieldName: string;
  let caseIncidentId: string;

  const CASE_INCIDENT_MULTI_SELECT_ADD_QUERY = gql`
    mutation CaseIncidentAddForMultiSelectCustomFieldTest($input: CaseIncidentAddInput!) {
      caseIncidentAdd(input: $input) {
        id
        customFieldValues {
          field_id
          field_name
          select_values
        }
      }
    }
  `;

  const CASE_INCIDENT_MULTI_SELECT_FIELD_PATCH_QUERY = gql`
    mutation CaseIncidentFieldPatchForMultiSelectCustomFieldTest($id: ID!, $input: [EditInput]!) {
      stixDomainObjectEdit(id: $id) {
        fieldPatch(input: $input) {
          id
          ... on CaseIncident {
            customFieldValues {
              field_id
              field_name
              select_values
            }
          }
        }
      }
    }
  `;

  it('should create a multi_select custom field definition attached to Case-Incident', async () => {
    const addResult = await queryAsAdmin({
      query: CUSTOM_FIELD_ADD_QUERY,
      variables: {
        input: {
          name: 'x_opencti_cf_test_case_incident_tags',
          label: 'Test Case Incident Tags',
          description: 'Test Case Incident Tags description',
          field_type: 'multi_select',
          select_options: ['alpha', 'bravo', 'charlie'],
        },
      },
    });
    expect(addResult.errors).toBeUndefined();
    multiSelectFieldId = addResult.data?.customFieldDefinitionAdd.id;
    multiSelectFieldName = addResult.data?.customFieldDefinitionAdd.name;
    expect(multiSelectFieldId).toBeDefined();

    const attachResult = await queryAsAdmin({
      query: CUSTOM_FIELD_ADD_ENTITY_TYPE_QUERY,
      variables: { id: multiSelectFieldId, entityType: 'Case-Incident', mandatory: false },
    });
    expect(attachResult.errors).toBeUndefined();
  });

  it('should create a Case-Incident with an initial selection', async () => {
    const createResult = await queryAsAdmin({
      query: CASE_INCIDENT_MULTI_SELECT_ADD_QUERY,
      variables: {
        input: {
          name: 'Case Incident with multi_select custom field',
          customFieldValues: [
            { field_name: multiSelectFieldName, value: ['alpha'] },
          ],
        },
      },
    });
    expect(createResult.errors).toBeUndefined();
    caseIncidentId = createResult.data?.caseIncidentAdd.id;
    const values = createResult.data?.caseIncidentAdd.customFieldValues;
    expect(values).toHaveLength(1);
    expect(values[0].select_values).toEqual(['alpha']);
  });

  it('should merge (not replace) select_values when an ADD patch selects an additional option', async () => {
    const patchResult = await queryAsAdmin({
      query: CASE_INCIDENT_MULTI_SELECT_FIELD_PATCH_QUERY,
      variables: {
        id: caseIncidentId,
        input: {
          key: 'custom_field_values',
          value: [{ field_id: multiSelectFieldId, field_name: multiSelectFieldName, select_values: ['bravo'] }],
          operation: 'add',
        },
      },
    });
    expect(patchResult.errors).toBeUndefined();
    const values = patchResult.data?.stixDomainObjectEdit.fieldPatch.customFieldValues;
    expect(values).toHaveLength(1);
    expect(values[0].select_values).toEqual(expect.arrayContaining(['alpha', 'bravo']));
    expect(values[0].select_values).toHaveLength(2);
  });

  it('should find the Case-Incident with the full-text search on a custom field value', async () => {
    const SEARCH_QUERY = gql`
      query CaseIncidentsSearchByCustomFieldTest($search: String, $filters: FilterGroup) {
        caseIncidents(first: 10, search: $search, filters: $filters) { edges { node { id } } }
      }
    `;
    const filters = { mode: 'and', filterGroups: [], filters: [{ key: ['ids'], values: [caseIncidentId] }] };
    const found = await queryAsAdmin({ query: SEARCH_QUERY, variables: { search: 'bravo', filters } });
    expect(found.errors).toBeUndefined();
    expect(found.data?.caseIncidents.edges.map((edge: any) => edge.node.id)).toEqual([caseIncidentId]);
    const notFound = await queryAsAdmin({ query: SEARCH_QUERY, variables: { search: 'charlie', filters } });
    expect(notFound.data?.caseIncidents.edges).toEqual([]);
  });

  it('should cleanup the Case-Incident and the multi_select custom field definition', async () => {
    const deleteCaseResult = await queryAsAdmin({ query: CASE_INCIDENT_DELETE_QUERY, variables: { id: caseIncidentId } });
    expect(deleteCaseResult.errors).toBeUndefined();
    const deleteCustomFieldResult = await queryAsAdmin({ query: CUSTOM_FIELD_DELETE_QUERY, variables: { id: multiSelectFieldId } });
    expect(deleteCustomFieldResult.errors).toBeUndefined();
  });
});

describe('Custom fields text value full-text search on Case-Incident', () => {
  let textFieldId: string;
  let caseIncidentId: string;

  const SEARCH_QUERY = gql`
    query CaseIncidentsSearchByTextCustomFieldTest($search: String, $filters: FilterGroup) {
      caseIncidents(first: 10, search: $search, filters: $filters) { edges { node { id } } }
    }
  `;
  const searchCaseIncident = async (search: string) => {
    const filters = { mode: 'and', filterGroups: [], filters: [{ key: ['ids'], values: [caseIncidentId] }] };
    const result = await queryAsAdmin({ query: SEARCH_QUERY, variables: { search, filters } });
    expect(result.errors).toBeUndefined();
    return result.data?.caseIncidents.edges.map((edge: any) => edge.node.id);
  };

  it('should create a Case-Incident with a multi-word text custom field value', async () => {
    const addResult = await queryAsAdmin({
      query: CUSTOM_FIELD_ADD_QUERY,
      variables: {
        input: {
          name: 'x_opencti_cf_test_case_incident_note',
          label: 'Test Case Incident Note',
          description: 'Test Case Incident Note description',
          field_type: 'string',
        },
      },
    });
    expect(addResult.errors).toBeUndefined();
    textFieldId = addResult.data?.customFieldDefinitionAdd.id;
    const textFieldName = addResult.data?.customFieldDefinitionAdd.name;
    const attachResult = await queryAsAdmin({
      query: CUSTOM_FIELD_ADD_ENTITY_TYPE_QUERY,
      variables: { id: textFieldId, entityType: 'Case-Incident', mandatory: false },
    });
    expect(attachResult.errors).toBeUndefined();

    const createResult = await queryAsAdmin({
      query: CASE_INCIDENT_ADD_QUERY,
      variables: {
        input: {
          name: 'Case Incident with text custom field',
          customFieldValues: [{ field_name: textFieldName, value: ['Closing note from the vendor'] }],
        },
      },
    });
    expect(createResult.errors).toBeUndefined();
    caseIncidentId = createResult.data?.caseIncidentAdd.id;
    expect(caseIncidentId).toBeDefined();
  });

  it('should find the Case-Incident with a word of the text custom field value', async () => {
    expect(await searchCaseIncident('vendor')).toEqual([caseIncidentId]);
    expect(await searchCaseIncident('supplier')).toEqual([]);
  });

  it('should find the Case-Incident with the exact phrase of the text custom field value', async () => {
    expect(await searchCaseIncident('"closing note"')).toEqual([caseIncidentId]);
    expect(await searchCaseIncident('"note closing"')).toEqual([]);
  });

  it('should cleanup the Case-Incident and the text custom field definition', async () => {
    const deleteCaseResult = await queryAsAdmin({ query: CASE_INCIDENT_DELETE_QUERY, variables: { id: caseIncidentId } });
    expect(deleteCaseResult.errors).toBeUndefined();
    const deleteCustomFieldResult = await queryAsAdmin({ query: CUSTOM_FIELD_DELETE_QUERY, variables: { id: textFieldId } });
    expect(deleteCustomFieldResult.errors).toBeUndefined();
  });
});
