import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { queryAsAdmin, queryAsAdminWithSuccess } from '../../utils/testQueryHelper';
import { EditOperation } from '../../../src/generated/graphql';
import { FROM_START_STR } from '../../../src/utils/format';

const INCIDENT_ADD_QUERY = gql`
  mutation IncidentAdd($input: IncidentAddInput!) {
    incidentAdd(input: $input) { id }
  }
`;
const INCIDENT_EDIT_QUERY = gql`
  mutation IncidentEdit($id: ID!, $input: [EditInput]!) {
    incidentEdit(id: $id) {
      fieldPatch(input: $input) { id }
    }
  }
`;
const INCIDENT_READ_QUERY = gql`
  query Incident($id: String!) {
    incident(id: $id) { id severity first_seen x_opencti_score }
  }
`;
const INCIDENT_DELETE_QUERY = gql`
  mutation IncidentDelete($id: ID!) {
    incidentEdit(id: $id) { delete }
  }
`;

// A remove on a single-value attribute clears it without a value, or with its current value; another value changes nothing
describe('Remove on a single-value attribute', () => {
  let incidentId: string;
  const remove = (key: string, value: string[]) => queryAsAdminWithSuccess({
    query: INCIDENT_EDIT_QUERY,
    variables: { id: incidentId, input: { key, value, operation: EditOperation.Remove } },
  });
  const set = (key: string, value: string[]) => queryAsAdminWithSuccess({
    query: INCIDENT_EDIT_QUERY,
    variables: { id: incidentId, input: { key, value, operation: EditOperation.Replace } },
  });
  const read = async () => (await queryAsAdminWithSuccess({ query: INCIDENT_READ_QUERY, variables: { id: incidentId } })).data?.incident;

  beforeAll(async () => {
    const created = await queryAsAdminWithSuccess({
      query: INCIDENT_ADD_QUERY,
      variables: { input: { name: 'Incident remove single value', severity: 'high', first_seen: '2026-10-14T00:00:00.000Z', x_opencti_score: 50 } },
    });
    incidentId = created.data?.incidentAdd.id;
  });

  it('should keep the value on the removal of another value', async () => {
    await remove('severity', ['low']);
    expect((await read()).severity).toEqual('high');
    await remove('first_seen', ['2025-01-01T00:00:00.000Z']);
    expect(new Date((await read()).first_seen).toISOString()).toEqual('2026-10-14T00:00:00.000Z');
    await remove('x_opencti_score', ['20']);
    expect((await read()).x_opencti_score).toEqual(50);
  });

  it('should clear the value on the removal of the current value', async () => {
    await remove('severity', ['high']);
    expect((await read()).severity).toBeNull();
    // A date is compared as a date, a cleared start date is the start limit
    await remove('first_seen', ['2026-10-14T02:00:00+02:00']);
    expect(new Date((await read()).first_seen).toISOString()).toEqual(FROM_START_STR);
    // A number is compared as a number
    await remove('x_opencti_score', ['50']);
    expect((await read()).x_opencti_score).toBeNull();
  });

  it('should clear the value on a removal without value', async () => {
    await set('severity', ['medium']);
    await remove('severity', []);
    expect((await read()).severity).toBeNull();
    // As the Update entities panel does to clear a start date
    await set('first_seen', ['2026-10-14T00:00:00.000Z']);
    await remove('first_seen', []);
    expect(new Date((await read()).first_seen).toISOString()).toEqual(FROM_START_STR);
  });

  afterAll(async () => {
    await queryAsAdmin({ query: INCIDENT_DELETE_QUERY, variables: { id: incidentId } });
  });
});
