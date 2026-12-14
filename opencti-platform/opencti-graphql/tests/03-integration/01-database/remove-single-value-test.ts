import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import gql from 'graphql-tag';
import { queryAsAdmin, queryAsAdminWithSuccess } from '../../utils/testQueryHelper';
import { ADMIN_USER, testContext } from '../../utils/testQuery';
import { elUpdate } from '../../../src/database/engine';
import { storeLoadById } from '../../../src/database/middleware-loader';
import { storeLoadByIdWithRefs, updateAttributeFromLoadedWithRefs } from '../../../src/database/middleware';
import { indicatorEditField } from '../../../src/modules/indicator/indicator-domain';
import { EditOperation } from '../../../src/generated/graphql';
import { FROM_START_STR, UNTIL_END_STR } from '../../../src/utils/format';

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
const INCIDENT_EDIT_REVOKED_QUERY = gql`
  mutation IncidentEditRevoked($id: ID!, $input: [EditInput]!) {
    incidentEdit(id: $id) {
      fieldPatch(input: $input) { id revoked }
    }
  }
`;
const INCIDENT_READ_QUERY = gql`
  query Incident($id: String!) {
    incident(id: $id) { id name aliases severity first_seen last_seen x_opencti_score revoked }
  }
`;
const INDICATOR_ADD_QUERY = gql`
  mutation IndicatorAdd($input: IndicatorAddInput!) {
    indicatorAdd(input: $input) { id }
  }
`;
const INDICATOR_EDIT_QUERY = gql`
  mutation IndicatorFieldPatch($id: ID!, $input: [EditInput!]!) {
    indicatorFieldPatch(id: $id, input: $input) { id }
  }
`;
const INDICATOR_READ_QUERY = gql`
  query Indicator($id: String!) {
    indicator(id: $id) { id valid_until revoked x_opencti_detection x_opencti_score confidence decay_applied_rule { decay_revoke_score } }
  }
`;
const INDICATOR_EDIT_REVOKED_QUERY = gql`
  mutation IndicatorFieldPatchRevoked($id: ID!, $input: [EditInput!]!) {
    indicatorFieldPatch(id: $id, input: $input) { id revoked }
  }
`;
const INDICATOR_DELETE_QUERY = gql`
  mutation IndicatorDelete($id: ID!) {
    indicatorDelete(id: $id)
  }
`;
const INCIDENT_DELETE_QUERY = gql`
  mutation IncidentDelete($id: ID!) {
    incidentEdit(id: $id) { delete }
  }
`;

const OBSERVABLE_ADD_QUERY = gql`
  mutation ObservableAdd($input: IPv4AddrAddInput) {
    stixCyberObservableAdd(type: "IPv4-Addr", IPv4Addr: $input) { id }
  }
`;
const OBSERVABLE_EDIT_QUERY = gql`
  mutation ObservableEdit($id: ID!, $input: [EditInput]!) {
    stixCyberObservableEdit(id: $id) {
      fieldPatch(input: $input) { id }
    }
  }
`;
const OBSERVABLE_READ_QUERY = gql`
  query Observable($id: String!) {
    stixCyberObservable(id: $id) { id observable_value }
  }
`;
const OBSERVABLE_DELETE_QUERY = gql`
  mutation ObservableDelete($id: ID!) {
    stixCyberObservableEdit(id: $id) { delete }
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

  it('should apply successive operations on the same field in order', async () => {
    const patch = (input: { key: string; value: string[]; operation: EditOperation }[]) => queryAsAdminWithSuccess({
      query: INCIDENT_EDIT_QUERY,
      variables: { id: incidentId, input },
    });
    await set('severity', ['high']);
    await patch([
      { key: 'severity', value: ['low'], operation: EditOperation.Replace },
      { key: 'severity', value: ['high'], operation: EditOperation.Remove },
    ]);
    expect((await read()).severity).toEqual('low');
    await patch([
      { key: 'severity', value: ['medium'], operation: EditOperation.Replace },
      { key: 'severity', value: ['medium'], operation: EditOperation.Remove },
    ]);
    expect((await read()).severity).toBeNull();
  });

  // A boolean has no empty state: a remove clears it to false, the API declaring some booleans non-nullable
  it('should clear a boolean to false and keep the element readable', async () => {
    await set('revoked', ['true']);
    expect((await read()).revoked).toBe(true);
    await remove('revoked', ['true']);
    expect((await read()).revoked).toBe(false);
  });

  // The mutation response is built from the updated instance: it must hold the false that is stored
  it('should return the cleared boolean in the mutation response', async () => {
    await set('revoked', ['true']);
    const result = await queryAsAdminWithSuccess({
      query: INCIDENT_EDIT_REVOKED_QUERY,
      variables: { id: incidentId, input: { key: 'revoked', value: ['true'], operation: EditOperation.Remove } },
    });
    expect(result.data?.incidentEdit.fieldPatch.revoked).toBe(false);
  });

  it('should clear a start date without value even if the end date is in the past', async () => {
    await set('first_seen', ['2026-10-14T00:00:00.000Z']);
    await set('last_seen', ['2026-10-15T00:00:00.000Z']);
    await remove('first_seen', []);
    expect(new Date((await read()).first_seen).toISOString()).toEqual(FROM_START_STR);
  });

  it('should not fail the date range check on the removal of another start date', async () => {
    await set('first_seen', ['2026-10-14T00:00:00.000Z']);
    await remove('first_seen', ['2026-12-31T00:00:00.000Z']);
    expect(new Date((await read()).first_seen).toISOString()).toEqual('2026-10-14T00:00:00.000Z');
  });

  it('should not filter the aliases on the removal of another name', async () => {
    await queryAsAdminWithSuccess({
      query: INCIDENT_EDIT_QUERY,
      variables: { id: incidentId, input: [
        { key: 'name', value: ['Beta'], operation: EditOperation.Remove },
        { key: 'aliases', value: ['Beta'], operation: EditOperation.Add },
      ] },
    });
    const incident = await read();
    expect(incident.name).toEqual('Incident remove single value');
    expect(incident.aliases).toEqual(['Beta']);
  });

  // The caller reads the entity before the lock: a write committed in between must decide the removal, not the stale read
  it('should resolve a removal on the value held once the entity is locked', async () => {
    const stored: any = await storeLoadById(testContext, ADMIN_USER, incidentId, 'Incident');
    await elUpdate(testContext, stored._index, stored.internal_id, { doc: { severity: 'high' } });
    const readBeforeTheLock = await storeLoadByIdWithRefs(testContext, ADMIN_USER, incidentId);
    await elUpdate(testContext, stored._index, stored.internal_id, { doc: { severity: 'medium' } });
    await updateAttributeFromLoadedWithRefs(testContext, ADMIN_USER, readBeforeTheLock, [{ key: 'severity', value: ['high'], operation: EditOperation.Remove }]);
    expect((await read()).severity).toEqual('medium');
  });

  afterAll(async () => {
    await queryAsAdminWithSuccess({ query: INCIDENT_DELETE_QUERY, variables: { id: incidentId } });
  });
});

// The revoked and detection flags of an Indicator follow the valid_until that results from a remove
describe('Remove of the valid_until of an Indicator', () => {
  let indicatorId: string;
  const removeUntil = (value: string[]) => queryAsAdminWithSuccess({
    query: INDICATOR_EDIT_QUERY,
    variables: { id: indicatorId, input: { key: 'valid_until', value, operation: EditOperation.Remove } },
  });
  const read = async () => (await queryAsAdminWithSuccess({ query: INDICATOR_READ_QUERY, variables: { id: indicatorId } })).data?.indicator;

  beforeAll(async () => {
    const created = await queryAsAdminWithSuccess({
      query: INDICATOR_ADD_QUERY,
      variables: { input: {
        name: 'Indicator remove valid_until',
        pattern: "[ipv4-addr:value = '198.51.100.42']",
        pattern_type: 'stix',
        x_opencti_main_observable_type: 'IPv4-Addr',
        valid_from: new Date().toISOString(),
        x_opencti_detection: true,
      } },
    });
    indicatorId = created.data?.indicatorAdd.id;
  });

  it('should not revoke nor disable the detection on the removal of another past date', async () => {
    const before = await read();
    await removeUntil(['2020-01-01T00:00:00.000Z']);
    const indicator = await read();
    expect(indicator.valid_until).toEqual(before.valid_until);
    expect(indicator.revoked).toBe(false);
    expect(indicator.x_opencti_detection).toBe(true);
  });

  it('should not revoke on the removal without value, the valid_until is the end limit', async () => {
    await removeUntil([]);
    const indicator = await read();
    expect(new Date(indicator.valid_until).toISOString()).toEqual(UNTIL_END_STR);
    expect(indicator.revoked).toBe(false);
    expect(indicator.x_opencti_detection).toBe(true);
  });

  it('should read the valid_until of successive inputs from the value the previous one set', async () => {
    await queryAsAdminWithSuccess({
      query: INDICATOR_EDIT_QUERY,
      variables: { id: indicatorId, input: { key: 'valid_until', value: ['2030-01-01T00:00:00.000Z'], operation: EditOperation.Replace } },
    });
    // The first input is before the valid_from, the second restores the current value: nothing changes, nothing is revoked
    await queryAsAdminWithSuccess({
      query: INDICATOR_EDIT_QUERY,
      variables: { id: indicatorId, input: [
        { key: 'valid_until', value: ['2020-01-01T00:00:00.000Z'], operation: EditOperation.Replace },
        { key: 'valid_until', value: ['2030-01-01T00:00:00.000Z'], operation: EditOperation.Replace },
      ] },
    });
    const indicator = await read();
    expect(new Date(indicator.valid_until).toISOString()).toEqual('2030-01-01T00:00:00.000Z');
    expect(indicator.revoked).toBe(false);
    expect(indicator.x_opencti_detection).toBe(true);
  });

  it('should keep the score of a decaying Indicator on the removal of another score, and clear it on the removal of its score', async () => {
    const removeScore = (value: string[]) => queryAsAdminWithSuccess({
      query: INDICATOR_EDIT_QUERY,
      variables: { id: indicatorId, input: { key: 'x_opencti_score', value, operation: EditOperation.Remove } },
    });
    const before = await read();
    expect(before.decay_applied_rule).not.toBeNull();
    expect(before.x_opencti_score).toEqual(50);
    await removeScore(['20']);
    expect((await read()).x_opencti_score).toEqual(50);
    await removeScore(['50']);
    expect((await read()).x_opencti_score).toBeNull();
  });

  it('should not revoke an expired but not revoked Indicator on the removal of another date', async () => {
    const stored: any = await storeLoadById(testContext, ADMIN_USER, indicatorId, 'Indicator');
    await elUpdate(testContext, stored._index, stored.internal_id, { doc: { valid_until: '2021-01-01T00:00:00.000Z', revoked: false, x_opencti_detection: true } });
    await removeUntil(['2019-06-01T00:00:00.000Z']);
    const indicator = await read();
    expect(new Date(indicator.valid_until).toISOString()).toEqual('2021-01-01T00:00:00.000Z');
    expect(indicator.revoked).toBe(false);
    expect(indicator.x_opencti_detection).toBe(true);
  });

  // The confidence is capped to the user maximum before the successive inputs are applied: the removal of 50 keeps the capped 30
  it('should cap the confidence before applying successive inputs on it', async () => {
    const stored: any = await storeLoadById(testContext, ADMIN_USER, indicatorId, 'Indicator');
    await elUpdate(testContext, stored._index, stored.internal_id, { doc: { confidence: 20 } });
    const userCappedTo30 = { ...ADMIN_USER, effective_confidence_level: { max_confidence: 30, overrides: [] } };
    await indicatorEditField(testContext, userCappedTo30, indicatorId, [
      { key: 'confidence', value: ['50'], operation: EditOperation.Replace },
      { key: 'confidence', value: ['50'], operation: EditOperation.Remove },
    ]);
    expect((await read()).confidence).toEqual(30);
  });

  afterAll(async () => {
    await queryAsAdminWithSuccess({ query: INDICATOR_DELETE_QUERY, variables: { id: indicatorId } });
  });
});

// Clearing the revoked flag of an Indicator is a revival, as setting it to false
describe('Remove of the revoked flag of an Indicator', () => {
  let indicatorId: string;
  const patchRevoked = (operation: EditOperation, value: string[]) => queryAsAdminWithSuccess({
    query: INDICATOR_EDIT_REVOKED_QUERY,
    variables: { id: indicatorId, input: { key: 'revoked', value, operation } },
  });
  const read = async () => (await queryAsAdminWithSuccess({ query: INDICATOR_READ_QUERY, variables: { id: indicatorId } })).data?.indicator;

  beforeAll(async () => {
    const created = await queryAsAdminWithSuccess({
      query: INDICATOR_ADD_QUERY,
      variables: { input: {
        name: 'Indicator remove revoked',
        pattern: "[ipv4-addr:value = '198.51.100.43']",
        pattern_type: 'stix',
        x_opencti_main_observable_type: 'IPv4-Addr',
        valid_from: new Date().toISOString(),
        x_opencti_detection: true,
      } },
    });
    indicatorId = created.data?.indicatorAdd.id;
  });

  it('should restart the decay as the replace by false does', async () => {
    const before = await read();
    await patchRevoked(EditOperation.Replace, ['true']);
    expect((await read()).revoked).toBe(true);
    const result = await patchRevoked(EditOperation.Remove, ['true']);
    expect(result.data?.indicatorFieldPatch.revoked).toBe(false);
    const indicator = await read();
    expect(indicator.revoked).toBe(false);
    expect(indicator.x_opencti_score).toEqual(before.x_opencti_score);
  });

  afterAll(async () => {
    await queryAsAdminWithSuccess({ query: INDICATOR_DELETE_QUERY, variables: { id: indicatorId } });
  });
});

// The identifiers and the collision check of an update are computed on the value the successive inputs leave, not on each of them
describe('Successive operations on the value of an observable', () => {
  let firstId: string;
  let secondId: string;
  const readValue = async (id: string) => (await queryAsAdmin({ query: OBSERVABLE_READ_QUERY, variables: { id } })).data?.stixCyberObservable?.observable_value;

  beforeAll(async () => {
    firstId = (await queryAsAdminWithSuccess({ query: OBSERVABLE_ADD_QUERY, variables: { input: { value: '198.51.100.10' } } })).data?.stixCyberObservableAdd.id;
    secondId = (await queryAsAdminWithSuccess({ query: OBSERVABLE_ADD_QUERY, variables: { input: { value: '198.51.100.11' } } })).data?.stixCyberObservableAdd.id;
  });

  it('should do nothing when the value of another observable is set then the value restored', async () => {
    await queryAsAdminWithSuccess({
      query: OBSERVABLE_EDIT_QUERY,
      variables: { id: firstId, input: [
        { key: 'value', value: ['198.51.100.11'], operation: EditOperation.Replace },
        { key: 'value', value: ['198.51.100.10'], operation: EditOperation.Replace },
      ] },
    });
    expect(await readValue(firstId)).toEqual('198.51.100.10');
    expect(await readValue(secondId)).toEqual('198.51.100.11');
  });

  afterAll(async () => {
    await queryAsAdmin({ query: OBSERVABLE_DELETE_QUERY, variables: { id: firstId } });
    await queryAsAdmin({ query: OBSERVABLE_DELETE_QUERY, variables: { id: secondId } });
  });
});

const VULNERABILITY_ADD_QUERY = gql`
  mutation VulnerabilityAdd($input: VulnerabilityAddInput!) {
    vulnerabilityAdd(input: $input) { id }
  }
`;
const VULNERABILITY_EDIT_QUERY = gql`
  mutation VulnerabilityEdit($id: ID!, $input: [EditInput]!) {
    vulnerabilityEdit(id: $id) {
      fieldPatch(input: $input) { id }
    }
  }
`;
const VULNERABILITY_READ_QUERY = gql`
  query Vulnerability($id: String!) {
    vulnerability(id: $id) { id x_opencti_cvss_vector_string x_opencti_cvss_attack_vector x_opencti_cvss_base_score x_opencti_cvss_base_severity }
  }
`;
const VULNERABILITY_DELETE_QUERY = gql`
  mutation VulnerabilityDelete($id: ID!) {
    vulnerabilityEdit(id: $id) { delete }
  }
`;

// The CVSS fields derived from a vector, a vector part or a base score follow the value a remove leaves
describe('Remove on a CVSS field of a Vulnerability', () => {
  let vulnerabilityId: string;
  const remove = (key: string, value: string[]) => queryAsAdminWithSuccess({
    query: VULNERABILITY_EDIT_QUERY,
    variables: { id: vulnerabilityId, input: { key, value, operation: EditOperation.Remove } },
  });
  const read = async () => (await queryAsAdminWithSuccess({ query: VULNERABILITY_READ_QUERY, variables: { id: vulnerabilityId } })).data?.vulnerability;

  beforeAll(async () => {
    const created = await queryAsAdminWithSuccess({
      query: VULNERABILITY_ADD_QUERY,
      variables: { input: { name: 'CVE-2026-20951', x_opencti_cvss_vector_string: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' } },
    });
    vulnerabilityId = created.data?.vulnerabilityAdd.id;
  });

  it('should not rewrite the derived fields on the removal of another value', async () => {
    const before = await read();
    await remove('x_opencti_cvss_vector_string', ['CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:L/A:L']);
    await remove('x_opencti_cvss_attack_vector', ['LOCAL']);
    await remove('x_opencti_cvss_base_score', ['5']);
    expect(await read()).toEqual(before);
  });

  afterAll(async () => {
    await queryAsAdminWithSuccess({ query: VULNERABILITY_DELETE_QUERY, variables: { id: vulnerabilityId } });
  });
});
