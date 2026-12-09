import { APIRequestContext } from '@playwright/test';
import { executeGraphql } from './query-utils';

/**
 * GraphQL fixtures for the request access e2e spec. Request access needs the platform organization,
 * a validator group and (here) the request access workflow of Case-Rfi: `snapshotRequestAccessSetup`
 * records the three before the spec changes them, and returns the function that puts them back.
 */

interface Named { id: string; name: string }
interface Connection<T> { edges: { node: T }[] }

export const getOrganizationIds = async <N extends string>(request: APIRequestContext, names: N[]): Promise<Record<N, string>> => {
  const { organizations } = await executeGraphql<{ organizations: Connection<Named> }>(
    request,
    'Read organizations',
    'query FixtureOrganizations { organizations(first: 500) { edges { node { id name } } } }',
  );
  return Object.fromEntries(names.map((name) => {
    const organization = organizations.edges.find(({ node }) => node.name === name);
    if (!organization) throw new Error(`Organization "${name}" not found`);
    return [name, organization.node.id];
  })) as Record<N, string>;
};

const readSettings = async (request: APIRequestContext) => {
  const { settings } = await executeGraphql<{ settings: { id: string; platform_organization: { id: string } | null } }>(
    request,
    'Read the settings',
    'query FixtureSettings { settings { id platform_organization { id } } }',
  );
  return settings;
};

/** `null` removes the platform organization. */
export const setPlatformOrganization = async (request: APIRequestContext, organizationId: string | null) => {
  const { id } = await readSettings(request);
  await executeGraphql(
    request,
    'Set the platform organization',
    'mutation FixturePlatformOrganization($id: ID!, $input: [EditInput]!) { settingsEdit(id: $id) { fieldPatch(input: $input) { id } } }',
    { id, input: [{ key: 'platform_organization', value: organizationId ? [organizationId] : [] }] },
  );
};

const readValidatorGroupIds = async (request: APIRequestContext) => {
  const { subType } = await executeGraphql<{ subType: { settings: { requestAccessConfiguration: { approval_admin: Named[] | null } | null } } }>(
    request,
    'Read the request access validator group',
    'query FixtureRequestAccessConfiguration { subType(id: "Case-Rfi") { settings { requestAccessConfiguration { approval_admin { id name } } } } }',
  );
  return (subType.settings.requestAccessConfiguration?.approval_admin ?? []).map(({ id }) => id);
};

export const setValidatorGroups = (request: APIRequestContext, groupIds: string[]) => executeGraphql(
  request,
  'Set the request access validator group',
  'mutation FixtureRequestAccessConfigure($input: RequestAccessConfigureInput!) { requestAccessConfigure(input: $input) { id } }',
  { input: { approval_admin: groupIds } },
);

const hasRequestAccessWorkflow = async (request: APIRequestContext) => {
  const { workflowDefinition } = await executeGraphql<{ workflowDefinition: { id: string } | null }>(
    request,
    'Read the request access workflow',
    'query FixtureRequestAccessWorkflow { workflowDefinition(entityType: "Case-Rfi", scope: REQUEST_ACCESS) { id } }',
  );
  return !!workflowDefinition;
};

/** Migrates the legacy request access statuses (NEW, APPROVED, DECLINED) into a published workflow. */
export const migrateRequestAccessWorkflow = (request: APIRequestContext) => executeGraphql(
  request,
  'Migrate the request access workflow',
  'mutation FixtureRequestAccessMigrate { workflowMigrate(entityType: "Case-Rfi", scope: REQUEST_ACCESS, publish: true) { id } }',
);

/** Removes the request access workflow: request access goes back to its legacy statuses. */
export const deleteRequestAccessWorkflow = (request: APIRequestContext) => executeGraphql(
  request,
  'Delete the request access workflow',
  'mutation FixtureRequestAccessWorkflowDelete { workflowDefinitionDelete(entityType: "Case-Rfi", scope: REQUEST_ACCESS) { id } }',
);

export const snapshotRequestAccessSetup = async (request: APIRequestContext) => {
  const platformOrganizationId = (await readSettings(request)).platform_organization?.id ?? null;
  const validatorGroupIds = await readValidatorGroupIds(request);
  const hadWorkflow = await hasRequestAccessWorkflow(request);
  return async () => {
    if (!hadWorkflow) await deleteRequestAccessWorkflow(request).catch(() => undefined);
    await setValidatorGroups(request, validatorGroupIds).catch(() => undefined);
    await setPlatformOrganization(request, platformOrganizationId);
  };
};

export const createMalware = async (request: APIRequestContext, name: string) => {
  const { malwareAdd } = await executeGraphql<{ malwareAdd: { id: string } }>(
    request,
    'Create a malware',
    'mutation FixtureMalwareAdd($input: MalwareAddInput!) { malwareAdd(input: $input) { id } }',
    { input: { name } },
  );
  return malwareAdd.id;
};

export const deleteMalware = (request: APIRequestContext, id: string) => executeGraphql(
  request,
  'Delete a malware',
  'mutation FixtureMalwareDelete($id: ID!) { stixDomainObjectEdit(id: $id) { delete } }',
  { id },
);

/** Whether the user of `request` can read the entity: an entity it cannot access reads as null. */
export const canRead = async (request: APIRequestContext, id: string) => {
  const { stixDomainObject } = await executeGraphql<{ stixDomainObject: { id: string } | null }>(
    request,
    'Read an entity',
    'query FixtureCanRead($id: String!) { stixDomainObject(id: $id) { id } }',
    { id },
  );
  return !!stixDomainObject;
};

/** The RFIs a request access created on the entity named `entityName` (the RFI name carries it). */
export const findRequestAccessRfiIds = async (request: APIRequestContext, entityName: string) => {
  const { caseRfis } = await executeGraphql<{ caseRfis: Connection<Named> }>(
    request,
    'Read the request access RFIs',
    'query FixtureRequestAccessRfis($search: String) { caseRfis(search: $search, first: 50) { edges { node { id name } } } }',
    { search: entityName },
  );
  return caseRfis.edges.map(({ node }) => node).filter(({ name }) => name.includes(entityName)).map(({ id }) => id);
};

export const deleteCaseRfi = (request: APIRequestContext, id: string) => executeGraphql(
  request,
  'Delete an RFI',
  'mutation FixtureCaseRfiDelete($id: ID!) { caseRfiDelete(id: $id) }',
  { id },
);
