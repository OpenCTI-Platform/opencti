import { APIRequestContext } from '@playwright/test';
import { executeGraphql } from './query-utils';
import { byName, Connection, Named } from './workflow.data';

/**
 * GraphQL fixtures for the request access e2e spec. Request access needs the platform organization,
 * a validator group and (here) the request access workflow of Case-Rfi: `snapshotRequestAccessSetup`
 * records the first two (and the approved / declined statuses) before the spec changes them, and returns the functions that put them back.
 * The spec migrates the workflow itself, only on a platform that has none, and deletes it after.
 */

export const getOrganizationIds = async <N extends string>(request: APIRequestContext, names: N[]): Promise<Record<N, string>> => {
  const { organizations } = await executeGraphql<{ organizations: Connection<Named> }>(
    request,
    'Read organizations',
    'query FixtureOrganizations { organizations(first: 500) { edges { node { id name } } } }',
  );
  return byName(organizations.edges.map(({ node }) => node), names, 'Organization') as Record<N, string>;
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

/** The validator groups and the approved / declined status templates the request access is configured with. */
const readRequestAccessConfiguration = async (request: APIRequestContext) => {
  const { subType } = await executeGraphql<{ subType: { settings: { requestAccessConfiguration: {
    approval_admin: Named[] | null;
    approved_status: { template: { id: string } | null } | null;
    declined_status: { template: { id: string } | null } | null;
  } | null; }; }; }>(
    request,
    'Read the request access configuration',
    'query FixtureRequestAccessConfiguration { subType(id: "Case-Rfi") { settings { requestAccessConfiguration { approval_admin { id name } approved_status { template { id } } declined_status { template { id } } } } } }',
  );
  const configuration = subType.settings.requestAccessConfiguration;
  return {
    approval_admin: (configuration?.approval_admin ?? []).map(({ id }) => id),
    approved_status_id: configuration?.approved_status?.template?.id,
    declined_status_id: configuration?.declined_status?.template?.id,
  };
};

export const setValidatorGroups = (request: APIRequestContext, groupIds: string[]) => executeGraphql(
  request,
  'Set the request access validator group',
  'mutation FixtureRequestAccessConfigure($input: RequestAccessConfigureInput!) { requestAccessConfigure(input: $input) { id } }',
  { input: { approval_admin: groupIds } },
);

/** Migrates the legacy request access statuses (NEW, APPROVED, DECLINED) into a published workflow. */
export const migrateRequestAccessWorkflow = (request: APIRequestContext) => executeGraphql(
  request,
  'Migrate the request access workflow',
  'mutation FixtureRequestAccessMigrate { workflowMigrate(entityType: "Case-Rfi", scope: REQUEST_ACCESS, publish: true) { id } }',
);

export const snapshotRequestAccessSetup = async (request: APIRequestContext) => {
  const platformOrganizationId = (await readSettings(request)).platform_organization?.id ?? null;
  const configuration = await readRequestAccessConfiguration(request);
  // Publishing the migrated workflow moves the approved / declined statuses to its own: put the legacy ones back.
  const restoreConfiguration = () => executeGraphql(
    request,
    'Restore the request access configuration',
    'mutation FixtureRequestAccessRestore($input: RequestAccessConfigureInput!) { requestAccessConfigure(input: $input) { id } }',
    { input: configuration },
  );
  return { restoreConfiguration, restorePlatformOrganization: () => setPlatformOrganization(request, platformOrganizationId) };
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
