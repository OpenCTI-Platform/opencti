import * as R from 'ramda';
import { FilterMode, type GroupsMappingInput, type OrganizationsMappingInput } from '../../generated/graphql';
import { fullEntitiesList } from '../../database/middleware-loader';
import conf from '../../config/conf';
import { generateStandardId } from '../../schema/identifier';
import { ENTITY_TYPE_GROUP } from '../../schema/internalObject';
import type { BasicStoreEntity } from '../../types/store';
import type { BasicStoreSettings } from '../../types/settings';
import type { AuthContext, AuthUser } from '../../types/user';
import { configImportReasonValue } from '../configImport/configImport-utils';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../organization/organization-types';
import type { BasicStoreEntityAuthenticationProvider } from './authenticationProvider-types';
import { isLocalAuthForcedEnabledFromEnv } from './providers-configuration';

export const AUTHENTICATION_ENV_MANAGED_REASON = 'Authentication is managed by the environment variables of the platform';
export const AUTHENTICATION_LOCKOUT_REASON = 'Refused: no login method would be left on the platform';

interface AuthenticationMapping {
  groups_mapping: GroupsMappingInput;
  organizations_mapping: OrganizationsMappingInput;
}

// Bundles hold null, false or nothing for the same unset value
export const normalizeAuthenticationValue = (value: unknown): unknown => {
  if (Array.isArray(value)) {
    return value.map(normalizeAuthenticationValue);
  }
  if (value && typeof value === 'object') {
    return Object.fromEntries(Object.entries(value)
      .map(([key, entry]) => [key, normalizeAuthenticationValue(entry)] as const)
      .filter(([, entry]) => entry !== null && entry !== undefined && entry !== '' && entry !== false && !(Array.isArray(entry) && entry.length === 0)));
  }
  return value;
};

export const isSameAuthenticationValue = (left: unknown, right: unknown) => R.equals(normalizeAuthenticationValue(left), normalizeAuthenticationValue(right));

const groupStandardIdOf = (name: string): string => generateStandardId(ENTITY_TYPE_GROUP, { name });
const organizationStandardIdOf = (name: string): string => generateStandardId(ENTITY_TYPE_IDENTITY_ORGANIZATION, { name, identity_class: 'organization' });

const findByStandardIds = async (context: AuthContext, user: AuthUser, type: string, ids: string[]) => {
  if (ids.length === 0) {
    return new Map<string, BasicStoreEntity>();
  }
  const filters = { mode: FilterMode.And, filters: [{ key: ['standard_id'], values: R.uniq(ids) }], filterGroups: [] };
  const entities = await fullEntitiesList<BasicStoreEntity>(context, user, [type], { filters });
  return new Map(entities.map((entity) => [entity.standard_id as string, entity]));
};

const mappedGroupNames = (mapping?: Partial<GroupsMappingInput> | null) => R.uniq([
  ...(mapping?.default_groups ?? []),
  ...(mapping?.groups_mapping ?? []).map(({ platform }) => platform),
]).filter((name) => !!name?.trim());

const mappedOrganizationNames = (mapping: OrganizationsMappingInput) => R.uniq([
  ...mapping.default_organizations,
  ...mapping.organizations_mapping.map(({ platform }) => platform),
]).filter((name) => !!name?.trim());

// The groups of this platform that each mapping names, by standard id: the ones exported with it
export const findMappedGroupIds = async (context: AuthContext, user: AuthUser, mappings: (Partial<GroupsMappingInput> | null | undefined)[]) => {
  const idsByMapping = mappings.map((mapping) => mappedGroupNames(mapping).map(groupStandardIdOf));
  const found = await findByStandardIds(context, user, ENTITY_TYPE_GROUP, idsByMapping.flat());
  return idsByMapping.map((ids) => R.uniq(ids).filter((id) => found.has(id)));
};

const missingReason = (prefix: string, names: string[]) => (names.length > 0 ? `${prefix}: ${configImportReasonValue(names.join(', '))}` : undefined);

// The login finds the groups by their exact name: a group the same import writes under another name (a copy) is named as it is written
export const resolveAuthenticationMapping = async <T extends AuthenticationMapping>(
  context: AuthContext,
  user: AuthUser,
  configuration: T,
  { groupTargets, groupNames: plannedGroupNames, dryRun }: { groupTargets?: Map<string, string | null>; groupNames?: Map<string, string>; dryRun: boolean },
): Promise<{ configuration: T; reasons: (string | undefined)[] }> => {
  const { groups_mapping: groupsMapping, organizations_mapping: organizationsMapping } = configuration;
  const groupNames = mappedGroupNames(groupsMapping);
  const targetOf = (name: string) => {
    const id = groupStandardIdOf(name);
    return groupTargets?.has(id) ? groupTargets.get(id) as string | null : id;
  };
  const groups = await findByStandardIds(context, user, ENTITY_TYPE_GROUP, groupNames.map(targetOf).filter((id): id is string => id !== null));
  const isPlanned = (name: string) => dryRun && typeof groupTargets?.get(groupStandardIdOf(name)) === 'string';
  // A copy a dry run plans is not written yet: it gets the name the group import plans for it
  const writtenName = (name: string) => groups.get(targetOf(name) ?? '')?.name ?? (dryRun ? plannedGroupNames?.get(targetOf(name) ?? '') : undefined) ?? name;
  const missingGroups = groupsMapping.auto_create_groups ? [] : groupNames.filter((name) => !groups.has(targetOf(name) ?? '') && !isPlanned(name));
  const organizationNames = organizationsMapping.auto_create_organizations ? [] : mappedOrganizationNames(organizationsMapping);
  const organizations = await findByStandardIds(context, user, ENTITY_TYPE_IDENTITY_ORGANIZATION, organizationNames.map(organizationStandardIdOf));
  return {
    configuration: {
      ...configuration,
      groups_mapping: {
        ...groupsMapping,
        default_groups: groupsMapping.default_groups.map(writtenName),
        groups_mapping: groupsMapping.groups_mapping.map(({ provider, platform }) => ({ provider, platform: writtenName(platform) })),
      },
    },
    reasons: [
      missingReason('Groups not found', missingGroups),
      missingReason('Organizations not found', organizationNames.filter((name) => !organizations.has(organizationStandardIdOf(name)))),
    ],
  };
};

export interface RemainingLoginOptions {
  isEnterpriseEdition: boolean;
  // The providers the import disables, this item included
  disabledProviderIds?: Set<string>;
  isLocalAuthPlanned?: boolean;
  withoutCert?: boolean;
  withoutHeaders?: boolean;
}

// The same methods as the safety net of the platform start (initializeAuthenticationProviders)
export const hasRemainingLoginMethod = (
  settings: BasicStoreSettings,
  providers: BasicStoreEntityAuthenticationProvider[],
  { isEnterpriseEdition, disabledProviderIds, isLocalAuthPlanned = false, withoutCert = false, withoutHeaders = false }: RemainingLoginOptions,
) => {
  if (settings.local_auth?.enabled || isLocalAuthPlanned || isLocalAuthForcedEnabledFromEnv()) {
    return true;
  }
  if (!isEnterpriseEdition) {
    return false;
  }
  const isHttpsEnabled = !!(conf.get('app:https_cert:key') && conf.get('app:https_cert:crt'));
  return (!withoutCert && isHttpsEnabled && settings.cert_auth?.enabled === true)
    || (!withoutHeaders && settings.headers_auth?.enabled === true)
    || providers.some((provider) => provider.enabled && !disabledProviderIds?.has(provider.internal_id));
};
