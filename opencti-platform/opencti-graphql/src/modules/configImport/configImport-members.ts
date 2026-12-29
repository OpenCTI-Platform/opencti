import * as R from 'ramda';
import { z } from 'zod';
import type { AuthContext } from '../../types/user';
import type { BasicStoreObject } from '../../types/store';
import type { MemberAccessInput } from '../../generated/graphql';
import { internalFindByIdsMapped } from '../../database/middleware-loader';
import { ENTITY_TYPE_GROUP } from '../../schema/internalObject';
import {
  type AuthorizedMember,
  MEMBER_ACCESS_ALL,
  MEMBER_ACCESS_RIGHT_ADMIN,
  MEMBER_ACCESS_RIGHT_EDIT,
  MEMBER_ACCESS_RIGHT_USE,
  MEMBER_ACCESS_RIGHT_VIEW,
  SYSTEM_USER,
} from '../../utils/access';
import { ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../organization/organization-types';

// The members a configuration carries: groups and organizations, never users
export const CONFIG_IMPORT_MEMBER_TYPES = [ENTITY_TYPE_GROUP, ENTITY_TYPE_IDENTITY_ORGANIZATION];

export const CONFIG_IMPORT_MEMBERS_NOT_FOUND_REASON = 'Members not found, left out';

export const isAllMembers = (id: string) => id === MEMBER_ACCESS_ALL;

// A member is a group or an organization by standard id, or the whole platform, restricted or not to the users of some groups (by standard id)
export const configImportMemberSchema = z.strictObject({
  id: z.string().trim().min(1),
  access_right: z.enum([MEMBER_ACCESS_RIGHT_VIEW, MEMBER_ACCESS_RIGHT_USE, MEMBER_ACCESS_RIGHT_EDIT, MEMBER_ACCESS_RIGHT_ADMIN]),
  groups_restriction_ids: z.array(z.string().trim().min(1)).optional(),
});

export type ConfigImportMember = z.infer<typeof configImportMemberSchema>;

const memberIdsOf = (members: AuthorizedMember[]) => members
  .flatMap((member) => [member.id, ...(member.groups_restriction_ids ?? [])])
  .filter((id) => !isAllMembers(id));

// The groups and organizations by standard id, the whole platform as is, with the groups that restrict them. The users are left out: they are not
// configuration. A member restricted to a group that cannot be found is left out too: without it, the rule would be wider
export const exportConfigImportMembers = async (context: AuthContext, restrictedMembers: AuthorizedMember[] | undefined): Promise<ConfigImportMember[]> => {
  const members = restrictedMembers ?? [];
  const ids = memberIdsOf(members);
  const found = ids.length > 0 ? await internalFindByIdsMapped<BasicStoreObject>(context, SYSTEM_USER, ids, { baseData: true }) : {};
  return members.flatMap((member) => {
    const restrictionIds = member.groups_restriction_ids ?? [];
    const restrictions = restrictionIds.map((id) => found[id]).filter((group) => group?.entity_type === ENTITY_TYPE_GROUP);
    if (restrictions.length !== restrictionIds.length) {
      return [];
    }
    const groupsRestriction = restrictions.length > 0 ? { groups_restriction_ids: restrictions.map((group) => group.standard_id) } : {};
    const accessRight = member.access_right as ConfigImportMember['access_right'];
    if (isAllMembers(member.id)) {
      return [{ id: member.id, access_right: accessRight, ...groupsRestriction }];
    }
    const entity = found[member.id];
    return entity && CONFIG_IMPORT_MEMBER_TYPES.includes(entity.entity_type) ? [{ id: entity.standard_id, access_right: accessRight, ...groupsRestriction }] : [];
  });
};

// The groups and organizations the members of each element point to, read once for all of them: the export lists the groups an element depends on
export const findConfigImportMembers = async (restrictedMembers: AuthorizedMember[][], context: AuthContext) => {
  const ids = [...new Set(restrictedMembers.flatMap(memberIdsOf))];
  return ids.length > 0
    ? internalFindByIdsMapped<BasicStoreObject>(context, SYSTEM_USER, ids, { baseData: true, type: CONFIG_IMPORT_MEMBER_TYPES })
    : {};
};

// The standard ids of the groups the members point to: an element depends on them in a bundle
export const configImportMemberGroupIds = (restrictedMembers: AuthorizedMember[] | undefined, found: Record<string, BasicStoreObject>) => R.uniq(
  memberIdsOf(restrictedMembers ?? [])
    .filter((id) => found[id]?.entity_type === ENTITY_TYPE_GROUP)
    .map((id) => found[id].standard_id),
);

export interface ConfigImportMembersOptions {
  // The standard ids the earlier items of a dry run create: found by the real import
  plannedIds?: Set<string>;
  // A group imported as a copy: the standard id of its copy, by the standard id of the bundle
  targets?: Map<string, string | null>;
}

// The members of the bundle on this platform: a group or an organization found by its standard id (or the one of the copy of a group), the whole platform
// as is, with the groups that restrict it. A member that is not here, or restricted to a group that is not here, is left out: an unknown id would be
// an access rule that points to nothing, and a rule without one of its restrictions would be wider than the exported one
export const resolveConfigImportMembers = async (context: AuthContext, bundleMembers: ConfigImportMember[], { plannedIds, targets }: ConfigImportMembersOptions) => {
  const targetOf = (id: string) => (targets?.has(id) ? targets.get(id) ?? null : id);
  const lookupIds = bundleMembers
    .flatMap((member) => [...(isAllMembers(member.id) ? [] : [member.id]), ...(member.groups_restriction_ids ?? [])])
    .map(targetOf)
    .filter((id): id is string => !!id);
  const found = lookupIds.length > 0
    ? await internalFindByIdsMapped<BasicStoreObject>(context, SYSTEM_USER, lookupIds, { baseData: true, mapWithAllIds: true, type: CONFIG_IMPORT_MEMBER_TYPES })
    : {};
  // The internal id of a reference, null when it is planned by an earlier item of a dry run, undefined when it is missing
  const resolve = (id: string, types: string[]) => {
    const target = targetOf(id);
    if (target && found[target] && types.includes(found[target].entity_type)) return found[target].internal_id;
    return target && plannedIds?.has(target) ? null : undefined;
  };
  const members: MemberAccessInput[] = [];
  const missing: string[] = [];
  bundleMembers.forEach((member) => {
    const memberId = isAllMembers(member.id) ? member.id : resolve(member.id, CONFIG_IMPORT_MEMBER_TYPES);
    const restrictionIds = (member.groups_restriction_ids ?? []).map((id) => resolve(id, [ENTITY_TYPE_GROUP]));
    if (memberId === undefined || restrictionIds.includes(undefined)) {
      missing.push(member.id);
    } else if (memberId !== null && !restrictionIds.includes(null)) {
      const groupsRestriction = restrictionIds.length > 0 ? { groups_restriction_ids: restrictionIds as string[] } : {};
      members.push({ id: memberId, access_right: member.access_right, ...groupsRestriction });
    }
  });
  return { members, missing };
};

// The members of an element that a bundle never carries (its users): an overwrite keeps them next to the ones of the bundle
export const membersKeptByOverwrite = async (context: AuthContext, current: AuthorizedMember[]) => {
  const ids = current.map((member) => member.id).filter((id) => !isAllMembers(id));
  const found = ids.length > 0 ? await internalFindByIdsMapped<BasicStoreObject>(context, SYSTEM_USER, ids, { baseData: true }) : {};
  return current.filter((member) => !isAllMembers(member.id) && !CONFIG_IMPORT_MEMBER_TYPES.includes(found[member.id]?.entity_type));
};
