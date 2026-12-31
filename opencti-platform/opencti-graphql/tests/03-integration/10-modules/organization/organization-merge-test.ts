import { afterAll, describe, expect, it } from 'vitest';
import { ADMIN_USER, buildStandardUser, testContext } from '../../../utils/testQuery';
import { stixObjectMerge } from '../../../../src/domain/stix';
import { addSector } from '../../../../src/domain/sector';
import { getSettings, settingsEditField } from '../../../../src/domain/settings';
import { addOrganization, editAuthorizedAuthorities } from '../../../../src/modules/organization/organization-domain';
import { addUser, userDelete } from '../../../../src/modules/user/user-domain';
import { deleteElementById, mergeEntities } from '../../../../src/database/middleware';
import { fullEntitiesThroughRelationsToList, storeLoadById } from '../../../../src/database/middleware-loader';
import { type BasicStoreEntityOrganization, ENTITY_TYPE_IDENTITY_ORGANIZATION } from '../../../../src/modules/organization/organization-types';
import { ENTITY_TYPE_IDENTITY_SECTOR } from '../../../../src/schema/stixDomainObject';
import { RELATION_PARTICIPATE_TO } from '../../../../src/schema/internalRelationship';
import type { BasicStoreEntity } from '../../../../src/types/store';

describe('Organization merge access rules', () => {
  const createdUserIds: string[] = [];
  const createdOrganizationIds: string[] = [];
  const createdSectorIds: string[] = [];

  // Holds KNOWLEDGE_KNUPDATE_KNMERGE but not SETTINGS_SETACCESSES, and cannot see users
  const knowledgeMerger = buildStandardUser([]);
  const accessAdmin = buildStandardUser([], [], [
    { name: 'KNOWLEDGE_KNUPDATE_KNMERGE' },
    { name: 'SETTINGS_SETACCESSES' },
  ]);

  /**
   * Creates an organization that the test cleans up afterwards.
   */
  const createOrganization = async (name: string, accessSettings: Record<string, string | string[]> = {}) => {
    const organization = await addOrganization(testContext, ADMIN_USER, { name, ...accessSettings });
    createdOrganizationIds.push(organization.id);
    return organization as BasicStoreEntityOrganization;
  };

  /**
   * Creates a user that is a member of the given organization, cleaned up afterwards.
   */
  const createMember = async (name: string, organizationId: string) => {
    const member = await addUser(testContext, ADMIN_USER, {
      name,
      user_email: `${name.toLowerCase().replaceAll(' ', '.')}@organization-merge.invalid`,
      password: 'Organization-Merge-1!',
      objectOrganization: [organizationId],
    });
    createdUserIds.push(member.id);
    return member as BasicStoreEntity;
  };

  /**
   * Tells whether the organization still exists.
   */
  const organizationExists = async (id: string) => {
    const organization = await storeLoadById(testContext, ADMIN_USER, id, ENTITY_TYPE_IDENTITY_ORGANIZATION);
    return organization !== undefined;
  };

  /**
   * Lists the internal ids of the organizations the user is a member of.
   */
  const memberOrganizationIds = async (userId: string) => {
    const organizations = await fullEntitiesThroughRelationsToList<BasicStoreEntity>(
      testContext,
      ADMIN_USER,
      userId,
      RELATION_PARTICIPATE_TO,
      ENTITY_TYPE_IDENTITY_ORGANIZATION,
    );
    return organizations.map((organization) => organization.internal_id);
  };

  afterAll(async () => {
    for (let i = 0; i < createdUserIds.length; i += 1) {
      await userDelete(testContext, ADMIN_USER, createdUserIds[i]);
    }
    for (let i = 0; i < createdOrganizationIds.length; i += 1) {
      if (await organizationExists(createdOrganizationIds[i])) {
        // An organization that still lists an administrator cannot be deleted
        await editAuthorizedAuthorities(testContext, ADMIN_USER, createdOrganizationIds[i], []);
        await deleteElementById(testContext, ADMIN_USER, createdOrganizationIds[i], ENTITY_TYPE_IDENTITY_ORGANIZATION);
      }
    }
    for (let i = 0; i < createdSectorIds.length; i += 1) {
      await deleteElementById(testContext, ADMIN_USER, createdSectorIds[i], ENTITY_TYPE_IDENTITY_SECTOR);
    }
  });

  it('merges organizations without members for a knowledge merger', async () => {
    const target = await createOrganization('Merge empty target');
    const source = await createOrganization('Merge empty source');

    await stixObjectMerge(testContext, knowledgeMerger, target.id, [source.id]);

    expect(await organizationExists(source.id)).toBe(false);
  });

  it('refuses a knowledge merger when the source has members', async () => {
    const target = await createOrganization('Merge target for a knowledge merger');
    const source = await createOrganization('Merge source with a member');
    const member = await createMember('Merge source member', source.id);

    await expect(stixObjectMerge(testContext, knowledgeMerger, target.id, [source.id]))
      .rejects.toThrowError('You are not allowed to do this.');

    expect(await organizationExists(source.id)).toBe(true);
    expect(await memberOrganizationIds(member.id)).toContain(source.internal_id);
  });

  it('refuses a knowledge merger when the target has members', async () => {
    const target = await createOrganization('Merge target with a member');
    const source = await createOrganization('Merge source for a target with a member');
    await createMember('Merge target member', target.id);

    await expect(stixObjectMerge(testContext, knowledgeMerger, target.id, [source.id]))
      .rejects.toThrowError('You are not allowed to do this.');

    expect(await organizationExists(source.id)).toBe(true);
  });

  it('merges into a target with members for an access administrator', async () => {
    const target = await createOrganization('Merge kept target with a member');
    const source = await createOrganization('Merge empty source for an access administrator');
    const member = await createMember('Merge kept target member', target.id);

    await stixObjectMerge(testContext, accessAdmin, target.id, [source.id]);

    expect(await organizationExists(source.id)).toBe(false);
    expect(await memberOrganizationIds(member.id)).toContain(target.internal_id);
  });

  it('refuses an access administrator when the source has members', async () => {
    const target = await createOrganization('Merge target for an access administrator');
    const source = await createOrganization('Merge source with members');
    await createMember('Merge source with members member', source.id);

    await expect(stixObjectMerge(testContext, accessAdmin, target.id, [source.id]))
      .rejects.toThrowError('Cannot merge: the organization "Merge source with members" has users in it. Please ensure that this org does not have any members to merge.');

    expect(await organizationExists(source.id)).toBe(true);
  });

  it('refuses the whole merge when one of several sources has members', async () => {
    const target = await createOrganization('Merge target for several sources');
    const emptySource = await createOrganization('Merge first source');
    const sourceWithMember = await createOrganization('Merge second source');
    await createMember('Merge second source member', sourceWithMember.id);

    await expect(stixObjectMerge(testContext, accessAdmin, target.id, [emptySource.id, sourceWithMember.id]))
      .rejects.toThrowError('Cannot merge: the organization "Merge second source" has users in it. Please ensure that this org does not have any members to merge.');

    expect(await organizationExists(emptySource.id)).toBe(true);
    expect(await organizationExists(sourceWithMember.id)).toBe(true);
  });

  it('refuses a knowledge merger when the source with members is given by its alias id', async () => {
    const target = await createOrganization('Merge target for an aliased source');
    const source = await addOrganization(testContext, ADMIN_USER, {
      name: 'Merge aliased source with a member',
      x_opencti_aliases: ['Merge aliased source other name'],
    }) as BasicStoreEntityOrganization;
    createdOrganizationIds.push(source.id);
    await createMember('Merge aliased source member', source.id);
    const sourceAliasId = (source as unknown as { i_aliases_ids: string[] }).i_aliases_ids[0];
    expect(sourceAliasId).toBeDefined();

    await expect(stixObjectMerge(testContext, knowledgeMerger, target.id, [sourceAliasId]))
      .rejects.toThrowError('You are not allowed to do this.');

    expect(await organizationExists(source.id)).toBe(true);
  });

  it('refuses a knowledge merger when the target with members is given by its alias id', async () => {
    const target = await addOrganization(testContext, ADMIN_USER, {
      name: 'Merge aliased target with a member',
      x_opencti_aliases: ['Merge aliased target other name'],
    }) as BasicStoreEntityOrganization;
    createdOrganizationIds.push(target.id);
    const source = await createOrganization('Merge source for an aliased target');
    await createMember('Merge aliased target member', target.id);
    const targetAliasId = (target as unknown as { i_aliases_ids: string[] }).i_aliases_ids[0];
    expect(targetAliasId).toBeDefined();

    await expect(stixObjectMerge(testContext, knowledgeMerger, targetAliasId, [source.id]))
      .rejects.toThrowError('You are not allowed to do this.');

    expect(await organizationExists(source.id)).toBe(true);
  });

  it('refuses an access administrator when the source with members is given by its standard id', async () => {
    const target = await createOrganization('Merge target for a source by standard id');
    const source = await createOrganization('Merge source by standard id');
    await createMember('Merge source by standard id member', source.id);

    await expect(stixObjectMerge(testContext, accessAdmin, target.standard_id, [source.standard_id]))
      .rejects.toThrowError('Cannot merge: the organization "Merge source by standard id" has users in it. Please ensure that this org does not have any members to merge.');

    expect(await organizationExists(source.id)).toBe(true);
  });

  it('refuses to merge the platform organization away', async () => {
    const target = await createOrganization('Merge target for the platform organization');
    const platformOrganization = await createOrganization('Merge platform organization');
    const settings = await getSettings(testContext);
    const previousPlatformOrganization = settings.platform_organization ? [settings.platform_organization] : [];
    await settingsEditField(testContext, ADMIN_USER, settings.id, [
      { key: 'platform_organization', value: [platformOrganization.id] },
    ]);

    try {
      await expect(stixObjectMerge(testContext, ADMIN_USER, target.id, [platformOrganization.id]))
        .rejects.toThrowError('Cannot merge the platform organization.');

      expect(await organizationExists(platformOrganization.id)).toBe(true);
    } finally {
      await settingsEditField(testContext, ADMIN_USER, settings.id, [
        { key: 'platform_organization', value: previousPlatformOrganization },
      ]);
    }
  });

  it('does not apply to other entity types', async () => {
    const target = await addSector(testContext, ADMIN_USER, { name: 'Merge target sector' });
    const source = await addSector(testContext, ADMIN_USER, { name: 'Merge source sector' });
    createdSectorIds.push(target.id);

    await stixObjectMerge(testContext, knowledgeMerger, target.id, [source.id]);

    expect(await storeLoadById(testContext, ADMIN_USER, source.id, ENTITY_TYPE_IDENTITY_SECTOR)).toBeUndefined();
  });

  it('keeps the target access settings when merging organizations', async () => {
    const target = await createOrganization('Merge target with an administrator', { grantable_groups: ['target-group-id'] });
    const source = await createOrganization('Merge source with a leftover administrator', {
      grantable_groups: ['source-group-id'],
      default_hidden_types: ['Report'],
      default_dashboard: 'source-dashboard-id',
      default_dashboard_preset: 'source-preset-id',
    });
    const administrator = await createMember('Merge target administrator', target.id);
    await editAuthorizedAuthorities(testContext, ADMIN_USER, target.id, [administrator.id]);
    await editAuthorizedAuthorities(testContext, ADMIN_USER, source.id, ['stale-authority-id']);

    await stixObjectMerge(testContext, accessAdmin, target.id, [source.id]);

    const merged = await storeLoadById<BasicStoreEntityOrganization>(testContext, ADMIN_USER, target.id, ENTITY_TYPE_IDENTITY_ORGANIZATION);
    expect(merged.authorized_authorities).toEqual([administrator.id]);
    expect(merged.grantable_groups).toEqual(['target-group-id']);
    // The target has no value for the others: it must not take those of the source
    expect((merged as { default_hidden_types?: string[] }).default_hidden_types ?? []).toEqual([]);
    expect(merged.default_dashboard).toBeFalsy();
    expect((merged as { default_dashboard_preset?: string }).default_dashboard_preset).toBeFalsy();
  });

  it('keeps merging organizations with members outside the user entry point', async () => {
    const target = await createOrganization('Merge deduplicated target');
    const source = await createOrganization('Merge deduplicated source');
    await createMember('Merge deduplicated target member', target.id);
    const sourceAdministrator = await createMember('Merge deduplicated source administrator', source.id);
    await editAuthorizedAuthorities(testContext, ADMIN_USER, source.id, [sourceAdministrator.id]);

    // mergeEntities itself does not apply the access rules, but never gives the source administrators to the target
    await mergeEntities(testContext, knowledgeMerger, target.id, [source.id]);

    expect(await organizationExists(source.id)).toBe(false);
    const merged = await storeLoadById<BasicStoreEntityOrganization>(testContext, ADMIN_USER, target.id, ENTITY_TYPE_IDENTITY_ORGANIZATION);
    expect(merged.authorized_authorities ?? []).not.toContain(sourceAdministrator.id);
  });

  it('merges organizations without members when a creation gives the id of another organization', async () => {
    const existing = await createOrganization('Merge creation empty existing');
    const other = await createOrganization('Merge creation empty other');

    await addOrganization(testContext, knowledgeMerger, {
      name: 'Merge creation empty existing',
      stix_id: other.standard_id,
    });

    expect(await organizationExists(existing.id)).toBe(true);
    expect(await organizationExists(other.id)).toBe(false);
  });

  it('refuses a knowledge merger when a creation gives the id of an organization with members', async () => {
    const existing = await createOrganization('Merge creation existing');
    const other = await createOrganization('Merge creation other');
    const otherMember = await createMember('Merge creation other member', other.id);

    await expect(addOrganization(testContext, knowledgeMerger, {
      name: 'Merge creation existing',
      stix_id: other.standard_id,
    })).rejects.toThrowError('You are not allowed to do this.');

    expect(await organizationExists(existing.id)).toBe(true);
    expect(await organizationExists(other.id)).toBe(true);
    expect(await memberOrganizationIds(otherMember.id)).toContain(other.internal_id);
  });

  it('refuses an access administrator when a creation gives the id of an organization with members', async () => {
    const existing = await createOrganization('Merge creation kept existing');
    const other = await createOrganization('Merge creation other with members');
    await createMember('Merge creation other with members member', other.id);

    await expect(addOrganization(testContext, accessAdmin, {
      name: 'Merge creation kept existing',
      stix_id: other.standard_id,
    })).rejects.toThrowError('Cannot merge: the organization "Merge creation other with members" has users in it. Please ensure that this org does not have any members to merge.');

    expect(await organizationExists(existing.id)).toBe(true);
    expect(await organizationExists(other.id)).toBe(true);
  });

  it('refuses a knowledge merger when a forced creation matches organizations with members', async () => {
    const first = await createOrganization('Merge forced creation first');
    const second = await createOrganization('Merge forced creation second');
    const secondMember = await createMember('Merge forced creation second member', second.id);

    await expect(addOrganization(testContext, knowledgeMerger, {
      name: 'Merge forced creation new name',
      x_opencti_stix_ids: [first.standard_id, second.standard_id],
      update: true,
    })).rejects.toThrowError('You are not allowed to do this.');

    expect(await organizationExists(first.id)).toBe(true);
    expect(await organizationExists(second.id)).toBe(true);
    expect(await memberOrganizationIds(secondMember.id)).toContain(second.internal_id);
  });
});
