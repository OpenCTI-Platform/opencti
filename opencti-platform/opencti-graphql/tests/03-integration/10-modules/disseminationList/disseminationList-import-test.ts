import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { ADMIN_USER, testContext } from '../../../utils/testQuery';
import * as enterpriseEdition from '../../../../src/enterprise-edition/ee';
import { addDisseminationList, deleteDisseminationList, findDisseminationListsByName } from '../../../../src/modules/disseminationList/disseminationList-domain';
import { ConfigImportMode } from '../../../../src/modules/configImport/configImport-types';
import { importDisseminationList } from '../../../../src/modules/disseminationList/disseminationList-import';
import { disseminationListsFamily } from '../../../../src/modules/configPreset/registry/disseminationLists-configPreset-registry';
import { exportConfigPresetItem } from '../../../../src/modules/configPreset/configPreset-registry';

// One word: the search is an OR of the words of the term
const NAME_A = 'ConfigPresetDisseminationA';
const NAME_B = 'ConfigPresetDisseminationB';
const NAME_DUPLICATE = 'ConfigPresetDisseminationDuplicate';
const NAME_COPY_1 = `${NAME_A} (1)`;
const NAME_COPY_2 = `${NAME_A} (2)`;
const NAME_CASE = 'ConfigPresetDisseminationCase';
const NAME_CASE_LOWER = NAME_CASE.toLowerCase();
const NAME_SPECIAL = 'ConfigPresetDisseminationSpecial "SOC" / (Tier-1) & Zürich: *?';
const NAME_SPECIAL_OTHER = 'ConfigPresetDisseminationSpecial "SOC" / (Tier-2) & Zürich: *?';
const mode = ConfigImportMode.Overwrite;
const configuration = {
  name: NAME_A,
  description: 'First list — « Zürich » & 日本語',
  emails: ['analyst.one@example.com', 'analyst.two@example.com'],
};
const find = async (name: string) => (await findDisseminationListsByName(testContext, ADMIN_USER, name));
const standardIdOf = async (name: string) => (await find(name))[0].standard_id;

describe('Dissemination list import and export (configuration preset)', () => {
  beforeAll(() => {
    // The license is not what is tested here
    vi.spyOn(enterpriseEdition, 'checkEnterpriseEdition').mockResolvedValue();
    vi.spyOn(enterpriseEdition, 'isEnterpriseEdition').mockResolvedValue(true);
  });

  afterAll(async () => {
    for (const name of [NAME_A, NAME_B, NAME_DUPLICATE, NAME_COPY_1, NAME_COPY_2, NAME_CASE, NAME_CASE_LOWER, NAME_SPECIAL, NAME_SPECIAL_OTHER]) {
      for (const list of await find(name)) {
        await deleteDisseminationList(testContext, ADMIN_USER, list.id);
      }
    }
    vi.restoreAllMocks();
  });

  it('writes nothing on a dry run, and creates the list otherwise', async () => {
    expect(await importDisseminationList(testContext, ADMIN_USER, configuration, { mode, dryRun: true })).toMatchObject({ status: 'created', exists: false });
    expect(await find(NAME_A)).toHaveLength(0);
    expect(await importDisseminationList(testContext, ADMIN_USER, configuration, { mode })).toMatchObject({ status: 'created', exists: false });
    expect(await find(NAME_A)).toHaveLength(1);
    expect((await find(NAME_A))[0]).toMatchObject(configuration);
  });

  it('finds the list by its name and never duplicates it', async () => {
    expect(await importDisseminationList(testContext, ADMIN_USER, configuration, { mode })).toMatchObject({ status: 'skipped', code: 'unchanged', exists: true });
    // A description that is absent or null leaves the one of the list
    const { description, ...withoutDescription } = configuration;
    expect(await importDisseminationList(testContext, ADMIN_USER, withoutDescription, { mode })).toMatchObject({ status: 'skipped', code: 'unchanged' });
    expect(await importDisseminationList(testContext, ADMIN_USER, { ...configuration, description: null }, { mode })).toMatchObject({ status: 'skipped', code: 'unchanged' });
    expect(await find(NAME_A)).toHaveLength(1);
    expect((await find(NAME_A))[0].description).toBe(description);
  });

  it('clears the description with an empty one, and trims the values it compares with the stored ones', async () => {
    const padded = { ...configuration, name: ` ${NAME_A} `, emails: configuration.emails.map((email) => ` ${email} `) };
    expect(await importDisseminationList(testContext, ADMIN_USER, padded, { mode })).toMatchObject({ status: 'skipped', code: 'unchanged' });
    expect(await find(NAME_A)).toHaveLength(1);
    expect(await importDisseminationList(testContext, ADMIN_USER, { ...configuration, description: '' }, { mode })).toMatchObject({ status: 'overwritten' });
    expect((await find(NAME_A))[0].description ?? '').toBe('');
    // Put back for the next tests
    expect(await importDisseminationList(testContext, ADMIN_USER, configuration, { mode })).toMatchObject({ status: 'overwritten' });
  });

  it('refuses an existing list in add mode, and replaces the emails in overwrite mode', async () => {
    const changed = { ...configuration, emails: ['analyst.two@example.com', 'new@example.com'] };
    expect(await importDisseminationList(testContext, ADMIN_USER, changed, { mode: ConfigImportMode.Add })).toMatchObject({ status: 'failed', code: 'exists' });
    expect((await find(NAME_A))[0].emails).toEqual(configuration.emails);
    expect(await importDisseminationList(testContext, ADMIN_USER, changed, { mode, dryRun: true })).toMatchObject({ status: 'overwritten', exists: true });
    expect((await find(NAME_A))[0].emails).toEqual(configuration.emails);
    const [before] = await find(NAME_A);
    expect(await importDisseminationList(testContext, ADMIN_USER, changed, { mode })).toMatchObject({ status: 'overwritten', exists: true });
    // The other fields are untouched, and the list keeps its identity
    const [after] = await find(NAME_A);
    expect(after).toMatchObject({ id: before.id, standard_id: before.standard_id, emails: changed.emails, description: configuration.description });
    expect(await find(NAME_A)).toHaveLength(1);
  });

  it('reports an import that only reorders the emails as unchanged, at every import, and keeps the stored order', async () => {
    const [stored] = await find(NAME_A);
    const reordered = { ...configuration, emails: [...stored.emails].reverse() };
    expect(reordered.emails).not.toEqual(stored.emails);
    expect(await importDisseminationList(testContext, ADMIN_USER, reordered, { mode })).toMatchObject({ status: 'skipped', code: 'unchanged' });
    expect((await find(NAME_A))[0].emails).toEqual(stored.emails);
    expect(await importDisseminationList(testContext, ADMIN_USER, reordered, { mode })).toMatchObject({ status: 'skipped', code: 'unchanged' });
  });

  it('refuses invalid emails before writing anything', async () => {
    expect(await importDisseminationList(testContext, ADMIN_USER, { ...configuration, emails: ['not an email'] }, { mode })).toMatchObject({ status: 'failed', code: 'invalid' });
    expect((await find(NAME_A))[0].emails).not.toContain('not an email');
  });

  it('refuses a name that several lists have, and writes nothing', async () => {
    const duplicate = { ...configuration, name: NAME_DUPLICATE };
    await addDisseminationList(testContext, ADMIN_USER, duplicate);
    await addDisseminationList(testContext, ADMIN_USER, { ...duplicate, emails: ['other@example.com'] });
    expect(await importDisseminationList(testContext, ADMIN_USER, duplicate, { mode })).toMatchObject({ status: 'failed', code: 'ambiguous', exists: true });
    expect(await find(NAME_DUPLICATE)).toHaveLength(2);
  });

  it('matches the name exactly: two names that differ only by their case are two lists', async () => {
    await addDisseminationList(testContext, ADMIN_USER, { ...configuration, name: NAME_CASE });
    const [upper] = await find(NAME_CASE);
    // The engine search ignores the case: the exact match is the post-filter
    expect(await find(NAME_CASE_LOWER)).toHaveLength(0);
    const lower = { ...configuration, name: NAME_CASE_LOWER, emails: ['lower@example.com'] };
    expect(await importDisseminationList(testContext, ADMIN_USER, lower, { mode })).toMatchObject({ status: 'created', exists: false });
    expect(await find(NAME_CASE_LOWER)).toHaveLength(1);
    expect(await find(NAME_CASE)).toHaveLength(1);
    expect((await find(NAME_CASE))[0]).toMatchObject({ id: upper.id, emails: configuration.emails });
    // Each name finds its own list, and an overwrite of one leaves the other untouched
    expect(await importDisseminationList(testContext, ADMIN_USER, lower, { mode })).toMatchObject({ status: 'skipped', code: 'unchanged' });
    expect(await importDisseminationList(testContext, ADMIN_USER, { ...lower, emails: ['lower.two@example.com'] }, { mode })).toMatchObject({ status: 'overwritten' });
    expect((await find(NAME_CASE))[0].emails).toEqual(configuration.emails);
  });

  it('matches a name with special characters exactly, and not a close one', async () => {
    const special = { ...configuration, name: NAME_SPECIAL };
    expect(await importDisseminationList(testContext, ADMIN_USER, special, { mode })).toMatchObject({ status: 'created', exists: false });
    expect(await find(NAME_SPECIAL)).toHaveLength(1);
    expect(await importDisseminationList(testContext, ADMIN_USER, special, { mode })).toMatchObject({ status: 'skipped', code: 'unchanged', exists: true });
    // A name that shares every word but one is another list
    expect(await importDisseminationList(testContext, ADMIN_USER, { ...special, name: NAME_SPECIAL_OTHER }, { mode })).toMatchObject({ status: 'created', exists: false });
    expect(await find(NAME_SPECIAL)).toHaveLength(1);
    expect(await find(NAME_SPECIAL_OTHER)).toHaveLength(1);
  });

  it('adds a copy under the first free name, and leaves the list it copies untouched', async () => {
    const [before] = await find(NAME_A);
    const copy = { mode: ConfigImportMode.Copy };
    const reservedNames = new Set<string>();
    const dryRun = { ...copy, dryRun: true, reservedNames };
    expect(await importDisseminationList(testContext, ADMIN_USER, configuration, dryRun)).toMatchObject({ status: 'created', exists: true, reason: `Added as "${NAME_COPY_1}"` });
    expect(await importDisseminationList(testContext, ADMIN_USER, configuration, dryRun)).toMatchObject({ status: 'created', reason: `Added as "${NAME_COPY_2}"` });
    expect(await find(NAME_COPY_1)).toHaveLength(0);
    expect(await importDisseminationList(testContext, ADMIN_USER, configuration, copy)).toMatchObject({ status: 'created', exists: true });
    expect(await importDisseminationList(testContext, ADMIN_USER, configuration, copy)).toMatchObject({ status: 'created', reason: `Added as "${NAME_COPY_2}"` });
    expect((await find(NAME_COPY_1))[0]).toMatchObject({ ...configuration, name: NAME_COPY_1 });
    expect(await find(NAME_COPY_2)).toHaveLength(1);
    // The copy is another list: the original keeps its identity and its content
    expect(await find(NAME_A)).toHaveLength(1);
    expect((await find(NAME_A))[0]).toMatchObject({ id: before.id, standard_id: before.standard_id, emails: before.emails });
    // The copies match the search of the lists below: they go away
    for (const list of [...await find(NAME_COPY_1), ...await find(NAME_COPY_2)]) {
      await deleteDisseminationList(testContext, ADMIN_USER, list.id);
    }
  });

  it('lists, searches and resolves the dissemination lists through the family, by name', async () => {
    await importDisseminationList(testContext, ADMIN_USER, { ...configuration, name: NAME_B }, { mode });
    const idA = await standardIdOf(NAME_A);
    const idB = await standardIdOf(NAME_B);
    const page = await disseminationListsFamily.listItems(testContext, ADMIN_USER, { first: 10, search: `${NAME_A} ${NAME_B}` });
    expect(page.edges.map(({ node }) => [node.id, node.label, node.translatable])).toEqual([[idA, NAME_A, false], [idB, NAME_B, false]]);
    expect((await disseminationListsFamily.listItems(testContext, ADMIN_USER, { ids: [idB] })).edges.map(({ node }) => node.id)).toEqual([idB]);
    expect((await disseminationListsFamily.listItems(testContext, ADMIN_USER, { ids: [] })).edges).toEqual([]);
    expect((await disseminationListsFamily.resolveItems(testContext, ADMIN_USER, [idA, idB], [idA])).map(({ id }) => id)).toEqual([idB]);
    expect((await disseminationListsFamily.resolveItems(testContext, ADMIN_USER, [], [])).map(({ id }) => id)).toEqual([]);
  });

  it('imports an export back, whatever the platform it comes from', async () => {
    const [item] = await disseminationListsFamily.resolveItems(testContext, ADMIN_USER, [await standardIdOf(NAME_B)], []);
    const file = await exportConfigPresetItem(testContext, ADMIN_USER, disseminationListsFamily, item);
    expect(file).toMatchObject({ type: 'securityAccess.disseminationLists', id: item.id, configuration: { ...configuration, name: NAME_B } });
    // Nothing of the platform leaks into the file
    expect(Object.keys(file.configuration).sort()).toEqual(['description', 'emails', 'name']);
    // Same platform: nothing to do
    expect(await importDisseminationList(testContext, ADMIN_USER, file.configuration, { mode })).toMatchObject({ status: 'skipped', code: 'unchanged' });
    // Another platform: the list is gone, the import creates it with its content
    await deleteDisseminationList(testContext, ADMIN_USER, (await find(NAME_B))[0].id);
    expect(await importDisseminationList(testContext, ADMIN_USER, file.configuration, { mode })).toMatchObject({ status: 'created', exists: false });
    expect((await find(NAME_B))[0]).toMatchObject({ ...configuration, name: NAME_B });
  });
});
