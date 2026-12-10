import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../../../../src/modules/disseminationList/disseminationList-domain', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../src/modules/disseminationList/disseminationList-domain')>()),
  addDisseminationList: vi.fn(),
  fieldPatchDisseminationList: vi.fn(),
  findDisseminationListsByName: vi.fn(),
}));

import { addDisseminationList, fieldPatchDisseminationList, findDisseminationListsByName } from '../../../../src/modules/disseminationList/disseminationList-domain';
import { MAX_DISSEMINATION_LIST_SIZE } from '../../../../src/modules/disseminationList/disseminationList-constants';
import { ConfigImportMode } from '../../../../src/modules/configImport/configImport-types';
import { importDisseminationList } from '../../../../src/modules/disseminationList/disseminationList-import';
import { disseminationListImportSchema } from '../../../../src/modules/disseminationList/disseminationList-import-schema';
import { exportDisseminationList } from '../../../../src/modules/disseminationList/disseminationList-export';
import type { BasicStoreEntityDisseminationList } from '../../../../src/modules/disseminationList/disseminationList-types';
import type { AuthContext, AuthUser } from '../../../../src/types/user';

const context = { source: 'test' } as AuthContext;
const user = { id: 'user-id' } as AuthUser;
const configuration = {
  name: 'SOC analysts',
  description: 'Analysts of the SOC',
  emails: ['analyst.one@example.com', 'analyst.two@example.com'],
};
const stored = { id: 'list-internal-id', standard_id: 'disseminationlist--1', creator_id: ['secret'], ...configuration } as unknown as BasicStoreEntityDisseminationList;
const overwrite = { mode: ConfigImportMode.Overwrite };

const withExisting = (...lists: BasicStoreEntityDisseminationList[]) => vi.mocked(findDisseminationListsByName).mockResolvedValue(lists);

beforeEach(() => {
  vi.resetAllMocks();
  withExisting();
});

describe('Dissemination list import schema', () => {
  it('accepts a list with or without a description, and keeps the values as they are', () => {
    expect(disseminationListImportSchema.parse(configuration)).toEqual(configuration);
    const { description: _description, ...withoutDescription } = configuration;
    expect(disseminationListImportSchema.parse(withoutDescription)).toEqual(withoutDescription);
    expect(disseminationListImportSchema.parse({ ...configuration, description: null }).description).toBeNull();
    // The API accepts a list without emails
    expect(disseminationListImportSchema.parse({ ...configuration, emails: [] }).emails).toEqual([]);
  });

  it('trims the values, as the engine does when it stores them', () => {
    const padded = { name: ' SOC ', description: ' d ', emails: [' a@example.com ', 'b@example.com\n'] };
    expect(disseminationListImportSchema.parse(padded)).toEqual({ name: 'SOC', description: 'd', emails: ['a@example.com', 'b@example.com'] });
  });

  it.each([
    ['no name', { ...configuration, name: undefined }],
    ['a name of one character', { ...configuration, name: 'a' }],
    ['a name of one character between spaces', { ...configuration, name: ' a ' }],
    ['a name of more than 512 characters', { ...configuration, name: 'a'.repeat(513) }],
    ['a blank name', { ...configuration, name: '   ' }],
    ['no emails', { ...configuration, emails: undefined }],
    ['emails that are not a list', { ...configuration, emails: 'a@example.com' }],
    ['an email that is not an address', { ...configuration, emails: ['a@example.com', 'not an email'] }],
    ['an empty email', { ...configuration, emails: [''] }],
    ['an unknown key', { ...configuration, standard_id: 'disseminationlist--x' }],
  ])('refuses %s', (_name, input) => {
    expect(disseminationListImportSchema.safeParse(input).success).toBe(false);
  });

  it('refuses more emails than a list may have, with the message of the platform', () => {
    const emails = Array.from({ length: MAX_DISSEMINATION_LIST_SIZE + 1 }, (_, index) => `user${index}@example.com`);
    expect(disseminationListImportSchema.safeParse({ ...configuration, emails: emails.slice(1) }).success).toBe(true);
    const tooMany = disseminationListImportSchema.safeParse({ ...configuration, emails });
    expect(tooMany.error?.issues[0].message).toBe(`You cannot have more than ${MAX_DISSEMINATION_LIST_SIZE} e-mail addresses`);
  });

  it('is the format of the export, so an export imports back as is', () => {
    const exported = exportDisseminationList(stored);
    expect(exported).toEqual(configuration);
    expect(disseminationListImportSchema.safeParse(exported).success).toBe(true);
  });

  it('exports an empty description for a list that has none, so that the import clears the one of the target', () => {
    expect(exportDisseminationList({ ...stored, description: null } as unknown as BasicStoreEntityDisseminationList)).toHaveProperty('description', '');
  });
});

describe('importDisseminationList', () => {
  it('refuses an invalid configuration with the path of each issue, without reading the platform', async () => {
    const result = await importDisseminationList(context, user, { ...configuration, name: '', emails: ['nope'] }, overwrite);
    expect(result).toMatchObject({ status: 'failed', code: 'invalid', exists: false });
    expect(result.reason).toContain('name: Name must have at least 2 characters');
    expect(result.reason).toContain('emails.0: Emails are not correctly formatted');
    expect(findDisseminationListsByName).not.toHaveBeenCalled();
  });

  it('finds the list by its trimmed name, the one the engine stores', async () => {
    await importDisseminationList(context, user, { ...configuration, name: ' SOC analysts ' }, { ...overwrite, dryRun: true });
    expect(findDisseminationListsByName).toHaveBeenCalledWith(context, user, 'SOC analysts');
  });

  describe.each([ConfigImportMode.Overwrite, ConfigImportMode.Add])('a list that does not exist (%s)', (mode) => {
    it('creates it', async () => {
      expect(await importDisseminationList(context, user, configuration, { mode })).toMatchObject({ status: 'created', exists: false });
      expect(addDisseminationList).toHaveBeenCalledWith(context, user, configuration);
    });

    it('creates it without description when the configuration has none or a null one', async () => {
      await importDisseminationList(context, user, { ...configuration, description: null }, { mode });
      expect(addDisseminationList).toHaveBeenCalledWith(context, user, { ...configuration, description: undefined });
    });

    it('decides the same result on a dry run, and writes nothing', async () => {
      expect(await importDisseminationList(context, user, configuration, { mode, dryRun: true })).toMatchObject({ status: 'created', exists: false });
      expect(addDisseminationList).not.toHaveBeenCalled();
    });
  });

  describe('a list that exists, overwrite', () => {
    beforeEach(() => withExisting(stored));

    it('is unchanged when the values only differ by their surrounding whitespace', async () => {
      const padded = { ...configuration, name: ` ${configuration.name} `, emails: configuration.emails.map((email) => ` ${email}`) };
      expect(await importDisseminationList(context, user, padded, overwrite)).toMatchObject({ status: 'skipped', code: 'unchanged' });
      expect(fieldPatchDisseminationList).not.toHaveBeenCalled();
    });

    it('skips the list when the configuration only reorders its emails, as the platform would not store the new order', async () => {
      const emails = [...configuration.emails].reverse();
      expect(await importDisseminationList(context, user, { ...configuration, emails }, overwrite)).toMatchObject({ status: 'skipped', code: 'unchanged' });
      expect(fieldPatchDisseminationList).not.toHaveBeenCalled();
    });

    it('replaces the emails of the list with the ones of the configuration', async () => {
      const emails = ['analyst.two@example.com', 'new@example.com'];
      expect(await importDisseminationList(context, user, { ...configuration, emails }, overwrite)).toMatchObject({ status: 'overwritten', exists: true });
      expect(fieldPatchDisseminationList).toHaveBeenCalledWith(context, user, stored.id, [{ key: 'emails', value: emails }]);
      expect(addDisseminationList).not.toHaveBeenCalled();
    });

    it.each([
      ['with one less', ['analyst.one@example.com']],
      ['with one more', [...configuration.emails, 'new@example.com']],
      ['none', []],
    ])('overwrites the emails when the configuration has them %s', async (_name, emails) => {
      await importDisseminationList(context, user, { ...configuration, emails }, overwrite);
      expect(fieldPatchDisseminationList).toHaveBeenCalledWith(context, user, stored.id, [{ key: 'emails', value: emails }]);
    });

    it('patches the description that differs, and only it', async () => {
      await importDisseminationList(context, user, { ...configuration, description: 'Other' }, overwrite);
      expect(fieldPatchDisseminationList).toHaveBeenCalledWith(context, user, stored.id, [{ key: 'description', value: ['Other'] }]);
    });

    it('writes nothing on a dry run', async () => {
      expect(await importDisseminationList(context, user, { ...configuration, emails: [] }, { ...overwrite, dryRun: true }))
        .toMatchObject({ status: 'overwritten', exists: true });
      expect(fieldPatchDisseminationList).not.toHaveBeenCalled();
    });

    it.each([
      ['has the same values', configuration],
      ['has no description', { ...configuration, description: undefined }],
      ['has a null description', { ...configuration, description: null }],
    ])('skips it when the configuration %s', async (_name, input) => {
      expect(await importDisseminationList(context, user, input, overwrite)).toMatchObject({ status: 'skipped', code: 'unchanged', exists: true, reason: 'Already up to date' });
      expect(fieldPatchDisseminationList).not.toHaveBeenCalled();
    });

    it('gives a list without description or emails the ones of the configuration', async () => {
      withExisting({ ...stored, description: undefined, emails: undefined } as unknown as BasicStoreEntityDisseminationList);
      await importDisseminationList(context, user, configuration, overwrite);
      expect(fieldPatchDisseminationList).toHaveBeenCalledWith(context, user, stored.id, [
        { key: 'description', value: ['Analysts of the SOC'] },
        { key: 'emails', value: configuration.emails },
      ]);
    });
  });

  it('refuses a list that exists when the mode is add', async () => {
    withExisting(stored);
    expect(await importDisseminationList(context, user, { ...configuration, emails: [] }, { mode: ConfigImportMode.Add })).toMatchObject({ status: 'failed', code: 'exists', exists: true });
    expect(fieldPatchDisseminationList).not.toHaveBeenCalled();
  });

  it.each([ConfigImportMode.Overwrite, ConfigImportMode.Add])('refuses a name that several lists have, whatever the mode (%s), and writes nothing', async (mode) => {
    withExisting(stored, { ...stored, id: 'other-internal-id' } as BasicStoreEntityDisseminationList);
    expect(await importDisseminationList(context, user, { ...configuration, emails: [] }, { mode })).toMatchObject({ status: 'failed', code: 'ambiguous', exists: true });
    expect(fieldPatchDisseminationList).not.toHaveBeenCalled();
    expect(addDisseminationList).not.toHaveBeenCalled();
  });

  describe('the same name twice in an import', () => {
    it.each([ConfigImportMode.Overwrite, ConfigImportMode.Add])('refuses the second item of a name (%s), which would overwrite the first, and reserves the name of the first', async (mode) => {
      const reservedNames = new Set<string>();
      const dryRun = { mode, dryRun: true, reservedNames };
      expect(await importDisseminationList(context, user, configuration, dryRun)).toMatchObject({ status: 'created', exists: false });
      expect([...reservedNames]).toEqual(['SOC analysts']);
      expect(await importDisseminationList(context, user, { ...configuration, emails: [] }, dryRun)).toMatchObject({ status: 'failed', code: 'duplicate', exists: false });
      expect(addDisseminationList).not.toHaveBeenCalled();
      expect(fieldPatchDisseminationList).not.toHaveBeenCalled();
    });

    it('writes with no reservation: the apply of an item is not refused for the reservation of its own dry run', async () => {
      expect(await importDisseminationList(context, user, configuration, overwrite)).toMatchObject({ status: 'created' });
      expect(addDisseminationList).toHaveBeenCalledOnce();
    });

    it('refuses the name that a copy took too: the next item of that name would overwrite the copy', async () => {
      const reservedNames = new Set<string>();
      await importDisseminationList(context, user, configuration, { mode: ConfigImportMode.Copy, dryRun: true, reservedNames });
      expect(await importDisseminationList(context, user, configuration, { mode: ConfigImportMode.Overwrite, dryRun: true, reservedNames })).toMatchObject({ code: 'duplicate' });
    });
  });

  describe('copy', () => {
    const copy = { mode: ConfigImportMode.Copy };
    const namesOf = (...names: string[]) => vi.mocked(findDisseminationListsByName).mockImplementation(
      async (_context, _user, name) => (names.includes(name) ? [{ ...stored, name }] : []) as BasicStoreEntityDisseminationList[],
    );

    it('creates the list under its own name when no list has it, without a conflict', async () => {
      expect(await importDisseminationList(context, user, configuration, copy)).toEqual({ status: 'created', exists: false, configuration, reason: undefined });
      expect(addDisseminationList).toHaveBeenCalledWith(context, user, configuration);
    });

    it('creates a copy under the first free name when the name is taken, and leaves the list untouched', async () => {
      namesOf('SOC analysts', 'SOC analysts (1)');
      expect(await importDisseminationList(context, user, configuration, copy)).toMatchObject({ status: 'created', exists: true, reason: 'Added as "SOC analysts (2)"' });
      expect(addDisseminationList).toHaveBeenCalledWith(context, user, { ...configuration, name: 'SOC analysts (2)' });
      expect(fieldPatchDisseminationList).not.toHaveBeenCalled();
    });

    it('keeps the name of a copy within the 512 characters of the name', async () => {
      const name = 'a'.repeat(512);
      vi.mocked(findDisseminationListsByName).mockImplementation(async (_context, _user, candidate) => (candidate === name ? [{ ...stored, name }] : []));
      await importDisseminationList(context, user, { ...configuration, name }, copy);
      expect(vi.mocked(addDisseminationList).mock.calls[0][2].name).toBe(`${'a'.repeat(508)} (1)`);
    });

    it('copies a name that several lists have: it is no ambiguity for a copy', async () => {
      vi.mocked(findDisseminationListsByName).mockImplementation(
        async (_context, _user, name) => (name === 'SOC analysts' ? [stored, { ...stored, id: 'other' }] : []) as BasicStoreEntityDisseminationList[],
      );
      expect(await importDisseminationList(context, user, configuration, copy)).toMatchObject({ status: 'created', exists: true, reason: 'Added as "SOC analysts (1)"' });
    });

    it('is refused when the first copies are all taken', async () => {
      vi.mocked(findDisseminationListsByName).mockResolvedValue([stored]);
      expect(await importDisseminationList(context, user, configuration, copy)).toMatchObject({ status: 'failed', code: 'name_conflict', exists: true });
      expect(addDisseminationList).not.toHaveBeenCalled();
    });

    it('writes nothing in a dry run, and reserves the name for the next copies of the same dry run', async () => {
      namesOf('SOC analysts');
      const reservedNames = new Set<string>();
      const dryRun = { mode: ConfigImportMode.Copy, dryRun: true, reservedNames };
      expect(await importDisseminationList(context, user, configuration, dryRun)).toMatchObject({ status: 'created', reason: 'Added as "SOC analysts (1)"' });
      expect(await importDisseminationList(context, user, configuration, dryRun)).toMatchObject({ status: 'created', reason: 'Added as "SOC analysts (2)"' });
      expect([...reservedNames]).toEqual(['SOC analysts (1)', 'SOC analysts (2)']);
      expect(addDisseminationList).not.toHaveBeenCalled();
    });
  });
});
