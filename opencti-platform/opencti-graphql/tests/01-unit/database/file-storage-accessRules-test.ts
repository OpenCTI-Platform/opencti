import { describe, expect, it } from 'vitest';
import { isFileAccessRestricted } from '../../../src/database/file-storage';
import type { AuthUser } from '../../../src/types/user';

const userWith = (...capabilities: string[]) => ({ id: 'user-id', capabilities: capabilities.map((name) => ({ name })) }) as AuthUser;
const bypassUser = userWith('BYPASS');
const importer = userWith('KNOWLEDGE', 'KNOWLEDGE_KNASKIMPORT');
const analyst = userWith('KNOWLEDGE');
const noCapabilityUser = userWith();
const supportUser = userWith('SETTINGS_SUPPORT');

const globalWorkbench = 'import/pending/workbench.json';
const globalImport = 'import/global/file.json';
const unattached = { hasEntity: false };
const attached = { hasEntity: true };

describe('isFileAccessRestricted', () => {
  describe('global workbenches (import/pending)', () => {
    it('is only decided once the document is resolved: the request path alone cannot tell if it has an entity', () => {
      expect(isFileAccessRestricted(analyst, globalWorkbench)).toBe(false);
      expect(isFileAccessRestricted(analyst, globalWorkbench, unattached)).toBe(true);
    });

    it('lets users holding the import capability and BYPASS users through', () => {
      expect(isFileAccessRestricted(importer, globalWorkbench, unattached)).toBe(false);
      expect(isFileAccessRestricted(bypassUser, globalWorkbench, unattached)).toBe(false);
    });

    it('leaves the entity access check to decide for an attached workbench', () => {
      expect(isFileAccessRestricted(analyst, 'import/pending/Malware/id/workbench.json', attached)).toBe(false);
    });

    it('does not match a sibling folder that merely shares the prefix', () => {
      expect(isFileAccessRestricted(analyst, 'import/pending-other/file.json', unattached)).toBe(false);
    });

    it.each(['draft/d1/', 'draft/d1/draft/d2/'])('applies the rule behind the draft prefix %s', (prefix) => {
      expect(isFileAccessRestricted(analyst, `${prefix}${globalWorkbench}`, unattached)).toBe(true);
      expect(isFileAccessRestricted(importer, `${prefix}${globalWorkbench}`, unattached)).toBe(false);
    });
  });

  describe('capability granted only inside a draft', () => {
    const draftOnlyImporter = { ...analyst, draft_context: 'draft-id', capabilitiesInDraft: [{ name: 'KNOWLEDGE_KNASKIMPORT' }] } as AuthUser;

    it('does not open global workbenches nor global imports, like GraphQL', () => {
      expect(isFileAccessRestricted(draftOnlyImporter, globalWorkbench, unattached)).toBe(true);
      expect(isFileAccessRestricted(draftOnlyImporter, globalImport)).toBe(true);
    });
  });

  describe('global imports (import/global)', () => {
    it('is decided on the request path alone', () => {
      expect(isFileAccessRestricted(analyst, globalImport)).toBe(true);
      expect(isFileAccessRestricted(importer, globalImport)).toBe(false);
    });

    it.each(['draft/d1/', 'draft/d1/draft/d2/'])('applies the rule behind the draft prefix %s', (prefix) => {
      expect(isFileAccessRestricted(analyst, `${prefix}${globalImport}`)).toBe(true);
    });
  });

  describe('other path rules, on the requested path and on the resolved one', () => {
    it('keeps support packages to SETTINGS_SUPPORT users', () => {
      expect(isFileAccessRestricted(analyst, 'support/pkg/file.zip')).toBe(true);
      expect(isFileAccessRestricted(analyst, 'support/pkg/file.zip', attached)).toBe(true);
      expect(isFileAccessRestricted(supportUser, 'support/pkg/file.zip', attached)).toBe(false);
    });

    it('keeps configuration presets to BYPASS users', () => {
      expect(isFileAccessRestricted(analyst, 'config_preset/id/bundle.zip')).toBe(true);
      expect(isFileAccessRestricted(bypassUser, 'config_preset/id/bundle.zip')).toBe(false);
    });

    it('does not treat a sibling folder that merely shares a root prefix as protected', () => {
      ['supportx/file.zip', 'exports/file.json', 'imports/file.json', 'embeddedx/file.json', 'fromTemplates/file.json'].forEach((path) => {
        expect(isFileAccessRestricted(noCapabilityUser, path), path).toBe(false);
      });
    });

    it('keeps import, export, embedded and template files to users holding KNOWLEDGE', () => {
      ['import/Report/id/file.json', 'export/Report/id/file.json', 'fromTemplate/id/file.json'].forEach((path) => {
        expect(isFileAccessRestricted(noCapabilityUser, path), path).toBe(true);
        expect(isFileAccessRestricted(noCapabilityUser, path, attached), path).toBe(true);
        expect(isFileAccessRestricted(analyst, path, attached), path).toBe(false);
      });
    });
  });
});
