import React, { useSyncExternalStore } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { MockPayloadGenerator } from 'relay-test-utils';
import testRender, { createMockUserContext } from '../../../../../utils/tests/test-render';
import ConfigPresetImportWizard, { stopFollowingClosedConfigPresetImport } from './ConfigPresetImportWizard';
import ConfigPresetWizard from '../ConfigPresetWizard';
import { clearConfigPresetImportOptions } from './configPresetImportOptions';

// The Enterprise Edition of the platform, which can change while the wizard is open (a license activated from it)
const enterpriseEdition = vi.hoisted(() => {
  const listeners = new Set<() => void>();
  return {
    enabled: false,
    subscribe: (listener: () => void) => {
      listeners.add(listener);
      return () => {
        listeners.delete(listener);
      };
    },
    activate: () => {
      enterpriseEdition.enabled = true;
      listeners.forEach((listener) => listener());
    },
  };
});
vi.mock('../../../../../utils/hooks/useEnterpriseEdition', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../../utils/hooks/useEnterpriseEdition')>()),
  default: () => useSyncExternalStore(enterpriseEdition.subscribe, () => enterpriseEdition.enabled),
}));

type Rendered = ReturnType<typeof testRender>;

const platformSettings = { key: 'platformSettings', label: 'Platform settings' };
const previewItem = (key: string, label: string, overrides: Record<string, unknown> = {}) => ({
  key,
  label,
  translatable: true,
  isDefault: false,
  exists: true,
  existsAsDefault: false,
  conflict: false,
  fields: [],
  credentials: [],
  incompatibility: null,
  dependsOn: [],
  // Only the items of a type listed page by page have one
  expected: null,
  ...overrides,
});
// A type listed whole, as the API does for all but the types of thousands of items: its page is all of its items
const previewType = (key: string, label: string, items: unknown[], modes = ['OVERWRITE'], lockedByEnterpriseEdition = false) => ({
  key,
  label,
  description: `${label} description`,
  group: platformSettings,
  lockedByEnterpriseEdition,
  modes,
  items,
  itemsPageInfo: { globalCount: items.length, hasNextPage: false },
  conflictsCount: items.filter((item) => (item as { conflict?: boolean }).conflict).length,
  incompatibleCount: items.filter((item) => (item as { incompatibility?: string | null }).incompatibility).length,
});
const preview = {
  bundle_name: 'Test bundle',
  openCTI_version: '7.0.0',
  generated_at: '2026-10-20T10:00:00.000Z',
  ignored: [],
  types: [
    previewType('platform', 'Platform configuration', [
      previewItem('platform', 'Platform configuration', {
        dependsOn: [{ type: 'branding', key: 'theme--1' }],
      }),
    ]),
    previewType('branding', 'Branding', [
      previewItem('theme--1', 'Import theme', { translatable: false, exists: false, isDefault: true }),
      // On the platform already: the import can overwrite it or add it as a copy
      previewItem('theme--2', 'Existing theme', { translatable: false, conflict: true }),
    ], ['OVERWRITE', 'COPY']),
    previewType('messages', 'Messages', [previewItem('banner', 'Banner')]),
  ],
};
// A bundle with the whitemark, a type that needs the Enterprise Edition: a platform without it has no item of it
const previewWithWhitemark = {
  ...preview,
  types: [...preview.types, previewType('whitemark', 'Remove Filigran logos', [], ['OVERWRITE'], true)],
};
// The same bundle once the platform has the license: the type comes with its item
const previewWithWhitemarkUnlocked = {
  ...preview,
  types: [...preview.types, previewType('whitemark', 'Remove Filigran logos', [previewItem('whitemark', 'Remove Filigran logos')])],
};
const ENTERPRISE_EDITION_GATE = 'Activate the Enterprise Edition to import this item';
const whitemarkRow = () => within(screen.getByTestId('config-preset-import-item-whitemark-whitemark'));
const lockedWhitemark = () => within(screen.getByRole('button', { name: ENTERPRISE_EDITION_GATE, hidden: true }));
// The types of the selection the pending expected results are asked for (a resolved request is no longer pending)
const lastSimulatedTypes = (rendered: Rendered) => (dryRuns(rendered).at(-1)!.request.variables.selections as { type: string }[]).map(({ type }) => type);
const simulatedTypes = async (rendered: Rendered) => {
  await waitFor(() => expect(dryRuns(rendered).length).toBeGreaterThan(0));
  return lastSimulatedTypes(rendered);
};
// What the session returns for a processed item: its name, the type and the group of the type
const PROCESSED = {
  platform: { label: 'Platform configuration', translatable: true, type_label: 'Platform configuration', type_index: 0 },
  branding: { label: 'Import theme', translatable: false, type_label: 'Branding', type_index: 1 },
  messages: { label: 'Banner', translatable: true, type_label: 'Messages', type_index: 2 },
  connectors: { label: 'MITRE', translatable: false, type_label: 'Connectors', type_index: 3, group: { key: 'integrations', label: 'Integrations' } },
};
const processed = (type: keyof typeof PROCESSED, key: string, status: string, reason: string | null = null) => ({
  type,
  key,
  status,
  reason,
  group: platformSettings,
  ...PROCESSED[type],
});
// Two themes that are on the platform already, so that the choice can be made for the type
const previewWithTwoConflicts = {
  ...preview,
  types: preview.types.map((type) => (type.key === 'branding'
    ? { ...type, items: [...type.items, previewItem('theme--3', 'Another theme', { translatable: false, conflict: true })] }
    : type)),
};
const previewWithConnector = {
  ...preview,
  types: [
    previewType('connectors', 'Connectors', [
      previewItem('mitre', 'MITRE', {
        translatable: false,
        exists: false,
        credentials: [{ key: 'MITRE_API_KEY', description: 'The key of the MITRE API', required: true, stored: false, secret: true, type: 'string' }],
      }),
    ], ['OVERWRITE', 'COPY']),
  ],
};
// What the session says of a run, as the backend gives it: counts by type, the first problems, the last items. The tests state the results
// of the run, and this is what the screens get of them.
const progressOf = (results: ReturnType<typeof processed>[]) => {
  const counts = new Map<string, Record<string, unknown>>();
  const bucket = (result: { status: string; code?: string | null }) => (result.status === 'SKIPPED' && result.code === 'unchanged' ? 'unchanged' : result.status.toLowerCase());
  results.forEach((result) => {
    const known = counts.get(result.type) ?? {
      type: result.type, type_label: result.type_label, type_index: result.type_index, group: result.group, created: 0, overwritten: 0, unchanged: 0, skipped: 0, failed: 0,
    };
    known[bucket(result)] = (known[bucket(result)] as number) + 1;
    counts.set(result.type, known);
  });
  return {
    processed: results.length,
    type_counts: [...counts.values()],
    problems: results.filter((result) => ['failed', 'skipped'].includes(bucket(result))).slice(0, 100),
    recent: results.slice(-10),
  };
};
const session = ({ results = [], ...overrides }: Record<string, unknown> = {}) => ({
  status: 'DRAFT',
  file_id: 'config_preset/import/id/bundle.zip',
  revision: 0,
  selections: [],
  total: 0,
  ...progressOf(results as ReturnType<typeof processed>[]),
  outcome: null,
  report_id: null,
  abort_error: null,
  available_events: [],
  ...overrides,
});

const operationNames = ({ relayEnv }: Rendered) => relayEnv.mock.getAllOperations().map((operation) => operation.request.node.operation.name);
const operation = ({ relayEnv }: Rendered, name: string) => {
  const found = relayEnv.mock.getAllOperations().filter((candidate) => candidate.request.node.operation.name === name);
  return found[found.length - 1];
};
const resolve = async ({ relayEnv }: Rendered, name: string, resolvers: Record<string, () => unknown>) => {
  await act(async () => {
    const target = relayEnv.mock.getAllOperations().filter((candidate) => candidate.request.node.operation.name === name).pop()!;
    relayEnv.mock.resolve(target, MockPayloadGenerator.generate(target, resolvers));
  });
};
const reject = async ({ relayEnv }: Rendered, name: string, reason: string) => {
  await act(async () => {
    const target = relayEnv.mock.getAllOperations().filter((candidate) => candidate.request.node.operation.name === name).pop()!;
    relayEnv.mock.reject(target, { res: { errors: [{ message: reason, extensions: { code: 'FUNCTIONAL_ERROR', data: { reason } } }] } } as unknown as Error);
  });
};

const onFinish = vi.fn();
// The wizard is for BYPASS users
const userContext = createMockUserContext({
  me: { name: 'admin', capabilities: [{ name: 'BYPASS' }], userSubscriptions: { edges: [] } },
});
const renderWizard = async (currentSession: unknown) => {
  const rendered = testRender(<ConfigPresetImportWizard onFinish={onFinish} />, { userContext });
  await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: currentSession }) });
  return rendered;
};
const realApplies = ({ relayEnv }: Rendered) => relayEnv.mock.getAllOperations()
  .filter((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportWizardStartMutation');
// The expected results are computed in the background: each selection starts a dry run, followed until its results are read
const dryRuns = ({ relayEnv }: Rendered) => relayEnv.mock.getAllOperations()
  .filter((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportWizardDryRunStartMutation');
const doneRun = (runId: string) => ({ run_id: runId, status: 'DONE', percent: 100, error_reason: null, error_message: null });
// Lets the promises of a follow settle: a resolved start asks for the result in a later microtask
const settle = async () => {
  for (let i = 0; i < 20; i += 1) {
    await Promise.resolve();
  }
};
let runCount = 0;
// Answers the start of a dry run as done, then its results. A dry run that a newer selection replaced asks for nothing more.
const resolveSimulation = async (rendered: Rendered, results: unknown[] = [], index = -1) => {
  await waitFor(() => expect(dryRuns(rendered).length).toBeGreaterThan(0));
  runCount += 1;
  const runId = `dry-run-${runCount}`;
  await act(async () => {
    const target = dryRuns(rendered).at(index)!;
    rendered.relayEnv.mock.resolve(target, MockPayloadGenerator.generate(target, { ConfigPresetImportRun: () => doneRun(runId) }));
    await settle();
  });
  const resultQuery = rendered.relayEnv.mock.getAllOperations()
    .find((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportWizardDryRunResultQuery' && candidate.request.variables.run_id === runId);
  if (resultQuery) {
    await act(async () => {
      rendered.relayEnv.mock.resolve(resultQuery, MockPayloadGenerator.generate(resultQuery, { Query: () => ({ configPresetImportDryRunResult: results }) }));
      await settle();
    });
  }
};
// Answers the start of the preview as done, then its result
const resolvePreview = async (rendered: Rendered, data: unknown) => {
  await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewStartMutation'));
  runCount += 1;
  const runId = `preview-run-${runCount}`;
  await act(async () => {
    const target = operation(rendered, 'ConfigPresetImportPreviewStartMutation');
    rendered.relayEnv.mock.resolve(target, MockPayloadGenerator.generate(target, { ConfigPresetImportRun: () => doneRun(runId) }));
    await settle();
  });
  await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewResultQuery'));
  await resolve(rendered, 'ConfigPresetImportPreviewResultQuery', { Query: () => ({ configPresetImportPreviewResult: data }) });
};
const runningRun = (percent: number, runId = 'preview-running') => ({ run_id: runId, status: 'RUNNING', percent, error_reason: null, error_message: null });
// Answers the last request of the name (a start or the state of the run) with this run
const resolveRun = async (rendered: Rendered, name: string, run: unknown) => {
  await waitFor(() => expect(operationNames(rendered)).toContain(name));
  await act(async () => {
    const target = operation(rendered, name);
    rendered.relayEnv.mock.resolve(target, MockPayloadGenerator.generate(target, { ConfigPresetImportRun: () => run, Query: () => ({ configPresetImportRun: run }) }));
    await settle();
  });
};
// The start of the preview refused by the backend
const rejectPreview = async (rendered: Rendered, reason: string) => {
  await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewStartMutation'));
  await reject(rendered, 'ConfigPresetImportPreviewStartMutation', reason);
};
// The groups open their types: each expanded level shows the chevrons of the next one
const expandAll = async ({ user }: Rendered) => {
  let chevrons = screen.queryAllByRole('button', { name: /^Expand/ });
  while (chevrons.length > 0) {
    for (const chevron of chevrons) {
      await user.click(chevron);
    }
    chevrons = screen.queryAllByRole('button', { name: /^Expand/ });
  }
};
// The preview shown, every section open, its expected results not in yet
const openPreview = async (currentSession = session(), data: unknown = preview, expanded = true) => {
  const rendered = await renderWizard(currentSession);
  await resolvePreview(rendered, data);
  await screen.findByRole('button', { name: 'Apply' });
  if (expanded) {
    await expandAll(rendered);
  }
  return rendered;
};
const renderPreview = async (currentSession = session(), results: unknown[] = [], data: unknown = preview) => {
  const rendered = await openPreview(currentSession, data);
  await resolveSimulation(rendered, results);
  await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
  return rendered;
};
const checkbox = (name: string) => screen.getByRole('checkbox', { name });

describe('ConfigPresetImportWizard', () => {
  beforeEach(() => {
    onFinish.mockReset();
    enterpriseEdition.enabled = false;
    clearConfigPresetImportOptions();
  });
  afterEach(() => {
    // A test that ends during an import leaves its follow: the next one starts without it
    stopFollowingClosedConfigPresetImport();
    vi.useRealTimers();
  });

  describe('without session', () => {
    it('keeps the loader when the session cannot be read', async () => {
      const rendered = testRender(<ConfigPresetImportWizard onFinish={onFinish} />, { userContext });
      await reject(rendered, 'ConfigPresetImportWizardQuery', 'elastic down');
      expect(screen.getByText('Loading')).toBeInTheDocument();
      expect(screen.queryByTestId('config-preset-wizard-import')).not.toBeInTheDocument();
    });

    it('shows the welcome choices, then the upload once the import is chosen', async () => {
      const { user } = await renderWizard(null);
      expect(screen.getByTestId('config-preset-wizard-import')).toBeInTheDocument();
      await user.click(within(screen.getByTestId('config-preset-wizard-import')).getByRole('button'));
      expect(screen.getByRole('button', { name: 'Upload a configuration bundle' })).toBeInTheDocument();
    });

    it('refuses a file that is not a zip in the field, without uploading it', async () => {
      const rendered = await renderWizard(null);
      await rendered.user.click(within(screen.getByTestId('config-preset-wizard-import')).getByRole('button'));
      // The change event does not go through the accept filter of the browser
      fireEvent.change(screen.getByTestId('config-preset-import-file'), { target: { files: [new File(['text'], 'notes.txt', { type: 'text/plain' })] } });
      expect(await screen.findByText('This file is not in the specified format')).toBeInTheDocument();
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportUploadMutation');
    });

    it('uploads the zip and reads the session again', async () => {
      const rendered = await renderWizard(null);
      await rendered.user.click(within(screen.getByTestId('config-preset-wizard-import')).getByRole('button'));
      const file = new File(['zip'], 'bundle.zip', { type: 'application/zip' });
      await rendered.user.upload(screen.getByTestId('config-preset-import-file'), file);
      expect(operation(rendered, 'ConfigPresetImportUploadMutation').request.variables).toEqual({ file });
      await resolve(rendered, 'ConfigPresetImportUploadMutation', {});
      expect(operationNames(rendered)).toContain('ConfigPresetImportWizardQuery');
    });
  });

  describe('preview', () => {
    it('says that a value the bundle does not carry is left as it is', async () => {
      await renderPreview();
      expect(screen.getByText(/A value that the bundle does not carry is left as it is\./)).toBeInTheDocument();
    });

    it('reads the preview of the file of the session, with every item selected for a new upload', async () => {
      const rendered = await renderPreview();
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportPreviewStartMutation');
      ['Platform configuration', 'Messages (1/1)'].forEach((name) => expect(checkbox(name)).toHaveAttribute('data-state', 'checked'));
      expect(checkbox('Branding (2/2)')).toHaveAttribute('data-state', 'checked');
      expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled();
    });

    it('restores the saved selection', async () => {
      await renderPreview(session({ revision: 2, selections: [{ type: 'messages', items: ['banner'], excluded_items: null }] }));
      expect(checkbox('Messages (1/1)')).toHaveAttribute('data-state', 'checked');
      expect(checkbox('Platform configuration')).toHaveAttribute('data-state', 'unchecked');
      expect(checkbox('Branding (0/2)')).toHaveAttribute('data-state', 'unchecked');
    });

    it('shows the required dependencies checked and disabled with their item', async () => {
      const { user } = await renderPreview(session({ revision: 1, selections: [{ type: 'messages', items: ['banner'], excluded_items: null }] }));
      await user.click(checkbox('Platform configuration'));
      const theme = within(screen.getByTestId('config-preset-import-item-branding-theme--1')).getByRole('checkbox');
      expect(theme).toBeDisabled();
      expect(theme).toHaveAttribute('data-state', 'checked');
    });

    it('lists the entity types the import hides under the item, by their names, while the item is selected', async () => {
      const withHiddenTypes = {
        ...preview,
        types: [
          ...preview.types,
          previewType('hiddenEntityTypes', 'Hidden entity types', [
            previewItem('hiddenEntityTypes', 'Hidden entity types', { fields: [{ key: 'hidden_entity_types', value: 'Attack-Pattern, Malware' }] }),
          ]),
        ],
      };
      const { user } = await renderPreview(session(), [], withHiddenTypes);
      expect(screen.getByText('Attack Pattern, Malware')).toBeInTheDocument();
      // A type with a single item of its name is one row, not a type with the same name below it
      expect(screen.getAllByText('Hidden entity types')).toHaveLength(1);
      await user.click(checkbox('Hidden entity types'));
      expect(screen.queryByText('Attack Pattern, Malware')).not.toBeInTheDocument();
    });

    describe('a type that needs the Enterprise Edition', () => {
      it('is shown locked on a platform without it, with no item, and is asked for neither the expected results nor the import', async () => {
        const rendered = await openPreview(session(), previewWithWhitemark);
        // One row behind the gate, unchecked, with its chip
        expect(lockedWhitemark().getByRole('checkbox', { hidden: true })).toHaveAttribute('data-state', 'unchecked');
        expect(lockedWhitemark().getByText('EE')).toBeInTheDocument();
        expect(screen.queryByTestId('config-preset-import-item-whitemark-whitemark')).not.toBeInTheDocument();
        expect(await simulatedTypes(rendered)).toEqual(['platform', 'branding', 'messages']);
        await resolveSimulation(rendered);
        await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
        await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
        expect((operation(rendered, 'ConfigPresetImportWizardStartMutation').request.variables.selections as { type: string }[]).map(({ type }) => type)).toEqual(['platform', 'branding', 'messages']);
      });

      it('opens the license dialog instead of being selected', async () => {
        const { user } = await renderPreview(session(), [], previewWithWhitemark);
        await user.click(screen.getByRole('button', { name: ENTERPRISE_EDITION_GATE }));
        expect(await screen.findByText('OpenCTI Enterprise Edition (EE) license agreement')).toBeInTheDocument();
        expect(lockedWhitemark().getByRole('checkbox', { hidden: true })).toHaveAttribute('data-state', 'unchecked');
      });

      it('is not counted by its group, which can be cleared and checked again without ever selecting it', async () => {
        const { user } = await renderPreview(session(), [], previewWithWhitemark);
        // Everything that can be selected is, and the type has nothing to count
        expect(checkbox('Platform settings (4/4)')).toHaveAttribute('data-state', 'checked');
        await user.click(checkbox('Platform settings (4/4)'));
        expect(checkbox('Platform settings (0/4)')).toHaveAttribute('data-state', 'unchecked');
        await user.click(checkbox('Platform settings (0/4)'));
        expect(checkbox('Platform settings (4/4)')).toHaveAttribute('data-state', 'checked');
        expect(lockedWhitemark().getByRole('checkbox', { hidden: true })).toHaveAttribute('data-state', 'unchecked');
      });

      it('is not sent from a selection saved before, either', async () => {
        await openPreview(session({ revision: 2, selections: [{ type: 'whitemark', items: ['whitemark'], excluded_items: null }] }), previewWithWhitemark);
        expect(lockedWhitemark().getByRole('checkbox', { hidden: true })).toHaveAttribute('data-state', 'unchecked');
        expect(screen.getByRole('button', { name: 'Apply' })).toBeDisabled();
      });

      it('is read again as soon as a license is activated, without a refresh: its item comes selected, and the expected results are asked again with it', async () => {
        const rendered = await renderPreview(session(), [], previewWithWhitemark);
        const askedBefore = dryRuns(rendered).length;
        const previewReads = () => rendered.relayEnv.mock.getAllOperations().filter((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportPreviewStartMutation').length;
        expect(previewReads()).toBe(0);
        await act(async () => {
          enterpriseEdition.activate();
        });
        await waitFor(() => expect(previewReads()).toBe(1));
        await resolvePreview(rendered, previewWithWhitemarkUnlocked);
        expect(screen.queryByRole('button', { name: ENTERPRISE_EDITION_GATE })).not.toBeInTheDocument();
        expect(whitemarkRow().queryByText('EE')).not.toBeInTheDocument();
        expect(whitemarkRow().getByRole('checkbox')).toHaveAttribute('data-state', 'checked');
        await waitFor(() => expect(dryRuns(rendered).length).toBeGreaterThan(askedBefore));
        expect(await simulatedTypes(rendered)).toEqual(['platform', 'branding', 'messages', 'whitemark']);
        // The checkbox is the user's again
        await rendered.user.click(whitemarkRow().getByRole('checkbox'));
        expect(whitemarkRow().getByRole('checkbox')).toHaveAttribute('data-state', 'unchecked');
      });

      it('keeps the selection made until the license is activated, and saves the new one', async () => {
        const rendered = await renderPreview(session(), [], previewWithWhitemark);
        await rendered.user.click(checkbox('Messages (1/1)'));
        await act(async () => {
          enterpriseEdition.activate();
        });
        await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewStartMutation'));
        await resolvePreview(rendered, previewWithWhitemarkUnlocked);
        expect(checkbox('Messages (0/1)')).toHaveAttribute('data-state', 'unchecked');
        expect(whitemarkRow().getByRole('checkbox')).toHaveAttribute('data-state', 'checked');
        await waitFor(() => expect(lastSimulatedTypes(rendered)).toEqual(['platform', 'branding', 'whitemark']));
        // The selection that is saved holds the type that was unlocked
        await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewSaveMutation'), { timeout: 3000 });
        expect((operation(rendered, 'ConfigPresetImportPreviewSaveMutation').request.variables.selections as { type: string }[]).map(({ type }) => type)).toEqual(['platform', 'branding', 'whitemark']);
      });

      it('comes selected once a license is activated, even when its group was cleared before, as in the export', async () => {
        const rendered = await renderPreview(session(), [], previewWithWhitemark);
        await rendered.user.click(checkbox('Platform settings (4/4)'));
        await act(async () => {
          enterpriseEdition.activate();
        });
        await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewStartMutation'));
        await resolvePreview(rendered, previewWithWhitemarkUnlocked);
        expect(whitemarkRow().getByRole('checkbox')).toHaveAttribute('data-state', 'checked');
        expect(checkbox('Messages (0/1)')).toHaveAttribute('data-state', 'unchecked');
      });

      it('keeps the preview that is shown when the reload that follows a license change fails', async () => {
        const rendered = await renderPreview(session(), [], previewWithWhitemark);
        await act(async () => {
          enterpriseEdition.activate();
        });
        await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewStartMutation'));
        await rejectPreview(rendered, 'elastic down');
        expect(screen.queryByText('This configuration bundle cannot be imported')).not.toBeInTheDocument();
        expect(checkbox('Messages (1/1)')).toBeInTheDocument();
      });

      it.each([
        ['on', true, 'Enabled'],
        ['off', false, 'Disabled'],
      ])('shows its value under its name when it is %s in the bundle', async (_, isEnabled, label) => {
        enterpriseEdition.enabled = true;
        const withValue = {
          ...preview,
          types: [...preview.types, previewType('whitemark', 'Remove Filigran logos', [previewItem('whitemark', 'Remove Filigran logos', { isEnabled })])],
        };
        await openPreview(session(), withValue);
        expect(whitemarkRow().getByText(label)).toBeInTheDocument();
      });

      it('shows nothing under its name when the bundle does not set it', async () => {
        enterpriseEdition.enabled = true;
        const withoutValue = {
          ...preview,
          types: [...preview.types, previewType('whitemark', 'Remove Filigran logos', [previewItem('whitemark', 'Remove Filigran logos', { isEnabled: null })])],
        };
        await openPreview(session(), withoutValue);
        expect(whitemarkRow().queryByText(/Enabled|Disabled/)).not.toBeInTheDocument();
      });

      it('is selected like any type, with no gate, on a platform that has the Enterprise Edition', async () => {
        enterpriseEdition.enabled = true;
        const rendered = await openPreview(session(), previewWithWhitemarkUnlocked);
        expect(screen.queryByRole('button', { name: ENTERPRISE_EDITION_GATE })).not.toBeInTheDocument();
        expect(whitemarkRow().getByRole('checkbox')).toHaveAttribute('data-state', 'checked');
        expect(await simulatedTypes(rendered)).toEqual(['platform', 'branding', 'messages', 'whitemark']);
      });
    });

    it('says why an item exported from an incompatible version is not imported, before any expected result', async () => {
      const incompatible = {
        ...preview,
        types: [
          ...preview.types.slice(0, 2),
          previewType('messages', 'Messages', [previewItem('banner', 'Banner', { incompatibility: 'Exported from a more recent platform: 999.0.0' })]),
        ],
      };
      await openPreview(session(), incompatible);
      const banner = within(screen.getByTestId('config-preset-import-item-messages-banner'));
      expect(banner.getByText('Skipped')).toBeInTheDocument();
      expect(banner.getByText(/Exported from a more recent platform: 999.0.0/)).toBeInTheDocument();
      expect(screen.getByText(/1 exported from an incompatible OpenCTI version will not be imported/)).toBeInTheDocument();
      expect(screen.queryByText(/Compatible with your OpenCTI version/)).not.toBeInTheDocument();
    });

    it('disables Apply with nothing selected', async () => {
      const { user } = await renderPreview();
      await user.click(checkbox('Platform configuration'));
      await user.click(checkbox('Branding (2/2)'));
      await user.click(checkbox('Messages (1/1)'));
      expect(screen.getByRole('button', { name: 'Apply' })).toBeDisabled();
    });

    it('saves the selection 500 ms after the last change, with a revision that only goes up', async () => {
      const rendered = await renderPreview(session({ revision: 3, selections: [{ type: 'messages', items: ['banner'], excluded_items: null }] }));
      vi.useFakeTimers();
      fireEvent.click(checkbox('Messages (1/1)'));
      fireEvent.click(checkbox('Messages (0/1)'));
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportPreviewSaveMutation');
      await act(async () => {
        vi.advanceTimersByTime(499);
      });
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportPreviewSaveMutation');
      await act(async () => {
        vi.advanceTimersByTime(2);
      });
      const save = rendered.relayEnv.mock.getAllOperations().filter((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportPreviewSaveMutation');
      expect(save).toHaveLength(1);
      expect(save[0].request.variables).toEqual({ file_id: 'config_preset/import/id/bundle.zip', selections: [{ type: 'messages', items: null }], revision: 5 });
      vi.useRealTimers();
      await resolve(rendered, 'ConfigPresetImportPreviewSaveMutation', {});
    });

    it('sends a pending save on close', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(checkbox('Messages (1/1)'));
      rendered.unmount();
      expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewSaveMutation');
    });

    it('sends a pending save before Apply, then the import with the current selection', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(checkbox('Messages (1/1)'));
      await resolveSimulation(rendered);
      await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      // The import waits for the answer of the save: the session accepts a save only while it is a draft
      expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewSaveMutation');
      expect(realApplies(rendered)).toHaveLength(0);
      await resolve(rendered, 'ConfigPresetImportPreviewSaveMutation', {});
      await waitFor(() => expect(realApplies(rendered)).toHaveLength(1));
      expect(realApplies(rendered)[0].request.variables).toEqual({
        file_id: 'config_preset/import/id/bundle.zip',
        selections: [{ type: 'platform', items: null }, { type: 'branding', items: null }],
        credentials: [],
        service_accounts: [],
      });
    });

    it('shows a refused bundle under the upload field, which is free again to pick another one', async () => {
      const rendered = await renderWizard(session());
      await rejectPreview(rendered, 'bundle_refused');
      expect(await screen.findByText('This configuration bundle cannot be imported')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Upload a configuration bundle' })).toBeEnabled();
      expect(screen.queryByRole('button', { name: 'Start over' })).not.toBeInTheDocument();
    });

    it('shows the bundle in the disabled upload field, and its reading as a panel under it with a bar, while the preview loads', async () => {
      await renderWizard(session());
      expect(await screen.findByText('Reading your configuration bundle')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Upload a configuration bundle' })).toBeDisabled();
      expect(screen.getByText('bundle.zip')).toBeInTheDocument();
      expect(screen.getByRole('progressbar', { name: 'Reading progress' })).toHaveAttribute('aria-valuenow', '0');
    });

    it('moves the bar with what the backend says of the preview every second, and never back', async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const rendered = await renderWizard(session());
      await resolveRun(rendered, 'ConfigPresetImportPreviewStartMutation', runningRun(40));
      await waitFor(() => expect(screen.getByRole('progressbar', { name: 'Reading progress' })).toHaveAttribute('aria-valuenow', '40'));
      expect(screen.getByText(/40%/)).toBeInTheDocument();
      // A later answer that says less does not send the bar back
      await act(async () => {
        vi.advanceTimersByTime(1000);
      });
      await resolveRun(rendered, 'ConfigPresetImportPreviewRunQuery', runningRun(10));
      expect(screen.getByRole('progressbar', { name: 'Reading progress' })).toHaveAttribute('aria-valuenow', '40');
    });

    it('starts again a preview that was lost, twice at most, then offers to try again', async () => {
      const rendered = await renderWizard(session());
      const starts = () => rendered.relayEnv.mock.getAllOperations().filter((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportPreviewStartMutation');
      const lost = { ...runningRun(20), status: 'LOST' };
      await resolveRun(rendered, 'ConfigPresetImportPreviewStartMutation', lost);
      // Started again without computing again what another tab may have started, the first start computed it again
      await waitFor(() => expect(starts()).toHaveLength(1));
      expect(starts()[0].request.variables.restart).toBe(false);
      await resolveRun(rendered, 'ConfigPresetImportPreviewStartMutation', lost);
      await resolveRun(rendered, 'ConfigPresetImportPreviewStartMutation', lost);
      expect(await screen.findByText('The preview of your configuration bundle stopped')).toBeInTheDocument();
      await rendered.user.click(screen.getByRole('button', { name: 'Try again' }));
      await resolvePreview(rendered, preview);
      expect(await screen.findByRole('button', { name: 'Apply' })).toBeInTheDocument();
    });

    it('starts again a preview the backend no longer has, without counting it as lost', async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const rendered = await renderWizard(session());
      await resolveRun(rendered, 'ConfigPresetImportPreviewStartMutation', runningRun(10));
      for (let i = 0; i < 3; i += 1) {
        await act(async () => {
          vi.advanceTimersByTime(1000);
        });
        // Expired: no run
        await resolveRun(rendered, 'ConfigPresetImportPreviewRunQuery', null);
        await resolveRun(rendered, 'ConfigPresetImportPreviewStartMutation', runningRun(10));
      }
      expect(screen.queryByText('The preview of your configuration bundle stopped')).not.toBeInTheDocument();
      expect(screen.getByText('Reading your configuration bundle')).toBeInTheDocument();
    });

    it('follows the run that replaced its own when its result is gone, and computes it again when it is the same run', async () => {
      const rendered = await renderWizard(session());
      const starts = () => rendered.relayEnv.mock.getAllOperations().filter((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportPreviewStartMutation');
      await resolveRun(rendered, 'ConfigPresetImportPreviewStartMutation', doneRun('preview-first'));
      // Replaced by another start: the newer run is followed, nothing is started
      await resolve(rendered, 'ConfigPresetImportPreviewResultQuery', { Query: () => ({ configPresetImportPreviewResult: null }) });
      await resolveRun(rendered, 'ConfigPresetImportPreviewRunQuery', doneRun('preview-newer'));
      await waitFor(() => expect(operation(rendered, 'ConfigPresetImportPreviewResultQuery').request.variables.run_id).toBe('preview-newer'));
      expect(starts()).toHaveLength(0);
      // Still the run followed, but its result is gone: computed again, the backend would answer the same run
      await resolve(rendered, 'ConfigPresetImportPreviewResultQuery', { Query: () => ({ configPresetImportPreviewResult: null }) });
      await resolveRun(rendered, 'ConfigPresetImportPreviewRunQuery', doneRun('preview-newer'));
      await waitFor(() => expect(starts()).toHaveLength(1));
      expect(starts()[0].request.variables.restart).toBe(true);
      await resolvePreview(rendered, preview);
      expect(await screen.findByRole('button', { name: 'Apply' })).toBeInTheDocument();
    });

    it('computes the preview again when the wizard opens, not reusing one the backend kept', async () => {
      const rendered = await renderWizard(session());
      await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewStartMutation'));
      expect(operation(rendered, 'ConfigPresetImportPreviewStartMutation').request.variables.restart).toBe(true);
    });

    describe('a request of the preview that fails', () => {
      // The state of the run cannot be read: a network blip, a node that restarts
      const failPoll = async (rendered: Rendered) => {
        await act(async () => {
          vi.advanceTimersByTime(1000);
        });
        await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewRunQuery'));
        await act(async () => {
          rendered.relayEnv.mock.reject(operation(rendered, 'ConfigPresetImportPreviewRunQuery'), new Error('Bad gateway'));
          await settle();
        });
        await act(async () => {
          vi.advanceTimersByTime(1000);
        });
      };

      it('is sent again, and the preview is followed to its end', async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        const rendered = await renderWizard(session());
        await resolveRun(rendered, 'ConfigPresetImportPreviewStartMutation', runningRun(10));
        await failPoll(rendered);
        await failPoll(rendered);
        await act(async () => {
          vi.advanceTimersByTime(1000);
        });
        await resolveRun(rendered, 'ConfigPresetImportPreviewRunQuery', doneRun('preview-after-failures'));
        await resolve(rendered, 'ConfigPresetImportPreviewResultQuery', { Query: () => ({ configPresetImportPreviewResult: preview }) });
        expect(await screen.findByRole('button', { name: 'Apply' })).toBeInTheDocument();
      });

      it('offers to try again when it keeps failing, instead of calling the bundle invalid', async () => {
        vi.useFakeTimers({ shouldAdvanceTime: true });
        const rendered = await renderWizard(session());
        await resolveRun(rendered, 'ConfigPresetImportPreviewStartMutation', runningRun(10));
        await failPoll(rendered);
        await failPoll(rendered);
        await failPoll(rendered);
        expect(await screen.findByText('The preview of your configuration bundle stopped')).toBeInTheDocument();
        expect(screen.queryByText('This configuration bundle cannot be imported')).not.toBeInTheDocument();
        expect(screen.getByRole('button', { name: 'Try again' })).toBeInTheDocument();
      });
    });

    it('says what to do with a bundle too large to be previewed', async () => {
      const rendered = await renderWizard(session());
      await resolveRun(rendered, 'ConfigPresetImportPreviewStartMutation', { ...runningRun(100), status: 'FAILED', error_reason: 'preview_too_large', error_message: 'too large' });
      expect(await screen.findByText('This configuration bundle is too large to preview')).toBeInTheDocument();
      expect(screen.getByText('Export fewer families in each bundle, then upload them one after the other.')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Upload a configuration bundle' })).toBeEnabled();
    });

    it('cancels a preview that is loading: the zip is deleted, which stops its preview, and the upload comes back', async () => {
      const rendered = await renderWizard(session());
      // Nothing answered yet: the loader has a way out
      expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewStartMutation');
      await rendered.user.click(await screen.findByRole('button', { name: 'Cancel' }));
      // No confirmation: nothing was selected. The session is cleared with its file, which stops the preview on the backend
      expect(operation(rendered, 'ConfigPresetImportWizardClearMutation').request.variables).toEqual({ delete_file: true });
      await resolve(rendered, 'ConfigPresetImportWizardClearMutation', {});
      expect(await screen.findByRole('button', { name: 'Upload a configuration bundle' })).toBeInTheDocument();
    });

    it('stops following the preview when the wizard is closed while it loads', async () => {
      const rendered = await renderWizard(session());
      expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewStartMutation');
      rendered.unmount();
      await resolveRun(rendered, 'ConfigPresetImportPreviewStartMutation', doneRun('closed'));
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportPreviewResultQuery');
    });

    it('goes back to the upload step when the file is missing', async () => {
      const rendered = await renderWizard(session());
      await rejectPreview(rendered, 'file_missing');
      expect(await screen.findByText('The uploaded file no longer exists')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Upload a configuration bundle' })).toBeInTheDocument();
    });

    it('asks a confirmation before Start over, which deletes the pending zip', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Start over' }));
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportWizardClearMutation');
      await rendered.user.click(within(screen.getByRole('dialog', { name: 'Start over' })).getByRole('button', { name: 'Start over' }));
      expect(operation(rendered, 'ConfigPresetImportWizardClearMutation').request.variables).toEqual({ delete_file: true });
    });
  });

  describe('preview, requests that fail', () => {
    const rejectSave = async (rendered: Rendered, reason: string) => {
      await act(async () => {
        const target = rendered.relayEnv.mock.getAllOperations().filter((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportPreviewSaveMutation').pop()!;
        rendered.relayEnv.mock.reject(target, { res: { errors: [{ message: reason, extensions: { code: 'FUNCTIONAL_ERROR', data: { reason } } }] } } as unknown as Error);
      });
    };

    it('goes back to the upload when the save says the file is missing', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(checkbox('Messages (1/1)'));
      await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewSaveMutation'), { timeout: 2000 });
      await rejectSave(rendered, 'file_missing');
      expect(await screen.findByText('The uploaded file no longer exists')).toBeInTheDocument();
    });

    it('sends one import when Apply is clicked twice while the save is pending', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(checkbox('Messages (1/1)'));
      await resolveSimulation(rendered);
      await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      // The save is in flight and the import is not sent yet: Apply cannot start a second one
      expect(screen.getByRole('button', { name: 'Apply' })).toBeDisabled();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      expect(realApplies(rendered)).toHaveLength(0);
      await resolve(rendered, 'ConfigPresetImportPreviewSaveMutation', {});
      await waitFor(() => expect(realApplies(rendered)).toHaveLength(1));
      await act(async () => {});
      expect(realApplies(rendered)).toHaveLength(1);
    });

    it('waits for a save already sent by its delay before sending the import', async () => {
      const rendered = await renderPreview();
      vi.useFakeTimers();
      fireEvent.click(checkbox('Messages (1/1)'));
      // The 500 ms delay ends before Apply: the save is sent and its answer is not in yet
      await act(async () => {
        vi.advanceTimersByTime(501);
      });
      vi.useRealTimers();
      expect(operationNames(rendered)).toContain('ConfigPresetImportPreviewSaveMutation');
      await resolveSimulation(rendered);
      await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      expect(realApplies(rendered)).toHaveLength(0);
      expect(screen.getByRole('button', { name: 'Apply' })).toBeDisabled();
      await resolve(rendered, 'ConfigPresetImportPreviewSaveMutation', {});
      await waitFor(() => expect(realApplies(rendered)).toHaveLength(1));
    });

    it('waits for every save in flight, not only the last one, before sending the import', async () => {
      const rendered = await renderPreview();
      const saves = () => rendered.relayEnv.mock.getAllOperations().filter((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportPreviewSaveMutation');
      vi.useFakeTimers();
      // Two saves sent by their delay, neither answered
      fireEvent.click(checkbox('Messages (1/1)'));
      await act(async () => {
        vi.advanceTimersByTime(501);
      });
      fireEvent.click(checkbox('Messages (0/1)'));
      await act(async () => {
        vi.advanceTimersByTime(501);
      });
      vi.useRealTimers();
      expect(saves()).toHaveLength(2);
      const [first, second] = saves();
      await resolveSimulation(rendered);
      await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      // The second save is answered first: the first one is still in flight
      await act(async () => {
        rendered.relayEnv.mock.resolve(second, MockPayloadGenerator.generate(second, {}));
      });
      await act(async () => {});
      expect(realApplies(rendered)).toHaveLength(0);
      await act(async () => {
        rendered.relayEnv.mock.resolve(first, MockPayloadGenerator.generate(first, {}));
      });
      await waitFor(() => expect(realApplies(rendered)).toHaveLength(1));
    });

    it('disables the selection and the modes while Apply waits for the save', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(checkbox('Messages (1/1)'));
      await resolveSimulation(rendered);
      await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
      expect(screen.getByRole('combobox', { name: 'Existing theme: When it already exists' })).toBeEnabled();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      // A change now would be saved after the import is sent, when the session is no longer a draft
      expect(checkbox('Messages (0/1)')).toBeDisabled();
      expect(checkbox('Platform configuration')).toBeDisabled();
      expect(within(screen.getByTestId('config-preset-import-item-branding-theme--2')).getByRole('checkbox')).toBeDisabled();
      expect(screen.getByRole('combobox', { name: 'Existing theme: When it already exists' })).toBeDisabled();
      await resolve(rendered, 'ConfigPresetImportPreviewSaveMutation', {});
      await waitFor(() => expect(realApplies(rendered)).toHaveLength(1));
    });

    it('applies once the save is answered, even when the save failed', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(checkbox('Messages (1/1)'));
      await resolveSimulation(rendered);
      await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      expect(realApplies(rendered)).toHaveLength(0);
      await rejectSave(rendered, 'error');
      await waitFor(() => expect(realApplies(rendered)).toHaveLength(1));
    });

    it('drops the expected results of the previous selection when the new ones cannot be computed', async () => {
      const rendered = await renderPreview(session(), [{ type: 'messages', key: 'banner', status: 'OVERWRITTEN', reason: null }]);
      expect(await screen.findByText('Overwritten')).toBeInTheDocument();
      await rendered.user.click(checkbox('Platform configuration'));
      await waitFor(() => expect(dryRuns(rendered).length).toBeGreaterThan(0), { timeout: 2000 });
      await reject(rendered, 'ConfigPresetImportWizardDryRunStartMutation', 'error');
      await waitFor(() => expect(screen.queryByText('Overwritten')).not.toBeInTheDocument());
    });
  });

  describe('the row of a group or a type', () => {
    const chevron = (name: string) => screen.getByRole('button', { name: new RegExp(`^(Expand|Collapse) ${name} \\(`) });
    const isOpen = (name: string) => chevron(name).getAttribute('aria-expanded') === 'true';
    const row = (name: string) => chevron(name).closest('[data-testid="config-preset-expandable-row"]') as HTMLElement;

    it('opens and closes on a click on the row, its description included', async () => {
      const rendered = await openPreview(session(), preview, false);
      const wasOpen = isOpen('Platform settings');
      await rendered.user.click(row('Platform settings'));
      expect(isOpen('Platform settings')).toBe(!wasOpen);
      if (!isOpen('Platform settings')) {
        await rendered.user.click(row('Platform settings'));
      }
      const typeWasOpen = isOpen('Branding');
      await rendered.user.click(screen.getByText('Branding description'));
      expect(isOpen('Branding')).toBe(!typeWasOpen);
    });

    it('checks with its label and chooses with its select, without opening or closing', async () => {
      const rendered = await openPreview(session(), preview, false);
      if (!isOpen('Platform settings')) {
        await rendered.user.click(chevron('Platform settings'));
      }
      const typeWasOpen = isOpen('Branding');
      const brandingState = () => screen.getByRole('checkbox', { name: /^Branding \(/ }).getAttribute('data-state');
      const stateBefore = brandingState();
      await rendered.user.click(screen.getByText(/^Branding \(/));
      // Unchecked but for the theme the platform configuration depends on
      expect(brandingState()).not.toBe(stateBefore);
      expect(isOpen('Branding')).toBe(typeWasOpen);
      await rendered.user.click(screen.getByText(/^Branding \(/));
      await rendered.user.click(screen.getByRole('combobox', { name: 'Branding: Apply to all' }));
      await rendered.user.click(await screen.findByRole('option', { name: 'Add as a copy' }));
      expect(screen.getByRole('combobox', { name: 'Branding: Apply to all' })).toHaveTextContent('Add as a copy');
      expect(isOpen('Branding')).toBe(typeWasOpen);
      expect(isOpen('Platform settings')).toBe(true);
    });
  });

  describe('preview, what is not imported', () => {
    it('lists the files of the bundle that cannot be imported', async () => {
      await renderPreview(session(), [], { ...preview, ignored: ['README.txt', 'other/unknown.json'] });
      expect(screen.getByText('Some files of the bundle cannot be imported')).toBeInTheDocument();
      expect(screen.getByText('README.txt, other/unknown.json')).toBeInTheDocument();
    });

    it('keeps the bundle when the confirmation of Start over is cancelled or dismissed', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Start over' }));
      await rendered.user.click(within(screen.getByRole('dialog', { name: 'Start over' })).getByRole('button', { name: 'Cancel' }));
      await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Start over' })).not.toBeInTheDocument());
      await rendered.user.click(screen.getByRole('button', { name: 'Start over' }));
      await rendered.user.keyboard('{Escape}');
      await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Start over' })).not.toBeInTheDocument());
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportWizardClearMutation');
    });
  });

  describe('apply, progress and result', () => {
    it('shows the progress while the import runs, then the result with the report', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      expect(await screen.findByText('Applying your configuration')).toBeInTheDocument();
      await resolve(rendered, 'ConfigPresetImportWizardStartMutation', {});
      const finished = session({
        status: 'FINISHED',
        outcome: 'COMPLETED',
        total: 2,
        report_id: 'config_preset/history/id/import-report.json',
        results: [processed('messages', 'banner', 'OVERWRITTEN'), processed('branding', 'theme--1', 'FAILED', 'Theme name already exists')],
      });
      await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: finished }) });
      expect(await screen.findByText('Import finished')).toBeInTheDocument();
      expect(screen.getByText('Platform settings (1/2)')).toBeInTheDocument();
      expect(screen.getByText('0 created, 1 overwritten, 0 up to date, 0 skipped, 1 failed')).toBeInTheDocument();
      expect(screen.getByRole('link', { name: 'Download report' })).toHaveAttribute('href', expect.stringContaining(encodeURIComponent('config_preset/history/id/import-report.json')));
    });

    it('names the section in each chevron, and links it to what it shows', async () => {
      await renderPreview();
      const chevron = screen.getByRole('button', { name: /^Collapse Platform settings/ });
      expect(chevron).toHaveAttribute('aria-expanded', 'true');
      expect(document.getElementById(chevron.getAttribute('aria-controls')!)).toBeInTheDocument();
    });

    it('keeps the progress until the session is read after the apply, instead of going back to the preview of a zip that is gone', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      await resolve(rendered, 'ConfigPresetImportWizardStartMutation', {});
      // The session in hand is still the draft: the preview would ask for the zip that the import deleted
      expect(screen.getByText('Applying your configuration')).toBeInTheDocument();
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportPreviewStartMutation');
      await resolve(rendered, 'ConfigPresetImportWizardQuery', {
        Query: () => ({ configPresetImportSession: session({ status: 'FINISHED', outcome: 'COMPLETED', total: 1, results: [processed('messages', 'banner', 'OVERWRITTEN')] }) }),
      });
      expect(await screen.findByText('Import finished')).toBeInTheDocument();
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportPreviewStartMutation');
    });

    it('keeps the preview and goes back to the upload when the apply says the file is missing', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      await reject(rendered, 'ConfigPresetImportWizardStartMutation', 'file_missing');
      expect(await screen.findByText('The uploaded file no longer exists')).toBeInTheDocument();
    });

    it('reads the settings after an import already finished when its session is first read', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      await resolve(rendered, 'ConfigPresetImportWizardStartMutation', { ConfigPresetImportSession: () => ({ status: 'APPLYING' }) });
      // A small import: never read as applying
      await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: session({ status: 'FINISHED', total: 1, outcome: 'COMPLETED' }) }) });
      await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportWizardSettingsQuery'));
    });

    it('reads the settings and the entity settings once its import is finished, so that the hidden entity types need no refresh', async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      // The import answers once it is applying: the session is read, and followed every five seconds
      await resolve(rendered, 'ConfigPresetImportWizardStartMutation', { ConfigPresetImportSession: () => ({ status: 'APPLYING' }) });
      await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: session({ status: 'APPLYING', total: 3 }) }) });
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportWizardSettingsQuery');
      await act(async () => {
        vi.advanceTimersByTime(5000);
      });
      await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: session({ status: 'FINISHED', total: 3, outcome: 'COMPLETED' }) }) });
      await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportWizardSettingsQuery'));
      await resolve(rendered, 'ConfigPresetImportWizardSettingsQuery', { EntitySetting: () => ({ id: 'entity-setting-1', platform_hidden_type: true }) });
      expect(rendered.relayEnv.getStore().getSource().get('entity-setting-1')).toMatchObject({ platform_hidden_type: true });
    });

    it('reads the settings once an import closed while it applies is finished, the wizard gone', async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      await resolve(rendered, 'ConfigPresetImportWizardStartMutation', { ConfigPresetImportSession: () => ({ status: 'APPLYING' }) });
      await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: session({ status: 'APPLYING', total: 3 }) }) });
      // The X of the dialog during the progress: the wizard is unmounted
      rendered.unmount();
      await act(async () => {
        vi.advanceTimersByTime(5000);
      });
      await resolve(rendered, 'ConfigPresetImportWizardStatusQuery', { Query: () => ({ configPresetImportSession: { status: 'APPLYING' } }) });
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportWizardSettingsQuery');
      await act(async () => {
        vi.advanceTimersByTime(5000);
      });
      await resolve(rendered, 'ConfigPresetImportWizardStatusQuery', { Query: () => ({ configPresetImportSession: { status: 'FINISHED' } }) });
      await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportWizardSettingsQuery'));
      // Followed until it ends, not after
      const statusReads = operationNames(rendered).filter((name) => name === 'ConfigPresetImportWizardStatusQuery').length;
      await act(async () => {
        vi.advanceTimersByTime(15000);
      });
      expect(operationNames(rendered).filter((name) => name === 'ConfigPresetImportWizardStatusQuery')).toHaveLength(statusReads);
    });

    it('follows an import closed before its apply answered', async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      rendered.unmount();
      await resolve(rendered, 'ConfigPresetImportWizardStartMutation', { ConfigPresetImportSession: () => ({ status: 'APPLYING' }) });
      await act(async () => {
        vi.advanceTimersByTime(5000);
      });
      await resolve(rendered, 'ConfigPresetImportWizardStatusQuery', { Query: () => ({ configPresetImportSession: { status: 'FINISHED' } }) });
      await waitFor(() => expect(operationNames(rendered)).toContain('ConfigPresetImportWizardSettingsQuery'));
    });

    it('reads the settings when the wizard opened again finds the import it followed finished', async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      await resolve(rendered, 'ConfigPresetImportWizardStartMutation', { ConfigPresetImportSession: () => ({ status: 'APPLYING' }) });
      await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: session({ status: 'APPLYING', total: 3 }) }) });
      rendered.unmount();
      const reopened = await renderWizard(session({ status: 'FINISHED', total: 3, outcome: 'COMPLETED' }));
      await waitFor(() => expect(operationNames(reopened)).toContain('ConfigPresetImportWizardSettingsQuery'));
    });

    it('leaves the follow of a closed import to the wizard opened again', async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      await resolve(rendered, 'ConfigPresetImportWizardStartMutation', { ConfigPresetImportSession: () => ({ status: 'APPLYING' }) });
      await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: session({ status: 'APPLYING', total: 3 }) }) });
      rendered.unmount();
      await renderWizard(session({ status: 'APPLYING', total: 3 }));
      await act(async () => {
        vi.advanceTimersByTime(5000);
      });
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportWizardStatusQuery');
    });

    describe('result', () => {
      const finished = (results: unknown[], overrides: Record<string, unknown> = {}) => session({
        status: 'FINISHED',
        outcome: 'COMPLETED',
        total: results.length,
        results,
        ...overrides,
      });
      // The items come in the order they were processed: the theme the platform depends on first
      const allImported = [processed('branding', 'theme--1', 'CREATED'), processed('platform', 'platform', 'OVERWRITTEN'), processed('messages', 'banner', 'OVERWRITTEN')];
      const oneFailed = [processed('branding', 'theme--1', 'FAILED', 'Theme name already exists'), processed('platform', 'platform', 'OVERWRITTEN'), processed('messages', 'banner', 'OVERWRITTEN')];

      const row = (label: string) => screen.getByText(label).closest('[data-testid="config-preset-result-row"]') as HTMLElement;
      const open = async (rendered: Rendered, label: string) => {
        await rendered.user.click(screen.getByRole('button', { name: `Expand ${label}` }));
      };

      it('shows every group closed, with what went well out of all its items and a tick when nothing needs a look', async () => {
        await renderWizard(finished(allImported));
        const chevron = screen.getByRole('button', { name: 'Expand Platform settings (3/3)' });
        expect(chevron).toHaveAttribute('aria-expanded', 'false');
        expect(within(row('Platform settings (3/3)')).getByTestId('config-preset-result-success')).toBeInTheDocument();
        // Closed: the types are not shown
        expect(screen.queryByText('Messages (1/1)')).not.toBeInTheDocument();
        expect(screen.getByText('3 of 3 items imported or already up to date, in 1 group')).toBeInTheDocument();
        expect(screen.getByText('1 created, 2 overwritten, 0 up to date, 0 skipped, 0 failed')).toBeInTheDocument();
      });

      it('opens and closes a group or a type on a click anywhere on its row', async () => {
        const rendered = await renderWizard(finished(oneFailed));
        await rendered.user.click(screen.getByText('Platform settings (2/3)'));
        expect(screen.getByRole('button', { name: 'Collapse Platform settings (2/3)' })).toHaveAttribute('aria-expanded', 'true');
        await rendered.user.click(within(row('Branding (0/1)')).getByText('1 failed'));
        expect(screen.getByText('Theme name already exists')).toBeInTheDocument();
        await rendered.user.click(row('Platform settings (2/3)'));
        expect(screen.queryByText('Branding (0/1)')).not.toBeInTheDocument();
      });

      it('shows the types of an opened group in the order of the selection, without listing the items that went well', async () => {
        const rendered = await renderWizard(finished(allImported));
        await open(rendered, 'Platform settings (3/3)');
        expect(screen.getByRole('button', { name: 'Collapse Platform settings (3/3)' })).toHaveAttribute('aria-expanded', 'true');
        const lines = ['Platform configuration (1/1)', 'Branding (1/1)', 'Messages (1/1)'].map((name) => screen.getByText(name));
        lines.slice(1).forEach((line, index) => expect(lines[index].compareDocumentPosition(line) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy());
        // What the import did, as the description of the type
        expect(within(row('Branding (1/1)')).getByText('1 created')).toBeInTheDocument();
        expect(screen.getAllByTestId('config-preset-result-success')).toHaveLength(4);
        // Nothing below a type where all went well: no chevron
        expect(within(row('Branding (1/1)')).queryByRole('button')).not.toBeInTheDocument();
        expect(screen.queryByText('Import theme')).not.toBeInTheDocument();
        expect(screen.queryByText('Banner')).not.toBeInTheDocument();
      });

      it('marks in red the group and the type of a failure, and lists the failed item under its type', async () => {
        const rendered = await renderWizard(finished(oneFailed));
        expect(within(row('Platform settings (2/3)')).getByTestId('config-preset-result-error')).toBeInTheDocument();
        await open(rendered, 'Platform settings (2/3)');
        expect(within(row('Branding (0/1)')).getByTestId('config-preset-result-error')).toBeInTheDocument();
        expect(within(row('Branding (0/1)')).getByText('1 failed')).toBeInTheDocument();
        // The type is closed too: its items are below its chevron
        expect(screen.queryByText('Import theme')).not.toBeInTheDocument();
        await open(rendered, 'Branding (0/1)');
        expect(screen.getByText('Import theme')).toBeInTheDocument();
        expect(screen.getByText('Failed')).toBeInTheDocument();
        expect(screen.getByText('Theme name already exists')).toBeInTheDocument();
        // What went well is not listed
        expect(screen.queryByText('Banner')).not.toBeInTheDocument();
      });

      it('marks in orange what was skipped for a reason, and leaves what the platform had as it is as a success', async () => {
        const rendered = await renderWizard(finished([
          { ...processed('messages', 'banner', 'SKIPPED', 'Already up to date'), code: 'unchanged' },
          processed('platform', 'platform', 'SKIPPED', 'Nothing to import'),
        ]));
        expect(within(row('Platform settings (1/2)')).getByTestId('config-preset-result-warning')).toBeInTheDocument();
        await open(rendered, 'Platform settings (1/2)');
        expect(within(row('Platform configuration (0/1)')).getByTestId('config-preset-result-warning')).toBeInTheDocument();
        expect(within(row('Messages (1/1)')).getByTestId('config-preset-result-success')).toBeInTheDocument();
        expect(within(row('Messages (1/1)')).getByText('1 up to date')).toBeInTheDocument();
        await open(rendered, 'Platform configuration (0/1)');
        expect(screen.getByText('Nothing to import')).toBeInTheDocument();
        expect(screen.queryByText('Already up to date')).not.toBeInTheDocument();
      });

      it('gives a red failure precedence over an orange skip on the group', async () => {
        await renderWizard(finished([...oneFailed, processed('platform', 'platform-2', 'SKIPPED', 'Nothing to import')]));
        expect(within(row('Platform settings (2/4)')).getByTestId('config-preset-result-error')).toBeInTheDocument();
      });

      it('puts the connectors under their group, and says that the ones created are stopped', async () => {
        const rendered = await renderWizard(finished([...allImported, processed('connectors', 'mitre', 'CREATED')]));
        expect(screen.getByText('Integrations (1/1)')).toBeInTheDocument();
        expect(screen.queryByText('MITRE')).not.toBeInTheDocument();
        await open(rendered, 'Integrations (1/1)');
        expect(within(row('Connectors (1/1)')).getByText('1 created')).toBeInTheDocument();
        expect(screen.getByText('4 of 4 items imported or already up to date, in 2 groups')).toBeInTheDocument();
        expect(screen.getByText('The connectors and feeds created are stopped')).toBeInTheDocument();
      });

      it('says one item and one group in the singular', async () => {
        await renderWizard(finished([processed('messages', 'banner', 'OVERWRITTEN')]));
        expect(screen.getByText('1 of 1 item imported or already up to date, in 1 group')).toBeInTheDocument();
      });

      it('does not say the connectors are stopped when none was created', async () => {
        await renderWizard(finished(allImported));
        expect(screen.queryByText('The connectors and feeds created are stopped')).not.toBeInTheDocument();
      });

      it('lists the first problems only, and sends to the report for the rest', async () => {
        const failures = Array.from({ length: 100 }, (_, index) => processed('messages', `banner-${index}`, 'FAILED', 'Bad value'));
        const counted = { ...progressOf(failures), type_counts: [{ ...progressOf(failures).type_counts[0], failed: 150 }] };
        const rendered = await renderWizard(finished([], { ...counted, report_id: 'config_preset/history/id/import-report.json' }));
        await open(rendered, 'Platform settings (0/150)');
        await open(rendered, 'Messages (0/150)');
        expect(screen.getAllByText('Bad value')).toHaveLength(100);
        expect(screen.getByText('The first 100 of 150 are listed. The report holds the complete list.')).toBeInTheDocument();
      });

      it('does not send to a report that was not written', async () => {
        const failures = Array.from({ length: 3 }, (_, index) => processed('messages', `banner-${index}`, 'FAILED', 'Bad value'));
        const counted = { ...progressOf(failures), type_counts: [{ ...progressOf(failures).type_counts[0], failed: 5 }] };
        const rendered = await renderWizard(finished([], counted));
        await open(rendered, 'Platform settings (0/5)');
        await open(rendered, 'Messages (0/5)');
        expect(screen.getByText('The first 3 of 5 are listed.')).toBeInTheDocument();
      });

      it('sends to the report for a type whose problems came after the first ones of the import', async () => {
        const failures = [processed('messages', 'banner', 'FAILED', 'Bad value')];
        const counted = { ...progressOf(failures), problems: [] };
        const rendered = await renderWizard(finished([], { ...counted, report_id: 'config_preset/history/id/import-report.json' }));
        await open(rendered, 'Platform settings (0/1)');
        await open(rendered, 'Messages (0/1)');
        expect(screen.getByText('The report lists the items to check.')).toBeInTheDocument();
      });

      it('says why a type of an interrupted import has no item to check listed', async () => {
        const failures = [processed('messages', 'banner', 'FAILED', 'Bad value')];
        // The problems of the type came after the first ones the session keeps
        const counted = { ...progressOf(failures), problems: [] };
        const rendered = await renderWizard(session({ status: 'INTERRUPTED', total: 3, results: [], ...counted }));
        await open(rendered, 'Platform settings (0/1)');
        await open(rendered, 'Messages (0/1)');
        expect(screen.getByText('Only the first problems of the import are kept.')).toBeInTheDocument();
      });

      it('shows the groups of an interrupted import the same way', async () => {
        const rendered = await renderWizard(session({ status: 'INTERRUPTED', total: 3, results: oneFailed.slice(0, 2) }));
        expect(screen.getByText('Items processed before the stop')).toBeInTheDocument();
        await open(rendered, 'Platform settings (1/2)');
        expect(within(row('Platform configuration (1/1)')).getByText('1 overwritten')).toBeInTheDocument();
        await open(rendered, 'Branding (0/1)');
        expect(screen.getByText('Theme name already exists')).toBeInTheDocument();
      });
    });

    it('does not ask for the result of every item when the import is real: it follows the session', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      expect(realApplies(rendered)).toHaveLength(1);
      expect(realApplies(rendered)[0].request.node.params.text).not.toContain('results');
    });

    it('lists the items to check and the last items processed with their type, their reason and their status, in details closed by default', async () => {
      const rendered = await renderWizard(session({
        status: 'APPLYING',
        total: 4,
        results: [processed('messages', 'banner', 'FAILED', 'Unknown message'), processed('branding', 'theme--1', 'CREATED')],
      }));
      const details = screen.getByTestId('config-preset-progress-details');
      expect(within(details).getByText('1 to check')).toBeInTheDocument();
      expect(screen.queryByText('Items to check (1)')).not.toBeInTheDocument();
      await rendered.user.click(within(details).getByRole('button', { name: 'Expand details' }));
      expect(screen.getByText('Items to check (1)')).toBeInTheDocument();
      expect(screen.getByText('Last items processed')).toBeInTheDocument();
      const [problem, ...recent] = screen.getAllByTestId('config-preset-processed-item');
      expect(within(problem).getByText('Banner')).toBeInTheDocument();
      expect(within(problem).getByText('Messages · Unknown message')).toBeInTheDocument();
      expect(within(problem).getByText('Failed')).toBeInTheDocument();
      expect(recent).toHaveLength(2);
      expect(within(recent[1]).getByText('Import theme')).toBeInTheDocument();
      expect(within(recent[1]).getByText('Branding')).toBeInTheDocument();
      expect(within(recent[1]).getByText('Created')).toBeInTheDocument();
    });

    it('shows the progress of the family being imported, the one of the last item processed, next to the overall progress', async () => {
      await renderWizard(session({
        status: 'APPLYING',
        total: 5,
        type_totals: [{ type: 'branding', total: 2 }, { type: 'messages', total: 3 }],
        results: [processed('branding', 'theme--1', 'CREATED'), processed('messages', 'banner', 'OVERWRITTEN'), processed('messages', 'footer', 'CREATED')],
      }));
      expect(screen.getByText('60% (3 of 5 items processed)')).toBeInTheDocument();
      expect(screen.getByText('Messages · 2 of 3')).toBeInTheDocument();
      expect(screen.getByRole('progressbar', { name: 'Type progress' })).toHaveAttribute('aria-valuenow', '66');
    });

    it('shows no type line for an import started before the totals were kept', async () => {
      await renderWizard(session({ status: 'APPLYING', total: 5, type_totals: null, results: [processed('messages', 'banner', 'OVERWRITTEN')] }));
      expect(screen.getByText('20% (1 of 5 items processed)')).toBeInTheDocument();
      expect(screen.queryByRole('progressbar', { name: 'Type progress' })).not.toBeInTheDocument();
    });

    it('shows no type line before the first item is processed, even when the totals are known', async () => {
      await renderWizard(session({
        status: 'APPLYING',
        total: 5,
        type_totals: [{ type: 'branding', total: 2 }, { type: 'messages', total: 3 }],
        results: [],
      }));
      expect(screen.getByText('0% (0 of 5 items processed)')).toBeInTheDocument();
      expect(screen.queryByRole('progressbar', { name: 'Type progress' })).not.toBeInTheDocument();
    });

    it('shows one decimal below 1% so that a running import does not read 0%', async () => {
      await renderWizard(session({ status: 'APPLYING', total: 54542, processed: 143, recent: [], type_counts: [] }));
      expect(screen.getByText(/^0\.2% \(143 of/)).toBeInTheDocument();
      expect(screen.getByRole('progressbar', { name: 'Import progress' })).toHaveAttribute('aria-valuenow', '0.2');
    });

    it('resumes on the progress screen when the session is applying, and polls every five seconds until it changes', async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const applying = session({ status: 'APPLYING', total: 4, results: [processed('messages', 'banner', 'OVERWRITTEN')] });
      const rendered = await renderWizard(applying);
      expect(screen.getByText('25% (1 of 4 items processed)')).toBeInTheDocument();
      expect(screen.getByRole('progressbar', { name: 'Import progress' })).toHaveAttribute('aria-valuenow', '25');
      expect(screen.getByRole('button', { name: 'Upload a configuration bundle' })).toBeDisabled();
      expect(screen.getByText('bundle.zip')).toBeInTheDocument();
      // The progress names the items, it does not show their keys, in details closed by default
      expect(screen.queryByText('Banner')).not.toBeInTheDocument();
      fireEvent.click(screen.getByRole('button', { name: 'Expand details' }));
      expect(screen.getByText('Banner')).toBeInTheDocument();
      await act(async () => {
        vi.advanceTimersByTime(5000);
      });
      expect(operationNames(rendered)).toContain('ConfigPresetImportWizardQuery');
      await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: session({ status: 'FINISHED', total: 4 }) }) });
      expect(await screen.findByText('Import finished')).toBeInTheDocument();
      await act(async () => {
        vi.advanceTimersByTime(10000);
      });
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportWizardQuery');
    });

    it('shows the result of a finished import without report link when there is no report', async () => {
      await renderWizard(session({ status: 'FINISHED', outcome: 'COMPLETED', results: [processed('messages', 'banner', 'CREATED')] }));
      expect(screen.getByText('Platform settings (1/1)')).toBeInTheDocument();
      expect(screen.queryByRole('link', { name: 'Download report' })).not.toBeInTheDocument();
    });

    it('counts the items the platform already had as they are apart from the skipped ones', async () => {
      await renderWizard(session({
        status: 'FINISHED',
        outcome: 'COMPLETED',
        results: [
          { ...processed('messages', 'banner', 'SKIPPED', 'Already up to date'), code: 'unchanged' },
          processed('branding', 'theme--1', 'SKIPPED', 'Theme name already exists'),
        ],
      }));
      expect(screen.getByText('0 created, 0 overwritten, 1 up to date, 1 skipped, 0 failed')).toBeInTheDocument();
    });

    it('clears the session and closes the wizard on Close of the result', async () => {
      const rendered = await renderWizard(session({ status: 'FINISHED', outcome: 'COMPLETED' }));
      await rendered.user.click(screen.getByRole('button', { name: 'Close' }));
      expect(operation(rendered, 'ConfigPresetImportWizardClearMutation').request.variables).toEqual({ delete_file: false });
      expect(onFinish).not.toHaveBeenCalled();
      await resolve(rendered, 'ConfigPresetImportWizardClearMutation', {});
      await waitFor(() => expect(onFinish).toHaveBeenCalledTimes(1));
    });
  });

  describe('running and interrupted', () => {
    const running = (overrides: Record<string, unknown> = {}) => ({
      running: { name: 'Jane', is_mine: false, processed: 4, total: 7 },
      last_finished_at: null,
      ...overrides,
    });
    const resolveRunning = (rendered: Rendered, value: unknown) => resolve(rendered, 'ConfigPresetImportWizardRunningQuery', { Query: () => ({ configPresetImportRunning: value }) });

    it('shows the import of another administrator in a banner, and disables Apply with the reason', async () => {
      const rendered = await renderPreview();
      await resolveRunning(rendered, running());
      expect(await screen.findByText('Import by Jane in progress')).toBeInTheDocument();
      expect(screen.getByText('4 of 7')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Apply' })).toBeDisabled();
      expect(screen.getByText('Apply is available once the import in progress is over.')).toBeInTheDocument();
      // The preview and the selection stay available
      expect(checkbox('Messages (1/1)')).toBeEnabled();
    });

    it('shows no name when the administrator no longer exists, and no banner for the own import', async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const rendered = await renderPreview();
      await resolveRunning(rendered, running({ running: { name: null, is_mine: false, processed: 1, total: 2 } }));
      expect(await screen.findByText('Import by another administrator in progress')).toBeInTheDocument();
      await act(async () => {
        vi.advanceTimersByTime(5000);
      });
      await resolveRunning(rendered, running({ running: { name: 'Me', is_mine: true, processed: 1, total: 2 } }));
      await waitFor(() => expect(screen.queryByText(/Import by/)).not.toBeInTheDocument());
      expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled();
    });

    it('polls the running import every five seconds, and stops with the wizard', async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const rendered = await renderWizard(null);
      const count = () => operationNames(rendered).filter((name) => name === 'ConfigPresetImportWizardRunningQuery').length;
      expect(count()).toEqual(1);
      await resolveRunning(rendered, running({ running: null }));
      await act(async () => {
        vi.advanceTimersByTime(5000);
      });
      expect(count()).toEqual(1);
      rendered.unmount();
      await resolve(rendered, 'ConfigPresetImportWizardRunningQuery', {}).catch(() => undefined);
      await act(async () => {
        vi.advanceTimersByTime(20000);
      });
      expect(count()).toBeLessThanOrEqual(1);
    });

    it('adds who started the running import to a refused Apply, without a message of its own', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      await act(async () => {
        const target = operation(rendered, 'ConfigPresetImportWizardStartMutation');
        rendered.relayEnv.mock.reject(target, { res: { errors: [{ message: 'An import is already running', extensions: { code: 'FUNCTIONAL_ERROR', data: { reason: 'import_running', started_by: 'Jane' } } }] } } as unknown as Error);
      });
      await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: session() }) });
      await resolvePreview(rendered, preview);
      expect(await screen.findByText('Started by Jane')).toBeInTheDocument();
      expect(screen.queryByText('An import is already running')).not.toBeInTheDocument();
    });

    it('shows no "started by" when the refusal has no name', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      await reject(rendered, 'ConfigPresetImportWizardStartMutation', 'import_running');
      await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: session() }) });
      await resolvePreview(rendered, preview);
      expect(await screen.findByRole('button', { name: 'Apply' })).toBeInTheDocument();
      expect(screen.queryByText(/Started by/)).not.toBeInTheDocument();
    });

    it('reads the preview again when another import ended, then computes the expected results again with it', async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const rendered = await renderPreview(session(), [{ type: 'messages', key: 'banner', status: 'OVERWRITTEN', reason: null }]);
      expect(await screen.findByText('Overwritten')).toBeInTheDocument();
      const previewReads = () => operationNames(rendered).filter((name) => name === 'ConfigPresetImportPreviewStartMutation').length;
      // The first date that is read is not a change
      await resolveRunning(rendered, running({ running: null, last_finished_at: '2026-10-27T10:00:00.000Z' }));
      expect(previewReads()).toBe(0);
      expect(dryRuns(rendered)).toHaveLength(0);
      await act(async () => {
        vi.advanceTimersByTime(5000);
      });
      await resolveRunning(rendered, running({ running: null, last_finished_at: '2026-10-27T10:05:00.000Z' }));
      await waitFor(() => expect(previewReads()).toBe(1));
      // The preview shown stays while it is read again
      expect(screen.getByText('Overwritten')).toBeInTheDocument();
      await resolvePreview(rendered, preview);
      await resolveSimulation(rendered, []);
      await waitFor(() => expect(screen.queryByText('Overwritten')).not.toBeInTheDocument());
    });

    describe('the X of the dialog', () => {
      // Closed before the end, as opposed to onFinish, a finished import closed
      const onDialogClose = vi.fn();
      beforeEach(() => onDialogClose.mockReset());
      const renderDialog = async (currentSession: unknown) => {
        const rendered = testRender(<ConfigPresetWizard onClose={onDialogClose} onFinish={onFinish} />, { userContext });
        await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: currentSession }) });
        return rendered;
      };
      // The X is in the title of the dialog, before the Close of the step
      const cross = () => screen.getAllByRole('button', { name: 'Close' })[0];

      it('ends a finished import as Close does, so that the next opening does not show its result again', async () => {
        const rendered = await renderDialog(session({ status: 'FINISHED', outcome: 'COMPLETED', total: 1, results: [processed('messages', 'banner', 'OVERWRITTEN')] }));
        expect(screen.getByText('Import finished')).toBeInTheDocument();
        await rendered.user.click(cross());
        expect(operation(rendered, 'ConfigPresetImportWizardClearMutation').request.variables).toEqual({ delete_file: false });
        expect(onFinish).not.toHaveBeenCalled();
        await resolve(rendered, 'ConfigPresetImportWizardClearMutation', {});
        expect(onFinish).toHaveBeenCalledTimes(1);
        expect(onDialogClose).not.toHaveBeenCalled();
      });

      it('closes the result even when the import cannot be ended', async () => {
        const rendered = await renderDialog(session({ status: 'FINISHED', outcome: 'COMPLETED', total: 1, results: [processed('messages', 'banner', 'OVERWRITTEN')] }));
        await rendered.user.click(cross());
        await reject(rendered, 'ConfigPresetImportWizardClearMutation', 'redis down');
        expect(onFinish).toHaveBeenCalledTimes(1);
      });

      it('is what Escape does on the result, as a click outside', async () => {
        const rendered = await renderDialog(session({ status: 'FINISHED', outcome: 'COMPLETED', total: 1, results: [processed('messages', 'banner', 'OVERWRITTEN')] }));
        await rendered.user.keyboard('{Escape}');
        expect(operation(rendered, 'ConfigPresetImportWizardClearMutation').request.variables).toEqual({ delete_file: false });
        await resolve(rendered, 'ConfigPresetImportWizardClearMutation', {});
        expect(onFinish).toHaveBeenCalledTimes(1);
      });

      it('leaves the dialog open when Escape closes the options of a select', async () => {
        const rendered = testRender(<ConfigPresetWizard onClose={onDialogClose} onFinish={onFinish} />, { userContext });
        await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: session() }) });
        await resolvePreview(rendered, preview);
        await screen.findByRole('button', { name: 'Apply' });
        await expandAll(rendered);
        await rendered.user.click(screen.getByRole('combobox', { name: 'Existing theme: When it already exists' }));
        expect(await screen.findByRole('option', { name: 'Add as a copy' })).toBeInTheDocument();
        await rendered.user.keyboard('{Escape}');
        await waitFor(() => expect(screen.queryByRole('option', { name: 'Add as a copy' })).not.toBeInTheDocument());
        expect(onDialogClose).not.toHaveBeenCalled();
        expect(screen.getByText('Quick Start - Platform Setup')).toBeInTheDocument();
      });

      it('closes before the end, keeping the session of an import that is not finished', async () => {
        const rendered = await renderDialog(session({ status: 'INTERRUPTED', total: 3, results: [processed('messages', 'banner', 'OVERWRITTEN')] }));
        await rendered.user.click(screen.getByRole('button', { name: 'Close' }));
        expect(operationNames(rendered)).not.toContain('ConfigPresetImportWizardClearMutation');
        expect(onDialogClose).toHaveBeenCalledTimes(1);
        expect(onFinish).not.toHaveBeenCalled();
      });
    });

    it('shows the interrupted screen with the results kept, and its two actions', async () => {
      const rendered = await renderWizard(session({
        status: 'INTERRUPTED',
        total: 3,
        results: [processed('messages', 'banner', 'OVERWRITTEN')],
      }));
      expect(screen.getByText('The import was interrupted')).toBeInTheDocument();
      // What was done by group then by type, like the result
      await rendered.user.click(screen.getByRole('button', { name: 'Expand Platform settings (1/1)' }));
      expect(screen.getByText('Messages (1/1)')).toBeInTheDocument();
      expect(screen.getByText('1 overwritten')).toBeInTheDocument();
      expect(screen.queryByText('Overwritten')).not.toBeInTheDocument();
      await rendered.user.click(screen.getByRole('button', { name: 'Back to selection' }));
      expect(operationNames(rendered)).toContain('ConfigPresetImportWizardBackMutation');
      await resolve(rendered, 'ConfigPresetImportWizardBackMutation', {});
      expect(operationNames(rendered).filter((name) => name === 'ConfigPresetImportWizardQuery')).toHaveLength(1);
    });

    it('starts over from the interrupted screen after a confirmation', async () => {
      const rendered = await renderWizard(session({ status: 'INTERRUPTED' }));
      await rendered.user.click(screen.getByRole('button', { name: 'Start over' }));
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportWizardClearMutation');
      await rendered.user.click(within(screen.getByRole('dialog', { name: 'Start over' })).getByRole('button', { name: 'Start over' }));
      expect(operation(rendered, 'ConfigPresetImportWizardClearMutation').request.variables).toEqual({ delete_file: true });
    });

    it('keeps the interrupted import when the confirmation of Start over is cancelled or dismissed', async () => {
      const rendered = await renderWizard(session({ status: 'INTERRUPTED' }));
      await rendered.user.click(screen.getByRole('button', { name: 'Start over' }));
      await rendered.user.click(within(screen.getByRole('dialog', { name: 'Start over' })).getByRole('button', { name: 'Cancel' }));
      await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Start over' })).not.toBeInTheDocument());
      await rendered.user.click(screen.getByRole('button', { name: 'Start over' }));
      await rendered.user.keyboard('{Escape}');
      await waitFor(() => expect(screen.queryByRole('dialog', { name: 'Start over' })).not.toBeInTheDocument());
      expect(operationNames(rendered)).not.toContain('ConfigPresetImportWizardClearMutation');
      expect(screen.getByText('The import was interrupted')).toBeInTheDocument();
    });

    it('keeps what it shows when the running import cannot be read', async () => {
      const rendered = await renderWizard(null);
      await reject(rendered, 'ConfigPresetImportWizardRunningQuery', 'redis down');
      expect(screen.getByTestId('config-preset-wizard-import')).toBeInTheDocument();
      expect(screen.queryByText(/Import by/)).not.toBeInTheDocument();
    });

    it('moves an open wizard from applying to interrupted once the session says so', async () => {
      vi.useFakeTimers({ shouldAdvanceTime: true });
      const rendered = await renderWizard(session({ status: 'APPLYING', total: 2 }));
      expect(screen.getByText('Applying your configuration')).toBeInTheDocument();
      await act(async () => {
        vi.advanceTimersByTime(5000);
      });
      await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: session({ status: 'INTERRUPTED', total: 2 }) }) });
      expect(await screen.findByText('The import was interrupted')).toBeInTheDocument();
    });
  });

  describe('lock', () => {
    it('keeps the selection and makes Apply usable again after an Apply refused because an import is running', async () => {
      const saved = session({ revision: 2, selections: [{ type: 'messages', items: ['banner'], excluded_items: null }] });
      const rendered = await renderPreview(saved);
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      await reject(rendered, 'ConfigPresetImportWizardStartMutation', 'import_running');
      // The session is read again, still a draft: the step shows no message of its own
      await resolve(rendered, 'ConfigPresetImportWizardQuery', { Query: () => ({ configPresetImportSession: saved }) });
      await resolvePreview(rendered, preview);
      expect(await screen.findByRole('button', { name: 'Apply' })).toBeInTheDocument();
      await resolveSimulation(rendered);
      await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
      await expandAll(rendered);
      expect(checkbox('Messages (1/1)')).toHaveAttribute('data-state', 'checked');
      expect(checkbox('Platform configuration')).toHaveAttribute('data-state', 'unchecked');
      expect(screen.queryByText('An import is already running')).not.toBeInTheDocument();
    });

    it('shows the result of an import that was stopped like any other outcome', async () => {
      const rendered = await renderWizard(session({
        status: 'FINISHED',
        outcome: 'STOPPED',
        results: [processed('platform', 'platform', 'OVERWRITTEN'), processed('messages', 'banner', 'FAILED', 'Import stopped: lock lost')],
      }));
      await rendered.user.click(screen.getByRole('button', { name: 'Expand Platform settings (1/2)' }));
      await rendered.user.click(screen.getByRole('button', { name: 'Expand Messages (0/1)' }));
      expect(screen.getByText('Import stopped: lock lost')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Close' })).toBeInTheDocument();
    });
  });

  describe('expected results', () => {
    const simulated = [
      { type: 'branding', key: 'theme--1', status: 'CREATED', reason: null },
      { type: 'platform', key: 'platform', status: 'FAILED', reason: 'Default theme Import theme could not be imported' },
      { type: 'messages', key: 'banner', status: 'OVERWRITTEN', reason: null },
    ];

    it('does not send the first dry run of a new upload: the preview gives what the import would do with everything', async () => {
      const overwritten = { status: 'OVERWRITTEN', reason: null, code: null };
      const withExpected = { ...preview, types: preview.types.map((type) => ({ ...type, items: type.items.map((item) => ({ ...(item as object), expected: overwritten })) })) };
      const rendered = await openPreview(session(), withExpected);
      expect((await screen.findAllByText('Overwritten')).length).toBeGreaterThan(0);
      expect(dryRuns(rendered)).toHaveLength(0);
      // A change of the selection is computed
      await rendered.user.click(checkbox('Messages (1/1)'));
      await waitFor(() => expect(dryRuns(rendered)).toHaveLength(1), { timeout: 2000 });
    });

    it('shows why the last import stopped before its first item, above Apply', async () => {
      await renderPreview(session({
        revision: 1,
        selections: [{ type: 'messages', items: ['banner'], excluded_items: null }],
        abort_error: { reason: null, message: 'The user who started the import no longer exists.' },
      }));
      expect(screen.getByText('The import stopped before its first item')).toBeInTheDocument();
      expect(screen.getByText(/The user who started the import no longer exists\. Nothing was written/)).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled();
    });

    it('asks for them as soon as the preview is shown, with the file id and the current selection', async () => {
      const rendered = await openPreview(session({ revision: 1, selections: [{ type: 'messages', items: ['banner'], excluded_items: null }] }));
      await waitFor(() => expect(dryRuns(rendered)).toHaveLength(1));
      expect(dryRuns(rendered)[0].request.variables).toEqual({
        file_id: 'config_preset/import/id/bundle.zip',
        selections: [{ type: 'messages', items: ['banner'] }],
        credentials: [],
        service_accounts: [],
      });
    });

    it('has no Simulate button', async () => {
      await renderPreview();
      expect(screen.queryByRole('button', { name: 'Simulate' })).not.toBeInTheDocument();
    });

    it('shows what the import would do on each row, and nothing for an item that is created as it is', async () => {
      await renderPreview(session({ revision: 1, selections: [{ type: 'platform', items: ['platform'], excluded_items: null }] }), simulated.slice(0, 2));
      // The theme the platform depends on is created as it is: nothing to say
      expect(within(screen.getByTestId('config-preset-import-item-branding-theme--1')).queryByText(/Created|Overwritten|Skipped|Failed/)).not.toBeInTheDocument();
      const platform = screen.getByTestId('config-preset-import-item-platform-platform');
      expect(within(platform).getByText('Failed')).toBeInTheDocument();
      // Under the label of the row, after what the item is
      expect(within(platform).getByText(/Default theme Import theme could not be imported/)).toBeInTheDocument();
      // Not selected, not shown
      expect(within(screen.getByTestId('config-preset-import-item-messages-banner')).queryByText('Overwritten')).not.toBeInTheDocument();
    });

    it('shows nothing for an item that has nothing to change on the platform', async () => {
      await renderPreview(session(), [{ type: 'messages', key: 'banner', status: 'SKIPPED', reason: 'Nothing to import', code: 'nothing_to_import' }]);
      expect(within(screen.getByTestId('config-preset-import-item-messages-banner')).queryByText(/Created|Overwritten|Skipped|Failed|Nothing to import/)).not.toBeInTheDocument();
    });

    it('says that an item the platform has already is up to date, without a status', async () => {
      await renderPreview(session(), [{ type: 'messages', key: 'banner', status: 'SKIPPED', reason: 'Already up to date', code: 'unchanged' }]);
      const banner = within(screen.getByTestId('config-preset-import-item-messages-banner'));
      expect(banner.getByText('Already up to date')).toBeInTheDocument();
      expect(banner.queryByText('Skipped')).not.toBeInTheDocument();
    });

    it('shows the expected result before the choice, which ends the row', async () => {
      await renderPreview(session(), [{ type: 'branding', key: 'theme--2', status: 'SKIPPED', reason: 'Already up to date', code: 'unchanged' }]);
      const row = within(screen.getByTestId('config-preset-import-item-branding-theme--2'));
      const choice = row.getByRole('combobox', { name: 'Existing theme: When it already exists' });
      expect(row.getByText('Already up to date').compareDocumentPosition(choice) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
    });

    it('shows that an item with no choice is overwritten', async () => {
      await renderPreview(session(), simulated);
      expect(within(screen.getByTestId('config-preset-import-item-messages-banner')).getByText('Overwritten')).toBeInTheDocument();
    });

    it('shows the default tag of an item', async () => {
      await renderPreview();
      expect(within(screen.getByTestId('config-preset-import-item-branding-theme--1')).getByText('default')).toBeInTheDocument();
    });

    it('computes them again on a selection change, Apply and the checkboxes staying usable', async () => {
      const rendered = await renderPreview(session(), simulated);
      await rendered.user.click(checkbox('Messages (1/1)'));
      expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled();
      expect(checkbox('Messages (0/1)')).toBeEnabled();
      expect(screen.getByRole('button', { name: 'Start over' })).toBeEnabled();
      // The previous results stay until the new ones are in
      expect(screen.getByText('Failed')).toBeInTheDocument();
      await resolveSimulation(rendered, []);
      await waitFor(() => expect(screen.queryByText('Failed')).not.toBeInTheDocument());
      expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled();
    });

    it('does not make Apply wait for the first ones', async () => {
      const rendered = await openPreview();
      expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled();
      expect(checkbox('Messages (1/1)')).toBeEnabled();
      await resolveSimulation(rendered);
    });

    it('keeps only the response of the latest request', async () => {
      const rendered = await openPreview();
      await waitFor(() => expect(dryRuns(rendered)).toHaveLength(1));
      await rendered.user.click(checkbox('Messages (1/1)'));
      await waitFor(() => expect(dryRuns(rendered)).toHaveLength(2));
      // The first one answers last: it is dropped
      await resolveSimulation(rendered, [], 1);
      await resolveSimulation(rendered, [{ type: 'platform', key: 'platform', status: 'FAILED', reason: 'Stale' }], 0);
      await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
      expect(screen.queryByText('Stale')).not.toBeInTheDocument();
    });

    it('drops a response that arrives after the wizard was closed', async () => {
      const rendered = await openPreview();
      await waitFor(() => expect(dryRuns(rendered)).toHaveLength(1));
      rendered.unmount();
      await expect(resolveSimulation(rendered, simulated)).resolves.not.toThrow();
    });

    it('computes nothing with nothing selected', async () => {
      const rendered = await openPreview(session({ revision: 1, selections: [] }));
      expect(dryRuns(rendered)).toHaveLength(0);
      expect(screen.getByRole('button', { name: 'Apply' })).toBeDisabled();
    });

    it('applies for real once they are in, even when they showed failed items', async () => {
      const rendered = await renderPreview(session(), simulated);
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      expect(realApplies(rendered)).toHaveLength(1);
    });

    it('goes back to the upload step when the file is missing, and stays on the step for any other error', async () => {
      const rendered = await openPreview();
      await waitFor(() => expect(dryRuns(rendered)).toHaveLength(1));
      await act(async () => {
        rendered.relayEnv.mock.reject(dryRuns(rendered)[0], { res: { errors: [{ message: 'network', extensions: { code: 'FUNCTIONAL_ERROR', data: { reason: 'network' } } }] } } as unknown as Error);
      });
      await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
      await rendered.user.click(checkbox('Messages (1/1)'));
      await waitFor(() => expect(dryRuns(rendered)).toHaveLength(1));
      await act(async () => {
        rendered.relayEnv.mock.reject(dryRuns(rendered)[0], { res: { errors: [{ message: 'file_missing', extensions: { code: 'FUNCTIONAL_ERROR', data: { reason: 'file_missing' } } }] } } as unknown as Error);
      });
      expect(await screen.findByText('The uploaded file no longer exists')).toBeInTheDocument();
    });
  });

  describe('sections', () => {
    const withConnector = { ...preview, types: [...preview.types, ...previewWithConnector.types] };

    it('start collapsed when nothing is asked', async () => {
      await openPreview(session(), preview, false);
      expect(checkbox('Platform settings (4/4)')).toHaveAttribute('data-state', 'checked');
      expect(screen.getByRole('button', { name: /^Expand Platform settings/ })).toHaveAttribute('aria-expanded', 'false');
      expect(screen.queryByText('Banner')).not.toBeInTheDocument();
    });

    it('keep open the type whose secrets are asked, and its group, and only them', async () => {
      await openPreview(session(), withConnector, false);
      expect(screen.getByRole('button', { name: 'Enter the configuration of MITRE' })).toBeInTheDocument();
      expect(screen.queryByText('Import theme')).not.toBeInTheDocument();
    });

    it('keep open the type the license locks', async () => {
      await openPreview(session(), previewWithWhitemark, false);
      expect(lockedWhitemark().getByText('EE')).toBeInTheDocument();
      expect(screen.queryByText('Banner')).not.toBeInTheDocument();
    });

    it('stay open once the secrets are entered', async () => {
      const rendered = await openPreview(session(), withConnector, false);
      await rendered.user.click(screen.getByRole('button', { name: 'Enter the configuration of MITRE' }));
      await rendered.user.type(screen.getByLabelText(/MITRE_API_KEY/), 'secret-key');
      await rendered.user.click(screen.getByRole('button', { name: 'Save' }));
      expect(await screen.findByRole('button', { name: 'Edit configuration' })).toBeInTheDocument();
      expect(checkbox('MITRE')).toBeInTheDocument();
    });

    it('open the type of a connector that needs a service account once the expected results say so', async () => {
      const connectorPreview = { ...preview, types: [...preview.types, previewType('connectors', 'Connectors', [previewItem('mitre', 'MITRE', { translatable: false, exists: false })])] };
      const rendered = await openPreview(session(), connectorPreview, false);
      expect(screen.queryByText('MITRE')).not.toBeInTheDocument();
      await resolveSimulation(rendered, [{ type: 'connectors', key: 'mitre', status: 'FAILED', reason: 'You have not defined a default group for ingestion users', code: 'no_ingestion_group' }]);
      expect(await screen.findByRole('button', { name: 'Choose a service account' })).toBeInTheDocument();
      expect(screen.queryByText('Banner')).not.toBeInTheDocument();
    });
  });

  describe('credentials', () => {
    const enterCredentials = async (rendered: Rendered) => {
      await rendered.user.click(screen.getByRole('button', { name: 'Enter the configuration of MITRE' }));
      await rendered.user.type(screen.getByLabelText(/MITRE_API_KEY/), 'secret-key');
      await rendered.user.click(screen.getByRole('button', { name: 'Save' }));
    };
    const credentials = [{ type: 'connectors', key: 'mitre', values: [{ key: 'MITRE_API_KEY', secret: 'secret-key' }] }];

    it('locks an item whose required secrets are not entered, as the license locks a type: it is not imported', async () => {
      await openPreview(session(), previewWithConnector);
      expect(screen.getByText('Configuration required')).toBeInTheDocument();
      expect(screen.queryByRole('checkbox', { name: 'MITRE' })).toBeDisabled();
    });

    it('selects the item its secrets unlock, and sends them with the expected results and with Apply, never with the save', async () => {
      const rendered = await openPreview(session(), previewWithConnector);
      await enterCredentials(rendered);
      await waitFor(() => expect(checkbox('MITRE')).toHaveAttribute('data-state', 'checked'));
      await waitFor(() => expect(dryRuns(rendered).at(-1)!.request.variables.credentials).toEqual(credentials));
      await resolveSimulation(rendered);
      await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      const saves = rendered.relayEnv.mock.getAllOperations().filter((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportPreviewSaveMutation');
      saves.forEach((save) => expect(JSON.stringify(save.request.variables)).not.toContain('secret-key'));
      if (saves.length > 0) {
        await resolve(rendered, 'ConfigPresetImportPreviewSaveMutation', {});
      }
      await waitFor(() => expect(realApplies(rendered)).toHaveLength(1));
      expect(realApplies(rendered)[0].request.variables.credentials).toEqual(credentials);
    });

    it('unchecks a type and its group whose other items are all checked, though the item to configure cannot be checked', async () => {
      const withTwoConnectors = {
        ...previewWithConnector,
        types: [previewType('connectors', 'Connectors', [
          ...previewWithConnector.types[0].items,
          previewItem('opencti', 'OpenCTI datasets', { translatable: false, exists: false }),
        ], ['OVERWRITE', 'COPY'])],
      };
      const rendered = await openPreview(session(), withTwoConnectors);
      expect(checkbox('Connectors (1/2)')).toHaveAttribute('data-state', 'indeterminate');
      await rendered.user.click(checkbox('Connectors (1/2)'));
      expect(checkbox('Connectors (0/2)')).toHaveAttribute('data-state', 'unchecked');
      await rendered.user.click(checkbox('Connectors (0/2)'));
      expect(checkbox('Connectors (1/2)')).toHaveAttribute('data-state', 'indeterminate');
      await rendered.user.click(checkbox('Platform settings (1/2)'));
      expect(checkbox('Platform settings (0/2)')).toHaveAttribute('data-state', 'unchecked');
    });

    it('still checks the checkable items left unchecked when a type also holds an item to configure', async () => {
      const withThreeConnectors = {
        ...previewWithConnector,
        types: [previewType('connectors', 'Connectors', [
          ...previewWithConnector.types[0].items,
          previewItem('opencti', 'OpenCTI datasets', { translatable: false, exists: false }),
          previewItem('cisa', 'CISA', { translatable: false, exists: false }),
        ], ['OVERWRITE', 'COPY'])],
      };
      const rendered = await openPreview(session(), withThreeConnectors);
      await rendered.user.click(checkbox('OpenCTI datasets'));
      expect(checkbox('Connectors (1/3)')).toHaveAttribute('data-state', 'indeterminate');
      await rendered.user.click(checkbox('Connectors (1/3)'));
      expect(checkbox('Connectors (2/3)')).toHaveAttribute('data-state', 'indeterminate');
      expect(checkbox('OpenCTI datasets')).toHaveAttribute('data-state', 'checked');
    });

    it('offers to choose an existing service account for a connector that cannot get a new one', async () => {
      const connectorPreview = { ...previewWithConnector, types: [previewType('connectors', 'Connectors', [previewItem('mitre', 'MITRE', { translatable: false, exists: false })])] };
      const rendered = await openPreview(session(), connectorPreview);
      expect(screen.queryByRole('button', { name: 'Choose a service account' })).not.toBeInTheDocument();
      await resolveSimulation(rendered, [{ type: 'connectors', key: 'mitre', status: 'FAILED', reason: 'You have not defined a default group for ingestion users', code: 'no_ingestion_group' }]);
      await rendered.user.click(await screen.findByRole('button', { name: 'Choose a service account' }));
      expect(screen.getByText('No default group is defined for the service accounts: choose the user this item writes with.')).toBeInTheDocument();
      expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
    });

    it('keeps the secrets entered when the wizard is closed and opened again on the same bundle', async () => {
      const first = await openPreview(session(), previewWithConnector);
      await enterCredentials(first);
      await waitFor(() => expect(checkbox('MITRE')).toHaveAttribute('data-state', 'checked'));
      first.unmount();
      const second = await openPreview(session(), previewWithConnector);
      expect(checkbox('MITRE')).toHaveAttribute('data-state', 'checked');
      expect(screen.queryByText('Configuration required')).not.toBeInTheDocument();
      await waitFor(() => expect(dryRuns(second).at(-1)!.request.variables.credentials).toEqual(credentials));
    });

    it('forgets the secrets entered once the import is started', async () => {
      const first = await openPreview(session(), previewWithConnector);
      await enterCredentials(first);
      await resolveSimulation(first);
      await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
      await first.user.click(screen.getByRole('button', { name: 'Apply' }));
      if (first.relayEnv.mock.getAllOperations().some((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportPreviewSaveMutation')) {
        await resolve(first, 'ConfigPresetImportPreviewSaveMutation', {});
      }
      await waitFor(() => expect(realApplies(first)).toHaveLength(1));
      await resolve(first, 'ConfigPresetImportWizardStartMutation', {});
      first.unmount();
      await openPreview(session(), previewWithConnector);
      expect(screen.getByText('Configuration required')).toBeInTheDocument();
    });

    it('forgets the secrets entered when the file of the bundle is missing', async () => {
      const first = await openPreview(session(), previewWithConnector);
      await enterCredentials(first);
      await waitFor(() => expect(dryRuns(first).length).toBeGreaterThan(0));
      await act(async () => {
        first.relayEnv.mock.reject(dryRuns(first).at(-1)!, { res: { errors: [{ message: 'file_missing', extensions: { code: 'FUNCTIONAL_ERROR', data: { reason: 'file_missing' } } }] } } as unknown as Error);
      });
      first.unmount();
      await openPreview(session(), previewWithConnector);
      expect(screen.getByText('Configuration required')).toBeInTheDocument();
    });

    it('forgets the secrets entered once the import is closed', async () => {
      const first = await openPreview(session(), previewWithConnector);
      await enterCredentials(first);
      first.unmount();
      const finished = await renderWizard(session({ status: 'FINISHED', outcome: 'COMPLETED', total: 1, results: [processed('messages', 'banner', 'OVERWRITTEN')] }));
      await finished.user.click(screen.getByRole('button', { name: 'Close' }));
      finished.unmount();
      await openPreview(session(), previewWithConnector);
      expect(screen.getByText('Configuration required')).toBeInTheDocument();
    });

    it('lets the secrets be changed once entered', async () => {
      const rendered = await openPreview(session(), previewWithConnector);
      await enterCredentials(rendered);
      await rendered.user.click(await screen.findByRole('button', { name: 'Edit configuration' }));
      expect(screen.getByLabelText(/MITRE_API_KEY/)).toHaveValue('secret-key');
    });

    it('asks for a required field the bundle leaves empty with an input of its type, not masked', async () => {
      const withScore = [
        { key: 'MITRE_API_KEY', description: 'The key of the MITRE API', required: true, stored: false, secret: true, type: 'string' },
        { key: 'MITRE_SCORE', description: 'Minimum score', required: true, stored: false, secret: false, type: 'integer' },
      ];
      const scorePreview = { ...previewWithConnector, types: [previewType('connectors', 'Connectors', [previewItem('mitre', 'MITRE', { translatable: false, exists: false, credentials: withScore })])] };
      const rendered = await openPreview(session(), scorePreview);
      await rendered.user.click(screen.getByRole('button', { name: 'Enter the configuration of MITRE' }));
      expect(screen.getByLabelText(/MITRE_API_KEY/)).toHaveAttribute('type', 'password');
      expect(screen.getByLabelText(/MITRE_API_KEY/)).toHaveAttribute('autocomplete', 'new-password');
      expect(screen.getByLabelText(/MITRE_SCORE/)).toHaveAttribute('type', 'number');
      await rendered.user.type(screen.getByLabelText(/MITRE_API_KEY/), 'secret-key');
      expect(screen.getByRole('button', { name: 'Save' })).toBeDisabled();
      await rendered.user.type(screen.getByLabelText(/MITRE_SCORE/), '90');
      await rendered.user.click(screen.getByRole('button', { name: 'Save' }));
      await waitFor(() => expect(dryRuns(rendered).at(-1)!.request.variables.credentials)
        .toEqual([{ type: 'connectors', key: 'mitre', values: [{ key: 'MITRE_API_KEY', secret: 'secret-key' }, { key: 'MITRE_SCORE', secret: '90' }] }]));
    });

    it('asks again for a secret the platform stores when the connector is added as a copy, and keeps the choice on the row', async () => {
      const storedSecret = [{ key: 'MITRE_API_KEY', description: 'The key of the MITRE API', required: true, stored: true, secret: true, type: 'string' }];
      const existingConnector = {
        ...previewWithConnector,
        types: [previewType('connectors', 'Connectors', [previewItem('mitre', 'MITRE', { translatable: false, conflict: true, credentials: storedSecret })], ['OVERWRITE', 'COPY'])],
      };
      const rendered = await openPreview(session(), existingConnector);
      expect(checkbox('MITRE')).toHaveAttribute('data-state', 'checked');
      expect(screen.queryByText('Configuration required')).not.toBeInTheDocument();
      const modeSelect = () => screen.getByRole('combobox', { name: 'MITRE: When it already exists' });
      await rendered.user.click(modeSelect());
      await rendered.user.click(await screen.findByRole('option', { name: 'Add as a copy' }));
      expect(await screen.findByText('Configuration required')).toBeInTheDocument();
      expect(modeSelect()).toHaveTextContent('Add as a copy');
    });
  });

  describe('import mode', () => {
    // Only the item that conflicts with the platform has a choice
    const modeSelect = () => screen.getByRole('combobox', { name: 'Existing theme: When it already exists' });
    const choose = async (rendered: Rendered, name: string) => {
      await rendered.user.click(modeSelect());
      await rendered.user.click(await screen.findByRole('option', { name }));
    };
    const saves = (rendered: Rendered) => rendered.relayEnv.mock.getAllOperations().filter((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportPreviewSaveMutation');
    const saved = (modes: unknown) => session({ revision: 1, selections: [{ type: 'branding', items: null, excluded_items: null, item_modes: modes }] });

    it('keeps the overwrite result of a new upload hidden under a copy when a later dry run fails', async () => {
      const created = { status: 'CREATED', reason: null, code: null };
      const failed = { status: 'FAILED', reason: 'Already exists', code: null };
      const withExpected = { ...preview, types: preview.types.map((type) => ({ ...type, items: type.items.map((item) => ({ ...(item as object), expected: (item as { key: string }).key === 'theme--2' ? failed : created })) })) };
      const rendered = await openPreview(session(), withExpected);
      expect(await screen.findByText('Failed')).toBeInTheDocument();
      await choose(rendered, 'Add as a copy');
      await resolveSimulation(rendered, [{ type: 'branding', key: 'theme--2', status: 'CREATED', reason: null }]);
      expect(screen.queryByText('Failed')).not.toBeInTheDocument();
      await rendered.user.click(checkbox('Messages (1/1)'));
      await waitFor(() => expect(dryRuns(rendered)).toHaveLength(1), { timeout: 2000 });
      await act(async () => {
        rendered.relayEnv.mock.reject(dryRuns(rendered)[0], { res: { errors: [{ message: 'network', extensions: { code: 'FUNCTIONAL_ERROR', data: { reason: 'network' } } }] } } as unknown as Error);
      });
      expect(screen.queryByText('Failed')).not.toBeInTheDocument();
    });

    it('is offered on the item that conflicts, overwrite by default, and on no other', async () => {
      await renderPreview();
      expect(screen.getAllByRole('combobox', { name: /When it already exists/ })).toHaveLength(1);
      expect(modeSelect()).toHaveTextContent('Overwrite');
      expect(within(screen.getByTestId('config-preset-import-item-branding-theme--1')).queryByRole('combobox')).not.toBeInTheDocument();
      expect(within(screen.getByTestId('config-preset-import-item-messages-banner')).queryByRole('combobox')).not.toBeInTheDocument();
    });

    it('says that the platform keeps its default theme when that theme is added as a copy, and only then', async () => {
      const defaultInConflict = {
        ...preview,
        types: preview.types.map((type) => (type.key === 'branding'
          ? { ...type, items: (type.items as { key: string }[]).map((item) => (item.key === 'theme--1' ? { ...item, exists: true, conflict: true } : item)) }
          : type)),
      };
      const rendered = await renderPreview(session(), [], defaultInConflict);
      const hint = 'The platform keeps its current default theme.';
      const defaultSelect = () => screen.getByRole('combobox', { name: 'Import theme: When it already exists' });
      expect(screen.queryByText(hint)).not.toBeInTheDocument();
      await rendered.user.click(defaultSelect());
      await rendered.user.click(await screen.findByRole('option', { name: 'Add as a copy' }));
      expect(screen.getByText(hint)).toBeInTheDocument();
      // The theme that is not the default has no such hint
      await rendered.user.click(screen.getByRole('combobox', { name: 'Existing theme: When it already exists' }));
      await rendered.user.click(await screen.findByRole('option', { name: 'Add as a copy' }));
      expect(screen.getAllByText(hint)).toHaveLength(1);
      await rendered.user.click(defaultSelect());
      await rendered.user.click(await screen.findByRole('option', { name: 'Overwrite' }));
      expect(screen.queryByText(hint)).not.toBeInTheDocument();
    });

    it('says that the platform keeps its default fintel design when that design is added as a copy, with its own words', async () => {
      const withFintelDesigns = {
        ...preview,
        types: [...preview.types, previewType('fintelDesigns', 'Fintel designs', [
          previewItem('finteldesign--1', 'Filigran report', { translatable: false, exists: true, conflict: true, isDefault: true }),
        ], ['OVERWRITE', 'COPY'])],
      };
      const rendered = await renderPreview(session(), [], withFintelDesigns);
      const hint = 'The platform keeps its current default fintel design.';
      expect(screen.queryByText(hint)).not.toBeInTheDocument();
      await rendered.user.click(screen.getByRole('combobox', { name: 'Filigran report: When it already exists' }));
      await rendered.user.click(await screen.findByRole('option', { name: 'Add as a copy' }));
      expect(screen.getByText(hint)).toBeInTheDocument();
      expect(screen.queryByText('The platform keeps its current default theme.')).not.toBeInTheDocument();
    });

    it('says that a default fintel design or template becomes the default when it is imported, and no longer once it is added as a copy', async () => {
      const withDefaults = {
        ...preview,
        types: [
          ...preview.types,
          previewType('fintelDesigns', 'Fintel designs', [
            previewItem('finteldesign--1', 'Filigran report', { translatable: false, exists: true, conflict: true, isDefault: true }),
          ], ['OVERWRITE', 'COPY']),
          // A template that does not exist here: a copy of it is the template itself, the default of its type
          previewType('fintelTemplates', 'Fintel templates', [
            previewItem('finteltemplate--1', 'Executive Summary (Report)', { translatable: false, exists: false, conflict: false, isDefault: true }),
          ], ['OVERWRITE', 'COPY']),
        ],
      };
      const rendered = await renderPreview(session(), [], withDefaults);
      const becomesDesign = 'Becomes the default fintel design of the platform.';
      expect(screen.getByText(becomesDesign)).toBeInTheDocument();
      expect(screen.getByText('Becomes the default FINTEL template of its entity type.')).toBeInTheDocument();
      await rendered.user.click(screen.getByRole('combobox', { name: 'Filigran report: When it already exists' }));
      await rendered.user.click(await screen.findByRole('option', { name: 'Add as a copy' }));
      expect(screen.queryByText(becomesDesign)).not.toBeInTheDocument();
      expect(screen.getByText('The platform keeps its current default fintel design.')).toBeInTheDocument();
    });

    it('says nothing of the default for a default item that already is the default here, though other values of it change', async () => {
      const alreadyDefault = {
        ...preview,
        types: [...preview.types, previewType('fintelTemplates', 'Fintel templates', [
          previewItem('finteltemplate--1', 'Executive Summary (Report)', { translatable: false, exists: true, existsAsDefault: true, conflict: true, isDefault: true }),
        ], ['OVERWRITE', 'COPY'])],
      };
      await renderPreview(session(), [{ type: 'fintelTemplates', key: 'finteltemplate--1', status: 'OVERWRITTEN', reason: null }], alreadyDefault);
      expect(screen.queryByText('Becomes the default FINTEL template of its entity type.')).not.toBeInTheDocument();
    });

    it('says nothing of the default for a default item the import skips, whatever the reason', async () => {
      const withDefaultTemplate = {
        ...preview,
        types: [...preview.types, previewType('fintelTemplates', 'Fintel templates', [
          previewItem('finteltemplate--1', 'Executive Summary (Report)', { translatable: false, exists: false, conflict: false, isDefault: true }),
        ], ['OVERWRITE', 'COPY'])],
      };
      await renderPreview(session(), [{ type: 'fintelTemplates', key: 'finteltemplate--1', status: 'SKIPPED', reason: 'Requires Enterprise Edition', code: null }], withDefaultTemplate);
      expect(screen.queryByText('Becomes the default FINTEL template of its entity type.')).not.toBeInTheDocument();
    });

    it('says nothing of the default for a default item the platform already has as it is', async () => {
      const withDefaultDesign = {
        ...preview,
        types: [...preview.types, previewType('fintelDesigns', 'Fintel designs', [
          previewItem('finteldesign--1', 'Filigran report', { translatable: false, exists: true, conflict: true, isDefault: true }),
        ], ['OVERWRITE', 'COPY'])],
      };
      await renderPreview(session(), [{ type: 'fintelDesigns', key: 'finteldesign--1', status: 'SKIPPED', reason: 'Already up to date', code: 'unchanged' }], withDefaultDesign);
      expect(screen.queryByText('Becomes the default fintel design of the platform.')).not.toBeInTheDocument();
    });

    it('says that the entity type keeps its default fintel template when that template is added as a copy, with its own words', async () => {
      const withFintelTemplates = {
        ...preview,
        types: [...preview.types, previewType('fintelTemplates', 'Fintel templates', [
          previewItem('finteltemplate--1', 'Executive Summary (Report)', { translatable: false, exists: true, conflict: true, isDefault: true }),
        ], ['OVERWRITE', 'COPY'])],
      };
      const rendered = await renderPreview(session(), [], withFintelTemplates);
      const hint = 'The entity type keeps its current default FINTEL template.';
      expect(screen.queryByText(hint)).not.toBeInTheDocument();
      await rendered.user.click(screen.getByRole('combobox', { name: 'Executive Summary (Report): When it already exists' }));
      await rendered.user.click(await screen.findByRole('option', { name: 'Add as a copy' }));
      expect(screen.getByText(hint)).toBeInTheDocument();
      expect(screen.queryByText('The platform keeps its current default theme.')).not.toBeInTheDocument();
    });

    it('is not offered on an item that is not imported', async () => {
      const { user } = await renderPreview();
      await user.click(within(screen.getByTestId('config-preset-import-item-branding-theme--2')).getByRole('checkbox'));
      expect(screen.queryByRole('combobox')).not.toBeInTheDocument();
    });

    it('lists the modes the type supports', async () => {
      const rendered = await renderPreview();
      await rendered.user.click(modeSelect());
      expect((await screen.findAllByRole('option')).map((option) => option.textContent)).toEqual(['Overwrite', 'Add as a copy']);
    });

    it('restores the mode of the saved selection', async () => {
      await renderPreview(saved([{ key: 'theme--2', mode: 'COPY' }]));
      expect(modeSelect()).toHaveTextContent('Add as a copy');
    });

    it('saves the mode of the item with the selection, and leaves out the default one', async () => {
      const rendered = await renderPreview(saved(null));
      await choose(rendered, 'Add as a copy');
      expect(modeSelect()).toHaveTextContent('Add as a copy');
      await waitFor(() => expect(saves(rendered)).toHaveLength(1), { timeout: 2000 });
      expect(saves(rendered)[0].request.variables).toMatchObject({ revision: 2, selections: [{ type: 'branding', items: null, item_modes: [{ key: 'theme--2', mode: 'COPY' }] }] });
      await resolve(rendered, 'ConfigPresetImportPreviewSaveMutation', {});
      await choose(rendered, 'Overwrite');
      await waitFor(() => expect(saves(rendered)).toHaveLength(1), { timeout: 2000 });
      expect(saves(rendered)[0].request.variables).toEqual({ file_id: 'config_preset/import/id/bundle.zip', selections: [{ type: 'branding', items: null }], revision: 3 });
    });

    it('sends the mode to the expected results and to Apply', async () => {
      const rendered = await openPreview(saved([{ key: 'theme--2', mode: 'COPY' }]));
      await waitFor(() => expect(dryRuns(rendered)).toHaveLength(1));
      expect(dryRuns(rendered)[0].request.variables).toEqual({
        file_id: 'config_preset/import/id/bundle.zip',
        selections: [{ type: 'branding', items: null, item_modes: [{ key: 'theme--2', mode: 'COPY' }] }],
        credentials: [],
        service_accounts: [],
      });
      await resolveSimulation(rendered);
      await waitFor(() => expect(screen.getByRole('button', { name: 'Apply' })).toBeEnabled());
      await rendered.user.click(screen.getByRole('button', { name: 'Apply' }));
      expect(operation(rendered, 'ConfigPresetImportWizardStartMutation').request.variables).toMatchObject({
        selections: [{ type: 'branding', items: null, item_modes: [{ key: 'theme--2', mode: 'COPY' }] }],
      });
    });

    it('computes the expected results again when it changes, and shows the name of the copy', async () => {
      const rendered = await renderPreview(saved(null), [{ type: 'branding', key: 'theme--2', status: 'OVERWRITTEN', reason: null }]);
      // The choice says it is overwritten
      expect(within(screen.getByTestId('config-preset-import-item-branding-theme--2')).queryByText('Overwritten')).not.toBeInTheDocument();
      await choose(rendered, 'Add as a copy');
      await waitFor(() => expect(dryRuns(rendered)).toHaveLength(1));
      expect(dryRuns(rendered)[0].request.variables).toMatchObject({ selections: [{ type: 'branding', item_modes: [{ key: 'theme--2', mode: 'COPY' }] }] });
      await resolveSimulation(rendered, [{ type: 'branding', key: 'theme--2', status: 'CREATED', reason: 'Added as "Existing theme (1)"' }]);
      const row = screen.getByTestId('config-preset-import-item-branding-theme--2');
      expect(await within(row).findByText('Added as "Existing theme (1)"')).toBeInTheDocument();
      // The reason says how it is created: no tag for a creation
      expect(within(row).queryByText('Created')).not.toBeInTheDocument();
    });

    it('no longer shows the expected result of the previous mode once the mode changes', async () => {
      const rendered = await renderPreview(saved(null), [{ type: 'branding', key: 'theme--2', status: 'FAILED', reason: 'Theme name already exists', code: null }]);
      const row = () => within(screen.getByTestId('config-preset-import-item-branding-theme--2'));
      expect(row().getByText('Failed')).toBeInTheDocument();
      await choose(rendered, 'Add as a copy');
      expect(row().queryByText('Failed')).not.toBeInTheDocument();
      expect(row().queryByText('Theme name already exists')).not.toBeInTheDocument();
      await choose(rendered, 'Overwrite');
      expect(row().getByText('Failed')).toBeInTheDocument();
    });

    it('stays usable while the expected results are computed', async () => {
      await openPreview();
      expect(modeSelect()).toBeEnabled();
    });

    describe('for all the items of a type', () => {
      const familySelect = () => screen.getByRole('combobox', { name: 'Branding: Apply to all' });
      const anotherSelect = () => screen.getByRole('combobox', { name: 'Another theme: When it already exists' });
      const renderTwo = (currentSession = session(), results: unknown[] = []) => renderPreview(currentSession, results, previewWithTwoConflicts);

      it('is offered from two items that conflict', async () => {
        await renderTwo();
        expect(familySelect()).toHaveTextContent('Overwrite');
      });

      it('does not count an item that is not imported: with none left in conflict, it is not offered', async () => {
        const { user } = await renderTwo();
        await user.click(within(screen.getByTestId('config-preset-import-item-branding-theme--3')).getByRole('checkbox'));
        expect(familySelect()).toBeInTheDocument();
        await user.click(within(screen.getByTestId('config-preset-import-item-branding-theme--2')).getByRole('checkbox'));
        expect(screen.queryByRole('combobox', { name: 'Branding: Apply to all' })).not.toBeInTheDocument();
      });

      it('is offered with a single item in conflict too, as for the types with several', async () => {
        await renderPreview();
        expect(familySelect()).toHaveTextContent('Overwrite');
      });

      it('sets the mode of every item of the type that conflicts, and asks for the expected results again', async () => {
        const rendered = await renderTwo();
        await rendered.user.click(familySelect());
        await rendered.user.click(await screen.findByRole('option', { name: 'Add as a copy' }));
        expect(familySelect()).toHaveTextContent('Add as a copy');
        expect(modeSelect()).toHaveTextContent('Add as a copy');
        expect(anotherSelect()).toHaveTextContent('Add as a copy');
        await waitFor(() => expect(dryRuns(rendered)).toHaveLength(1));
        const [{ request }] = dryRuns(rendered);
        const branding = request.variables.selections.find((selection: { type: string }) => selection.type === 'branding');
        expect(branding.item_modes).toEqual(expect.arrayContaining([{ key: 'theme--2', mode: 'COPY' }, { key: 'theme--3', mode: 'COPY' }]));
        // An item that does not conflict has none
        expect(branding.item_modes).toHaveLength(2);
      });

      it('shows Mixed when the items differ, and one choice sets them all again', async () => {
        const rendered = await renderTwo();
        await rendered.user.click(modeSelect());
        await rendered.user.click(await screen.findByRole('option', { name: 'Add as a copy' }));
        expect(familySelect()).toHaveTextContent('Mixed');
        await rendered.user.click(familySelect());
        await rendered.user.click(await screen.findByRole('option', { name: 'Overwrite' }));
        expect(familySelect()).toHaveTextContent('Overwrite');
        expect(modeSelect()).toHaveTextContent('Overwrite');
      });

      it('restores from the saved selection', async () => {
        await renderTwo(session({ revision: 1, selections: [{ type: 'branding', items: null, excluded_items: null, item_modes: [{ key: 'theme--2', mode: 'COPY' }, { key: 'theme--3', mode: 'COPY' }] }] }));
        expect(familySelect()).toHaveTextContent('Add as a copy');
      });
    });
  });
});

// A bundle with a type of thousands of items: its first page comes with the preview, the rest from the items query
describe('ConfigPresetImportWizard: a type listed page by page', () => {
  const itemEdge = (key: string, label: string, overrides: Record<string, unknown> = {}) => ({ node: previewItem(key, label, { translatable: false, ...overrides }) });
  const bigPreview = {
    ...preview,
    types: [
      {
        ...previewType('labels', 'Labels', Array.from({ length: 10 }, (_, i) => previewItem(`label--${i}`, `Label ${i}`, { translatable: false, conflict: i < 3 }))),
        itemsPageInfo: { hasNextPage: true, globalCount: 5000 },
        conflictsCount: 120,
      },
    ],
  };
  const itemsQueries = (rendered: Rendered) => rendered.relayEnv.mock.getAllOperations().filter((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportItemsQuery');
  // The variables of the items queries sent, the latest last: a query that was answered is no longer pending
  const itemsVariables: unknown[] = [];
  const resolveItems = async (rendered: Rendered, edges: unknown[]) => {
    await act(async () => {
      const target = itemsQueries(rendered).at(-1)!;
      itemsVariables.push(target.request.variables);
      rendered.relayEnv.mock.resolve(target, MockPayloadGenerator.generate(target, {
        ConfigPresetImportItemConnection: () => ({ edges, pageInfo: { hasNextPage: false, endCursor: '25', globalCount: edges.length } }),
      }));
    });
  };
  const openManage = async (rendered: Rendered, edges: unknown[]) => {
    await rendered.user.click(screen.getByRole('button', { name: 'Manage' }));
    await resolveItems(rendered, edges);
  };

  beforeEach(() => {
    onFinish.mockReset();
    enterpriseEdition.enabled = false;
    clearConfigPresetImportOptions();
    itemsVariables.length = 0;
  });

  afterEach(() => {
    vi.useRealTimers();
  });

  it('shows a Manage button for the type, and counts all its items', async () => {
    await renderPreview(session(), [], bigPreview);
    expect(screen.getByRole('button', { name: 'Manage' })).toBeInTheDocument();
    expect(screen.getByText(/5000 items/)).toBeInTheDocument();
    expect(screen.getByRole('checkbox', { name: 'Labels (5000/5000)' })).toBeInTheDocument();
    // Its items are in the sub-view, not in the list
    expect(screen.queryByTestId('config-preset-import-item-labels-label--0')).not.toBeInTheDocument();
  });

  it('opens the sub-view that reads the items of the type from the API, and goes back', async () => {
    const rendered = await renderPreview(session(), [], bigPreview);
    await openManage(rendered, [itemEdge('label--20', 'Label 20'), itemEdge('label--21', 'Label 21', { conflict: true })]);
    expect(itemsVariables.at(-1)).toMatchObject({ file_id: 'config_preset/import/id/bundle.zip', type: 'labels', count: 25, search: '' });
    expect(screen.getByRole('checkbox', { name: 'Label 20' })).toBeInTheDocument();
    expect(screen.getByText('5000 / 5000 selected')).toBeInTheDocument();
    // The way back is in the sticky footer, as Apply is in the list: it stays at the bottom while the pages load, and is never the last row
    const footer = within(screen.getByTestId('config-preset-sticky-footer'));
    expect(footer.getByRole('button', { name: 'Back to bundle' })).toBeInTheDocument();
    expect(screen.getByTestId('config-preset-sticky-footer')).toHaveStyle({ position: 'sticky', bottom: '0px' });
    await rendered.user.click(footer.getByRole('button', { name: 'Back to bundle' }));
    expect(within(screen.getByTestId('config-preset-sticky-footer')).getByRole('button', { name: 'Apply' })).toBeInTheDocument();
  });

  it('shows on a row of the sub-view what the import would do with it, for an item that is selected', async () => {
    const rendered = await renderPreview(session(), [], bigPreview);
    await openManage(rendered, [
      itemEdge('label--20', 'Label 20', { expected: { status: 'FAILED', reason: 'The label value is not valid', code: 'invalid' } }),
      itemEdge('label--21', 'Label 21', { expected: { status: 'FAILED', reason: 'The label color is not valid', code: 'invalid' } }),
    ]);
    expect(screen.getByText(/The label value is not valid/)).toBeInTheDocument();
    expect(screen.getByText(/The label color is not valid/)).toBeInTheDocument();
    // An item that is not selected is not imported: nothing is expected of it
    await rendered.user.click(screen.getByRole('checkbox', { name: 'Label 21' }));
    expect(screen.queryByText(/The label color is not valid/)).not.toBeInTheDocument();
    expect(screen.getByText(/The label value is not valid/)).toBeInTheDocument();
  });

  it('searches and keeps the items that already exist, by asking the API again', async () => {
    const rendered = await renderPreview(session(), [], bigPreview);
    await openManage(rendered, [itemEdge('label--20', 'Label 20')]);
    await rendered.user.type(screen.getByRole('searchbox', { name: 'Search' }), 'acme');
    await waitFor(() => expect(itemsQueries(rendered).at(-1)!.request.variables).toMatchObject({ search: 'acme' }), { timeout: 2000 });
    await resolveItems(rendered, []);
    expect(await screen.findByText('No results')).toBeInTheDocument();
    await rendered.user.click(screen.getByRole('button', { name: 'Already exists 120' }));
    await waitFor(() => expect(itemsQueries(rendered).at(-1)!.request.variables).toMatchObject({ search: 'acme', conflictsOnly: true }));
  });

  it('keeps the items that are selected or not by their ids, as the export does', async () => {
    const rendered = await renderPreview(session(), [], bigPreview);
    await openManage(rendered, [itemEdge('label--20', 'Label 20')]);
    await rendered.user.click(screen.getByRole('checkbox', { name: 'Label 20' }));
    await rendered.user.click(screen.getByRole('button', { name: 'Excluded 1' }));
    await waitFor(() => expect(itemsQueries(rendered).at(-1)!.request.variables).toMatchObject({ ids: ['label--20'] }));
  });

  it('reads the rows of the sub-view again once the preview was read again after another import, with their new expected result', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const rendered = await renderPreview(session(), [], bigPreview);
    const resolveRunning = (lastFinishedAt: string) => resolve(rendered, 'ConfigPresetImportWizardRunningQuery', {
      Query: () => ({ configPresetImportRunning: { running: null, last_finished_at: lastFinishedAt } }),
    });
    await resolveRunning('2026-10-27T10:00:00.000Z');
    await openManage(rendered, [itemEdge('label--20', 'Label 20', { expected: { status: 'CREATED', reason: null, code: null } })]);
    expect(itemsQueries(rendered)).toHaveLength(0);
    // Another administrator imported the same labels
    await act(async () => {
      vi.advanceTimersByTime(5000);
    });
    await resolveRunning('2026-10-27T10:05:00.000Z');
    await resolvePreview(rendered, bigPreview);
    await waitFor(() => expect(itemsQueries(rendered)).toHaveLength(1));
    await resolveItems(rendered, [itemEdge('label--20', 'Label 20', { conflict: true, expected: { status: 'SKIPPED', reason: 'Already up to date', code: 'unchanged' } })]);
    expect(await screen.findByText(/Already up to date/)).toBeInTheDocument();
    // Still in the sub-view, with the same arguments
    expect(itemsVariables.at(-1)).toMatchObject({ type: 'labels', search: '' });
    expect(screen.getByRole('button', { name: 'Back to bundle' })).toBeInTheDocument();
  });

  it('sends the selection of the type as every item but the excluded ones, never a list of thousands of keys', async () => {
    const rendered = await renderPreview(session(), [], bigPreview);
    await openManage(rendered, [itemEdge('label--20', 'Label 20')]);
    await rendered.user.click(screen.getByRole('checkbox', { name: 'Label 20' }));
    await waitFor(() => expect(rendered.relayEnv.mock.getAllOperations().filter((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportPreviewSaveMutation')).toHaveLength(1), { timeout: 2000 });
    const save = rendered.relayEnv.mock.getAllOperations().find((candidate) => candidate.request.node.operation.name === 'ConfigPresetImportPreviewSaveMutation')!;
    expect(save.request.variables).toMatchObject({ selections: [{ type: 'labels', items: null, excluded_items: ['label--20'] }] });
  });
});
