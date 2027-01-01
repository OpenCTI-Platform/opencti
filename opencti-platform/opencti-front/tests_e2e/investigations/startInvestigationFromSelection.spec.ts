import { Page, PlaywrightWorkerArgs } from '@playwright/test';
import { expect, test } from '../fixtures/baseFixtures';
import { graphqlRequest } from '../dataForTesting/graphql.data';
import GraphPage from '../model/graph.pageModel';
import DataTablePage from '../model/DataTable.pageModel';
import DraftsPage from '../model/drafts.pageModel';
import DraftToolbarPageModel from '../model/drafts/draftToolbar.pageModel';
import { createGraphFixture, deleteGraphFixture, deleteInvestigation, GraphFixture, withApiRequest } from '../dataForTesting/graph.data';

// The action needs the INVESTIGATION_FROM_SELECTION flag, on in the `@groupff` e2e group (`dev_features: '["*"]'`).
test.describe('Start an investigation from a selection', { tag: ['@ce', '@groupff'] }, () => {
  test.describe.configure({ mode: 'serial' });
  let fixture: GraphFixture;

  test.beforeAll(async ({ playwright }) => {
    fixture = await withApiRequest(playwright, (request) => createGraphFixture(request));
  });

  test.afterAll(async ({ playwright }) => {
    await withApiRequest(playwright, (request) => deleteGraphFixture(request, fixture));
  });

  const startButton = (page: Page) => page.getByTestId('opencti-toolbar').getByRole('button', { name: 'Start an investigation' });
  const row = (page: Page, text: string) => page.getByRole('row').filter({ hasText: text });

  const searchEntities = async (page: Page, term: string) => {
    await page.goto('/dashboard/data/entities');
    const search = page.getByPlaceholder('Search these results...');
    await search.fill(term);
    await search.press('Enter');
  };

  const dialog = (page: Page) => page.getByTestId('start-investigation-dialog');

  // The default name starts with the first selected entity, whose name holds the fixture suffix
  const countInvestigationsOfFixture = (playwright: PlaywrightWorkerArgs['playwright']) => withApiRequest(playwright, async (request) => {
    const data = await graphqlRequest<{ workspaces: { edges: unknown[] } }>(
      request,
      `{ workspaces(search: "${fixture.suffix}", filters: { mode: and, filterGroups: [], filters: [{ key: "type", values: ["investigation"] }] }) { edges { node { id } } } }`,
      'investigations of the fixture',
    );
    return data.workspaces.edges.length;
  });

  const submitInvestigation = async (page: Page) => {
    await dialog(page).getByRole('button', { name: 'Add', exact: true }).click();
    await page.waitForURL(/\/dashboard\/workspaces\/investigations\/[0-9a-f-]{36}$/);
    return new URL(page.url()).pathname.split('/').pop() ?? '';
  };

  const startInvestigation = async (page: Page, minNodes: number, name?: string) => {
    await startButton(page).click();
    if (name) await dialog(page).getByRole('textbox', { name: /Name/ }).fill(name);
    const investigationId = await submitInvestigation(page);
    const graph = new GraphPage(page);
    await graph.waitForGraph(minNodes);
    const { nodes, links } = await graph.snapshot();
    return { investigationId, nodeIds: nodes.map((n) => n.id), linkIds: links.map((l) => l.id) };
  };

  test('names the investigation after the first selected entity and how many others were selected', async ({ page, playwright }) => {
    await searchEntities(page, fixture.suffix);
    await row(page, fixture.malware.name).getByRole('checkbox').click();
    await row(page, fixture.attackPattern.name).getByRole('checkbox').click();

    const { investigationId, nodeIds } = await startInvestigation(page, 2);
    try {
      expect(nodeIds).toEqual(expect.arrayContaining([fixture.malware.id, fixture.attackPattern.id]));
      // The title is cut on screen: its accessible name holds the whole name
      await expect(page.getByRole('heading', { level: 1, name: new RegExp(`^Graph (malware|attack pattern) ${fixture.suffix} \\+1 \\(.+\\)$`) })).toBeVisible();
    } finally {
      await withApiRequest(playwright, (request) => deleteInvestigation(request, investigationId));
    }
  });

  test('names the investigation as written in the dialog', async ({ page, playwright }) => {
    const name = `Investigation from selection E2E ${fixture.suffix}`;
    await searchEntities(page, fixture.suffix);
    await row(page, fixture.malware.name).getByRole('checkbox').click();
    await row(page, fixture.attackPattern.name).getByRole('checkbox').click();
    await row(page, fixture.intrusionSet.name).getByRole('checkbox').click();

    const { investigationId, nodeIds } = await startInvestigation(page, 3, name);
    try {
      expect(nodeIds).toEqual(expect.arrayContaining([fixture.malware.id, fixture.attackPattern.id, fixture.intrusionSet.id]));
      await expect(page.getByRole('heading', { level: 1, name })).toBeVisible();
    } finally {
      await withApiRequest(playwright, (request) => deleteInvestigation(request, investigationId));
    }
  });

  test('adds only first neighbors of the chosen target type', async ({ page, playwright }) => {
    await searchEntities(page, fixture.suffix);
    await row(page, fixture.malware.name).getByRole('checkbox').click();
    await startButton(page).click();
    await dialog(page).getByRole('checkbox', { name: 'Include first neighbors' }).click();
    await dialog(page).getByRole('checkbox', { name: /^Attack pattern \(1\)$/i }).click();

    const investigationId = await submitInvestigation(page);
    try {
      const graph = new GraphPage(page);
      await graph.waitForGraph(2);
      const { nodes } = await graph.snapshot();
      expect(nodes.map((node) => node.id).sort()).toEqual([fixture.malware.id, fixture.attackPattern.id].sort());
    } finally {
      await withApiRequest(playwright, (request) => deleteInvestigation(request, investigationId));
    }
  });

  test('creates nothing when the dialog is cancelled', async ({ page, playwright }) => {
    const investigationsBefore = await countInvestigationsOfFixture(playwright);
    // The fixture's own investigation is found: the count would see a new one
    expect(investigationsBefore).toBeGreaterThan(0);
    await searchEntities(page, fixture.suffix);
    await row(page, fixture.malware.name).getByRole('checkbox').click();
    await startButton(page).click();
    await expect(dialog(page)).toBeVisible();

    await dialog(page).getByRole('button', { name: 'Cancel' }).click();
    await expect(dialog(page)).toBeHidden();
    await expect(page).toHaveURL(/\/dashboard\/data\/entities/);
    expect(await countInvestigationsOfFixture(playwright)).toBe(investigationsBefore);
  });

  test('adds the source and target of a relationship selected in a Knowledge tab', async ({ page, playwright }) => {
    const communicatesWith = fixture.relationships.find((r) => r.type === 'communicates-with');
    await page.goto(`/dashboard/arsenal/malwares/${fixture.malware.id}/knowledge/all`);
    await page.getByLabel('relationships', { exact: true }).click();
    await row(page, fixture.ipv4.value).getByRole('checkbox').click();

    const { investigationId, nodeIds, linkIds } = await startInvestigation(page, 2);
    try {
      expect(nodeIds).toEqual(expect.arrayContaining([fixture.malware.id, fixture.ipv4.id]));
      expect(linkIds).toContain(communicatesWith?.id);
    } finally {
      await withApiRequest(playwright, (request) => deleteInvestigation(request, investigationId));
    }
  });

  test('adds the source and target of the relationships selected with Shift', async ({ page, playwright }) => {
    const relationships = fixture.relationships.filter((r) => [r.fromId, r.toId].includes(fixture.malware.id));
    await page.goto(`/dashboard/arsenal/malwares/${fixture.malware.id}/knowledge/all`);
    await page.getByLabel('relationships', { exact: true }).click();
    await expect(row(page, fixture.ipv4.value)).toBeVisible();
    const table = new DataTablePage(page);
    await table.getLineCheckbox(0).click();
    await table.getLineCheckbox(relationships.length - 1).click({ modifiers: ['Shift'] });

    const { investigationId, nodeIds, linkIds } = await startInvestigation(page, 4);
    try {
      expect(nodeIds).toEqual(expect.arrayContaining(relationships.flatMap((r) => [r.fromId, r.toId])));
      expect(linkIds).toEqual(expect.arrayContaining(relationships.map((r) => r.id)));
    } finally {
      await withApiRequest(playwright, (request) => deleteInvestigation(request, investigationId));
    }
  });

  test('adds the entity of the Knowledge tab and its relationships to the entities selected in it', async ({ page, playwright }) => {
    const malwareUses = fixture.relationships.find((r) => r.fromId === fixture.malware.id && r.toId === fixture.attackPattern.id);
    await page.goto(`/dashboard/arsenal/malwares/${fixture.malware.id}/knowledge/all`);
    await page.getByLabel('entities', { exact: true }).click();
    await row(page, fixture.attackPattern.name).getByRole('checkbox').click();

    const { investigationId, nodeIds, linkIds } = await startInvestigation(page, 2);
    try {
      expect(nodeIds).toEqual(expect.arrayContaining([fixture.attackPattern.id, fixture.malware.id]));
      expect(linkIds).toContain(malwareUses?.id);
    } finally {
      await withApiRequest(playwright, (request) => deleteInvestigation(request, investigationId));
    }
  });

  test('leaves the entity of the Knowledge tab, already in the investigation, out of the neighbors to choose', async ({ page }) => {
    await page.goto(`/dashboard/arsenal/malwares/${fixture.malware.id}/knowledge/all`);
    await page.getByLabel('entities', { exact: true }).click();
    await row(page, fixture.attackPattern.name).getByRole('checkbox').click();
    await startButton(page).click();
    await dialog(page).getByRole('checkbox', { name: 'Include first neighbors' }).click();

    await expect(dialog(page).getByRole('checkbox', { name: /^Intrusion set \(1\)$/i })).toBeVisible();
    await expect(dialog(page).getByRole('checkbox', { name: /^Malware \(/i })).toHaveCount(0);
  });

  test('adds every element of the list on select all, except the deselected ones', async ({ page, playwright }) => {
    await searchEntities(page, fixture.suffix);
    await expect(row(page, fixture.intrusionSet.name)).toBeVisible();
    await new DataTablePage(page).getCheckAll().click();
    await row(page, fixture.attackPattern.name).getByRole('checkbox').click();

    const { investigationId, nodeIds } = await startInvestigation(page, 2);
    try {
      expect(nodeIds).toEqual(expect.arrayContaining([fixture.intrusionSet.id, fixture.malware.id]));
      expect(nodeIds).not.toContain(fixture.attackPattern.id);
    } finally {
      await withApiRequest(playwright, (request) => deleteInvestigation(request, investigationId));
    }
  });

  test('is not available in a draft', { tag: '@mutation' }, async ({ page }) => {
    const draftName = `Investigation from selection E2E - ${crypto.randomUUID()}`;
    const drafts = new DraftsPage(page);
    const toolbar = new DraftToolbarPageModel(page);
    await page.goto('/dashboard');
    await toolbar.exitDraftIfPresent();
    await drafts.createDraft({ name: draftName, authorizedMembers: [] });
    try {
      await drafts.openDraft(draftName);
      await toolbar.assertHasAccess();
      await searchEntities(page, fixture.suffix);
      await row(page, fixture.malware.name).getByRole('checkbox').click();

      await expect(startButton(page)).toBeDisabled();
    } finally {
      await toolbar.exitDraftIfPresent();
      await drafts.navigate();
      await drafts.deleteDraft(draftName);
    }
  });
});
