import type { APIRequestContext } from '@playwright/test';
import { expect, test } from '../fixtures/baseFixtures';
import ReportPage from '../model/report.pageModel';
import DataTableColumnsPanelPageModel from '../model/DataTableColumnsPanel.pageModel';
import { withApiRequest } from '../dataForTesting/graph.data';
import { getSavedColumnIds, resetListColumns } from '../dataForTesting/dataTableColumns.data';

/**
 * Content of the tests
 * --------------------
 * Need the backend started with the DATATABLE_COLUMNS dev feature. In CI, dev features are only enabled
 * for the `@groupff` e2e group (`dev_features: '["*"]'`), hence this spec is tagged `@groupff`.
 *
 * On the reports, admin adds an attribute of the entity as a column and removes another one in the panel "Columns".
 * Closing the panel saves them in a private view of the list, so they are still displayed after a reload.
 * Closing the panel without a change saves nothing. "Reset to default" goes back to the default columns and forgets the view.
 *
 * The view and the preference that points to it are stored in the platform (database and profile of the user), not in the
 * browser: they are cleaned before and after the suite and each test, so that a failed run never leaves the reports customized.
 */
test.describe('Columns of the lists', { tag: ['@ce', '@groupff'] }, () => {
  const cleanUp = (request: APIRequestContext) => resetListColumns(request);

  // Suite: beforeAll / afterAll only get the worker fixtures: no `request`.
  test.beforeAll(async ({ playwright }) => {
    await withApiRequest(playwright, cleanUp);
  });

  test.afterAll(async ({ playwright }) => {
    await withApiRequest(playwright, cleanUp);
  });

  // Test: each one starts from the default columns, whatever the previous one left.
  test.beforeEach(async ({ playwright }) => {
    await withApiRequest(playwright, cleanUp);
  });

  test.afterEach(async ({ playwright }) => {
    await withApiRequest(playwright, cleanUp);
  });

  test('Columns added in the panel are saved when it closes, kept after a reload, and reset to the default', async ({ page, playwright }) => {
    const reports = new ReportPage(page);
    const columns = new DataTableColumnsPanelPageModel(page);

    await test.step('The list shows its default columns', async () => {
      await reports.goto();
      await expect(reports.getPage()).toBeVisible();
      await expect(columns.getColumnHeader('Author')).toBeVisible();
      await expect(columns.getColumnHeader('Assignees')).toBeHidden();
    });

    await test.step('Closing the panel without a change saves nothing', async () => {
      await columns.open();
      await columns.close();
      expect(await withApiRequest(playwright, (request) => getSavedColumnIds(request))).toBeUndefined();
    });

    await test.step('An attribute is added as a column and another one removed, and they are saved when the panel closes', async () => {
      await columns.open();
      await columns.getColumnCheckbox('Author').uncheck();
      await columns.getColumnCheckbox('Assignees').check();
      // The first save of the list creates its view, then records it in the preferences of the user.
      await columns.closeAndWaitForSave({ createsView: true });
      await expect(columns.getColumnHeader('Assignees')).toBeVisible();
      await expect(columns.getColumnHeader('Author')).toBeHidden();
      const saved = await withApiRequest(playwright, (request) => getSavedColumnIds(request));
      expect(saved).toContain('objectAssignee');
      expect(saved).not.toContain('createdBy');
    });

    await test.step('The columns are still there after a reload, from the saved view', async () => {
      await page.reload();
      await expect(reports.getPage()).toBeVisible();
      await expect(columns.getColumnHeader('Assignees')).toBeVisible();
      await expect(columns.getColumnHeader('Author')).toBeHidden();
    });

    await test.step('The "+" at the end of the headers opens the same panel', async () => {
      await columns.openFromAddColumn();
      await expect(columns.getColumnCheckbox('Assignees')).toBeChecked();
      await columns.close();
    });

    await test.step('Reset to default goes back to the default columns and forgets the view', async () => {
      await columns.open();
      await columns.resetToDefault();
      await expect(columns.getColumnHeader('Author')).toBeVisible();
      await expect(columns.getColumnHeader('Assignees')).toBeHidden();
      expect(await withApiRequest(playwright, (request) => getSavedColumnIds(request))).toBeUndefined();
      await page.reload();
      await expect(reports.getPage()).toBeVisible();
      await expect(columns.getColumnHeader('Author')).toBeVisible();
      await expect(columns.getColumnHeader('Assignees')).toBeHidden();
    });
  });
});
