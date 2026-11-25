import type { APIRequestContext } from '@playwright/test';
import { expect, test } from '../fixtures/secondUserFixtures';
import ReportPage from '../model/report.pageModel';
import DataTableColumnsPanelPageModel from '../model/DataTableColumnsPanel.pageModel';
import LoginFormPageModel from '../model/form/loginForm.pageModel';
import DashboardPage from '../model/dashboard.pageModel';
import { withApiRequest } from '../dataForTesting/graph.data';
import { deleteDataTableViews, E2E_VIEW_PREFIX, resetListColumns, withBasePath } from '../dataForTesting/dataTableView.data';
import { REGISTER_BANNER_DISMISSED_KEY } from '../../src/utils/bannerConstants';

/**
 * Content of the test
 * -------------------
 * Needs the backend started with the DATATABLE_VIEWS dev feature. In CI, dev features are only enabled
 * for the `@groupff` e2e group (`dev_features: '["*"]'`), hence this spec is tagged `@groupff`.
 *
 * Admin, on the reports:
 * Hide a default column, add an attribute, save the columns as a new view shared with an analyst.
 * Reload: the columns are still the ones of the view, and the panel shows the view.
 *
 * Analyst (second user, who can only view the view):
 * Sees the default columns, chooses the view and applies it: gets the columns of the view,
 * and cannot edit, update nor delete it.
 *
 * Admin: renames the view, then deletes it.
 *
 * Views and columns are stored in the platform (database and profile of the users), not in the browser:
 * they are cleaned before and after the suite, and for the analyst at the start and at the end of the test,
 * so that a failed run never leaves the reports of a user customized for the other tests or the next run.
 */
test.describe('Table views', { tag: ['@ce', '@groupff'] }, () => {
  const cleanUp = async (request: APIRequestContext) => {
    await deleteDataTableViews(request);
    await resetListColumns(request);
  };

  // Suite: clean at the start and at the end. beforeAll / afterAll only get the worker fixtures: no `request`.
  // Run again by the worker that takes over after a failed test
  test.beforeAll(async ({ playwright }) => {
    await withApiRequest(playwright, cleanUp);
  });

  test.afterAll(async ({ playwright }) => {
    await withApiRequest(playwright, cleanUp);
  });

  // Test: each one starts from the default columns and without view, whatever the previous one left
  // (the columns of the admin are in his profile, and a test that failed halfway does not tidy up after itself).
  test.beforeEach(async ({ request }) => {
    await cleanUp(withBasePath(request));
  });

  test.afterEach(async ({ request }) => {
    await cleanUp(withBasePath(request));
  });

  test('A view of the columns is saved, shared and applied by another user', async ({ page, secondUserPage }) => {
    const viewName = `${E2E_VIEW_PREFIX} ${Date.now()}`;
    const renamedView = `${viewName} renamed`;

    const adminReports = new ReportPage(page);
    const adminPanel = new DataTableColumnsPanelPageModel(page);
    const analystReports = new ReportPage(secondUserPage);
    const analystPanel = new DataTableColumnsPanelPageModel(secondUserPage);
    const analystLogin = new LoginFormPageModel(secondUserPage);
    const analystHome = new DashboardPage(secondUserPage);

    // region Sign the analyst in, and start from the default columns for him too
    await secondUserPage.goto('/');
    await expect(analystLogin.getPage()).toBeVisible();
    // Same reason as in auth.setup.ts: the banner button is fixed-position and intercepts clicks.
    await secondUserPage.evaluate((key) => {
      localStorage.setItem(key, 'true');
    }, REGISTER_BANNER_DISMISSED_KEY);
    await analystLogin.login('analystorga@filigran.test', 'analystorga');
    await expect(analystHome.getPage()).toBeVisible();
    const analystRequest = withBasePath(secondUserPage.context().request);
    await resetListColumns(analystRequest);
    // endregion

    try {
      await test.step('Admin saves the columns of the panel as a view shared with the analyst', async () => {
        await adminReports.goto();
        await expect(adminReports.getPage()).toBeVisible();
        await expect(adminPanel.getColumnHeader('Author')).toBeVisible();
        await expect(adminPanel.getColumnHeader('Assignees')).toBeHidden();

        await adminPanel.open();
        await adminPanel.getColumnCheckbox('Author').uncheck();
        await adminPanel.getColumnCheckbox('Assignees').check();
        const columnsSaved = adminPanel.waitForColumnsSaved();
        await adminPanel.saveAsNewView(viewName, { identity: 'AnalystOrgA', level: 'can view' });

        await expect(adminPanel.getColumnHeader('Assignees')).toBeVisible();
        await expect(adminPanel.getColumnHeader('Author')).toBeHidden();
        // The next step reloads the page: the columns must be saved in the profile before
        await columnsSaved;
      });

      await test.step('The columns and the view are still there after a reload', async () => {
        await page.reload();
        await expect(adminReports.getPage()).toBeVisible();
        await expect(adminPanel.getColumnHeader('Assignees')).toBeVisible();
        await expect(adminPanel.getColumnHeader('Author')).toBeHidden();
        // From the "+" at the end of the headers
        await adminPanel.openFromAddColumn();
        await expect(adminPanel.getViewSelect()).toHaveText(viewName);
        await adminPanel.close();
      });

      await test.step('The analyst chooses the shared view and applies it, without being able to change it', async () => {
        await analystReports.goto();
        await expect(analystReports.getPage()).toBeVisible();
        await expect(analystPanel.getColumnHeader('Author')).toBeVisible();
        await expect(analystPanel.getColumnHeader('Assignees')).toBeHidden();

        // From the menu of a column header, the other way in than the table settings
        await analystPanel.openFromColumnHeader('Name');
        await analystPanel.selectView(viewName);
        // Nothing changes in the list before "Apply"
        await expect(analystPanel.getColumnHeaderBehindPanel('Author')).toBeAttached();
        await expect(analystPanel.getColumnHeaderBehindPanel('Assignees')).toHaveCount(0);
        await expect(analystPanel.getEditViewButton()).toBeHidden();
        await expect(analystPanel.getUpdateViewButton()).toBeHidden();
        await expect(analystPanel.getDeleteViewButton()).toBeHidden();
        await expect(analystPanel.getSaveAsNewViewButton()).toBeVisible();
        await analystPanel.getApplyButton().click();

        await expect(analystPanel.getColumnHeader('Assignees')).toBeVisible();
        await expect(analystPanel.getColumnHeader('Author')).toBeHidden();
      });

      await test.step('Admin renames the view, then deletes it', async () => {
        await adminPanel.open();
        await adminPanel.renameView(renamedView);
        await expect(adminPanel.getViewSelect()).toHaveText(renamedView);

        await adminPanel.deleteView();
        await expect(adminPanel.getViewSelect()).toHaveText('Default view');
        await adminPanel.close();
      });
    } finally {
      // The analyst's columns are in his profile: the other tests and the next run must not inherit them
      await resetListColumns(analystRequest);
    }
  });
});
