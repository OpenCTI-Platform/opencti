import type { APIRequestContext, Page } from '@playwright/test';
import { expect, test } from '../fixtures/secondUserFixtures';
import ReportPage from '../model/report.pageModel';
import DataTableColumnsPanelPageModel from '../model/DataTableColumnsPanel.pageModel';
import DataTableViewsPageModel from '../model/DataTableViews.pageModel';
import LoginFormPageModel from '../model/form/loginForm.pageModel';
import DashboardPage from '../model/dashboard.pageModel';
import { withApiRequest } from '../dataForTesting/graph.data';
import { deleteDataTableViews, E2E_VIEW_PREFIX, resetViewPreferences, withBasePath } from '../dataForTesting/dataTableView.data';
import { REGISTER_BANNER_DISMISSED_KEY } from '../../src/utils/bannerConstants';

/**
 * Content of the tests
 * --------------------
 * Need the backend started with the DATATABLE_VIEWS dev feature. In CI, dev features are only enabled
 * for the `@groupff` e2e group (`dev_features: '["*"]'`), hence this spec is tagged `@groupff`.
 *
 * Views as tabs, on the reports:
 * Admin creates a view with the "+" tab, names it in its tab, shows other columns and saves them in the view.
 * Each tab keeps its own columns when the tabs are switched, and the view is still there after a reload (it is in the url).
 * Admin duplicates the view, sets it as the view that opens first (a list visited again opens it), and deletes the copy.
 *
 * Shared view (second user, who can only view the view):
 * Admin shares the view with an analyst and finds the members in the Share dialog again.
 * (The icon of the tab of a shared view is decorative, out of the accessibility tree: the unit tests of the tabs cover it.)
 * The analyst finds the view in "All views", opens it as a tab and gets its columns, without being able to rename,
 * share or delete it, and duplicates it to get a view of his own.
 *
 * Views and what the users keep of them (tabs, view that opens first) are stored in the platform (database and profile of the users),
 * not in the browser: they are cleaned before and after the suite and each test, and for the analyst at the start and at the end of
 * the test, so that a failed run never leaves the reports of a user customized for the other tests or the next run.
 */
test.describe('Table views', { tag: ['@ce', '@groupff'] }, () => {
  const cleanUp = async (request: APIRequestContext) => {
    await deleteDataTableViews(request);
    await resetViewPreferences(request);
  };

  // Suite: clean at the start and at the end. beforeAll / afterAll only get the worker fixtures: no `request`.
  // Run again by the worker that takes over after a failed test
  test.beforeAll(async ({ playwright }) => {
    await withApiRequest(playwright, cleanUp);
  });

  test.afterAll(async ({ playwright }) => {
    await withApiRequest(playwright, cleanUp);
  });

  // Test: each one starts from the default view and without view, whatever the previous one left
  // (the tabs of the admin are in his profile, and a test that failed halfway does not tidy up after itself).
  test.beforeEach(async ({ request }) => {
    await cleanUp(withBasePath(request));
  });

  test.afterEach(async ({ request }) => {
    await cleanUp(withBasePath(request));
  });

  /** Creates a view with the "+" tab, shows the Assignees column instead of the Author one, and saves it in the view. */
  const createViewWithOtherColumns = async (page: Page, viewName: string) => {
    const views = new DataTableViewsPageModel(page);
    const columns = new DataTableColumnsPanelPageModel(page);
    await views.createView(viewName);
    // A new view starts from the default columns of the list
    await expect(columns.getColumnHeader('Author')).toBeVisible();
    await expect(columns.getColumnHeader('Assignees')).toBeHidden();

    await columns.open();
    await columns.getColumnCheckbox('Author').uncheck();
    await columns.getColumnCheckbox('Assignees').check();
    await columns.apply();
    await expect(columns.getColumnHeader('Assignees')).toBeVisible();
    await expect(columns.getColumnHeader('Author')).toBeHidden();

    // The columns are changes not saved of the view until it is saved
    await expect(views.getUnsavedMarker(viewName)).toBeVisible();
    await views.getSaveButton().click();
    await expect(views.getUnsavedMarker(viewName)).toBeHidden();
  };

  test('A view keeps its own columns when the tabs are switched, after a reload and in its copy', async ({ page }) => {
    const viewName = `${E2E_VIEW_PREFIX} ${Date.now()}`;
    const copyName = `${viewName} (copy)`;
    const reports = new ReportPage(page);
    const views = new DataTableViewsPageModel(page);
    const columns = new DataTableColumnsPanelPageModel(page);

    await test.step('The list opens the default view, with its default columns', async () => {
      await reports.goto();
      await expect(reports.getPage()).toBeVisible();
      await expect(views.getSelectedTab()).toHaveText(/Default view/);
      await expect(columns.getColumnHeader('Author')).toBeVisible();
      await expect(columns.getColumnHeader('Assignees')).toBeHidden();
      // There is no menu on the default view: nothing to do with it before another view is opened first
      await expect(views.getTab('Default view').getByRole('button', { name: 'View actions' })).toHaveCount(0);
    });

    await test.step('A view is created at once with the "+" tab, named in its tab, and keeps the columns saved in it', async () => {
      await createViewWithOtherColumns(page, viewName);
    });

    await test.step('Each tab keeps its own columns when the tabs are switched', async () => {
      await views.getTab('Default view').click();
      await expect(views.getTab('Default view')).toHaveAttribute('aria-selected', 'true');
      await expect(columns.getColumnHeader('Author')).toBeVisible();
      await expect(columns.getColumnHeader('Assignees')).toBeHidden();

      await views.getTab(viewName).click();
      await expect(views.getTab(viewName)).toHaveAttribute('aria-selected', 'true');
      await expect(columns.getColumnHeader('Assignees')).toBeVisible();
      await expect(columns.getColumnHeader('Author')).toBeHidden();
    });

    await test.step('The view is still there after a reload: it is in the url', async () => {
      await page.reload();
      await expect(reports.getPage()).toBeVisible();
      await expect(views.getTab(viewName)).toHaveAttribute('aria-selected', 'true');
      await expect(columns.getColumnHeader('Assignees')).toBeVisible();
      await expect(columns.getColumnHeader('Author')).toBeHidden();
    });

    await test.step('A view is duplicated with its columns, and the copy is named in its tab', async () => {
      await views.doAction(viewName, 'Duplicate view');
      const nameInput = page.getByRole('textbox', { name: 'View name' });
      await expect(nameInput).toHaveValue(copyName);
      await nameInput.press('Enter');
      await expect(views.getTab(copyName)).toHaveAttribute('aria-selected', 'true');
      await expect(columns.getColumnHeader('Assignees')).toBeVisible();
      await expect(columns.getColumnHeader('Author')).toBeHidden();
    });

    await test.step('The view that opens first is opened again when the list is visited again, and the default view is still one click away', async () => {
      const preferencesSaved = views.waitForPreferencesSaved();
      await views.doAction(viewName, 'Set as my default view');
      await preferencesSaved;
      // The view that opens first is the first tab
      await expect(views.getFirstTab()).toContainText(viewName);

      await page.goto('/dashboard/analyses/groupings');
      await reports.goto();
      await expect(reports.getPage()).toBeVisible();
      await expect(views.getTab(viewName)).toHaveAttribute('aria-selected', 'true');
      await expect(columns.getColumnHeader('Assignees')).toBeVisible();

      await views.getTab('Default view').click();
      await expect(columns.getColumnHeader('Author')).toBeVisible();
    });

    await test.step('A view is deleted from its tab, and the default view opens', async () => {
      await views.deleteView(copyName);
      await expect(views.getTab(copyName)).toHaveCount(0);
      await expect(views.getSelectedTab()).toHaveText(/Default view/);
    });
  });

  test('A view shared with another user is found in "All views", opened as a tab, and cannot be changed', async ({ page, secondUserPage }) => {
    const viewName = `${E2E_VIEW_PREFIX} ${Date.now()}`;
    const analystCopy = `${viewName} (copy)`;

    const adminReports = new ReportPage(page);
    const adminViews = new DataTableViewsPageModel(page);
    const analystReports = new ReportPage(secondUserPage);
    const analystViews = new DataTableViewsPageModel(secondUserPage);
    const analystColumns = new DataTableColumnsPanelPageModel(secondUserPage);
    const analystLogin = new LoginFormPageModel(secondUserPage);
    const analystHome = new DashboardPage(secondUserPage);

    // region Sign the analyst in, and start from the default view for him too
    await secondUserPage.goto('/');
    await expect(analystLogin.getPage()).toBeVisible();
    // Same reason as in auth.setup.ts: the banner button is fixed-position and intercepts clicks.
    await secondUserPage.evaluate((key) => {
      localStorage.setItem(key, 'true');
    }, REGISTER_BANNER_DISMISSED_KEY);
    await analystLogin.login('analystorga@filigran.test', 'analystorga');
    await expect(analystHome.getPage()).toBeVisible();
    const analystRequest = withBasePath(secondUserPage.context().request);
    await resetViewPreferences(analystRequest);
    // endregion

    try {
      await test.step('Admin saves a view and shares it with the analyst', async () => {
        await adminReports.goto();
        await expect(adminReports.getPage()).toBeVisible();
        await createViewWithOtherColumns(page, viewName);
        await adminViews.shareView(viewName, 'AnalystOrgA', 'can view');
      });

      await test.step('Admin finds who the view is shared with in the Share dialog', async () => {
        await adminViews.doAction(viewName, 'Share view');
        const dialog = page.getByRole('dialog');
        await expect(dialog.getByText('AnalystOrgA').first()).toBeVisible();
        await dialog.getByRole('button', { name: 'Cancel', exact: true }).click();
        await expect(dialog).toBeHidden();
      });

      await test.step('The analyst finds the shared view in "All views", and opens it as a tab with its columns', async () => {
        await analystReports.goto();
        await expect(analystReports.getPage()).toBeVisible();
        await expect(analystViews.getSelectedTab()).toHaveText(/Default view/);
        await expect(analystColumns.getColumnHeader('Author')).toBeVisible();
        await expect(analystColumns.getColumnHeader('Assignees')).toBeHidden();
        await expect(analystViews.getTab(viewName)).toHaveCount(0);

        await analystViews.openFromAllViews(viewName);
        await expect(analystViews.getTab(viewName)).toHaveAttribute('aria-selected', 'true');
        await expect(analystColumns.getColumnHeader('Assignees')).toBeVisible();
        await expect(analystColumns.getColumnHeader('Author')).toBeHidden();
      });

      await test.step('The analyst cannot rename, share nor delete the view', async () => {
        await analystViews.openActions(viewName);
        await expect(analystViews.getAction('Duplicate view')).toBeVisible();
        await expect(analystViews.getAction('Copy link')).toBeVisible();
        await expect(analystViews.getAction('Close tab')).toBeVisible();
        await expect(analystViews.getAction('Rename')).toHaveCount(0);
        await expect(analystViews.getAction('Share view')).toHaveCount(0);
        await expect(analystViews.getAction('Delete view')).toHaveCount(0);
        await secondUserPage.keyboard.press('Escape');
      });

      await test.step('The analyst duplicates it to get a view of his own', async () => {
        await analystViews.doAction(viewName, 'Duplicate view');
        const nameInput = secondUserPage.getByRole('textbox', { name: 'View name' });
        await expect(nameInput).toHaveValue(analystCopy);
        await nameInput.press('Enter');
        await expect(analystViews.getTab(analystCopy)).toHaveAttribute('aria-selected', 'true');
        await expect(analystColumns.getColumnHeader('Assignees')).toBeVisible();
        // A view of his own: he manages it
        await analystViews.openActions(analystCopy);
        await expect(analystViews.getAction('Rename')).toBeVisible();
        await expect(analystViews.getAction('Delete view')).toBeVisible();
      });
    } finally {
      // The tabs of the analyst are in his profile: the other tests and the next run must not inherit them
      await resetViewPreferences(analystRequest);
    }
  });
});
