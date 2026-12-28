/**
 * Legacy status migration (issue #20498, scenario 7), on Report: the seeded Report statuses
 * (NEW, IN_PROGRESS, ANALYZED, CLOSED) are migrated from the settings into a published workflow
 * whose transitions go from any status to any other (`MOVE_TO_<STATUS>`).
 *
 * A report already IN_PROGRESS keeps its status and gets the new transitions. Deleting the workflow
 * in `afterAll` brings the legacy statuses back for the other Report specs. The spec refuses to start
 * when Report already has a published workflow (an upgraded platform), rather than deleting it.
 */
import { APIRequestContext } from '@playwright/test';
import { expect, test } from '../fixtures/baseFixtures';
import { authenticateAdminApi, newApiContext } from '../dataForTesting/session.data';
import { withLoginRateLimit } from '../dataForTesting/threatAdvisory.data';
import { createReport, deleteReport, deleteWorkflow, expectNoWorkflow, getLegacyStatusId, readEntityWorkflow, statusNameOf, waitForStatus } from '../dataForTesting/workflow.data';
import WorkflowTransitionsPageModel from '../model/workflow/workflowTransitions.pageModel';

const MOVE_TO_ANALYZED = 'MOVE_TO_ANALYZED';

let admin: APIRequestContext;
let reportId: string | undefined;
let ownsWorkflow = false;

test.describe('Report legacy status migration', { tag: ['@ee', '@workflow'] }, () => {
  test.describe.configure({ mode: 'default' });

  test.beforeAll(async ({ playwright, baseURL }) => {
    admin = await newApiContext(playwright, baseURL);
    await withLoginRateLimit(() => authenticateAdminApi(admin));
    await expectNoWorkflow(admin, 'Report');
    ownsWorkflow = true;
  });

  test.afterAll(async () => {
    if (reportId) await deleteReport(admin, reportId).catch(() => undefined);
    // afterAll also runs when beforeAll refused to start: never delete a workflow this spec did not create.
    if (ownsWorkflow) await deleteWorkflow(admin, 'Report').catch(() => undefined);
    await admin?.dispose();
  });

  test('Scenario 7: migrated statuses keep the existing reports where they are, and add transitions', async ({ page }) => {
    const inProgress = await getLegacyStatusId(admin, 'Report', 'IN_PROGRESS');
    reportId = await createReport(admin, `Workflow e2e migration - ${crypto.randomUUID()}`, inProgress);
    const id = reportId;

    await test.step('the admin migrates the Report statuses and publishes them', async () => {
      await page.goto('/dashboard/settings/customization/entity_types/Report/workflow');
      await page.getByRole('button', { name: 'Migrate statuses' }).click();
      const dialog = page.getByRole('dialog');
      await expect(dialog.getByTestId('workflow-migration-transitions')).toContainText(MOVE_TO_ANALYZED);
      await expect(dialog.getByRole('switch', { name: 'Publish immediately' })).toBeChecked();
      await dialog.getByTestId('workflow-migration-confirm-button').click();
      await expect(dialog).toBeHidden();
      await expect(page.getByRole('button', { name: 'Migrate statuses' })).toBeHidden();
    });

    await test.step('the existing report is still IN_PROGRESS, now with the migrated transitions', async () => {
      await expect.poll(async () => {
        const report = await readEntityWorkflow(admin, id);
        return { status: statusNameOf(report), events: report.workflowInstance?.allowedTransitions.map(({ event }) => event).sort() ?? [] };
      }, { timeout: 60000, intervals: [1000] }).toEqual({
        status: 'IN_PROGRESS',
        events: ['MOVE_TO_ANALYZED', 'MOVE_TO_CLOSED', 'MOVE_TO_NEW'],
      });
    });

    await test.step('a migrated transition moves the report on', async () => {
      const transitions = new WorkflowTransitionsPageModel(page);
      await page.goto(`/dashboard/analyses/reports/${id}`);
      await transitions.fireNow(MOVE_TO_ANALYZED);
      await waitForStatus(admin, id, 'ANALYZED');
    });
  });
});
