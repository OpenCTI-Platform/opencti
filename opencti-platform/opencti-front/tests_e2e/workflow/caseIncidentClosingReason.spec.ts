/**
 * Workflow closing reason (issue #20498, scenario 3), on Case-Incident: no other spec runs a workflow
 * on it, so this one owns it from `beforeAll` to `afterAll`.
 *
 *   NEW ──"Start"──▶ IN_PROGRESS ──"Close incident" (closing reason required)──▶ CLOSED
 *
 * The admin bypasses the required fields, so the closing reason is checked as a persona.
 * Depends on the personas seeded by the 'init data' project.
 */
import { APIRequestContext } from '@playwright/test';
import { expect, test } from '../fixtures/baseFixtures';
import { authenticateAdminApi, newApiContext } from '../dataForTesting/session.data';
import { PERSONAS, withLoginRateLimit } from '../dataForTesting/threatAdvisory.data';
import {
  createCaseIncident,
  deleteCaseIncident,
  deleteWorkflow,
  expectNoWorkflow,
  getStatusTemplateIds,
  readEntityWorkflow,
  setAndPublishWorkflow,
  runCleanup,
  snapshotStatuses,
  triggerWorkflowEvent,
  waitForStatus,
} from '../dataForTesting/workflow.data';
import { asPersona } from '../drafts/threatAdvisoryDraftHelpers';
import WorkflowTransitionsPageModel from '../model/workflow/workflowTransitions.pageModel';

const START = 'Start';
const CLOSE = 'Close incident';

let admin: APIRequestContext;
let restoreStatuses: (() => Promise<void>) | undefined;
let ownsWorkflow = false;
const caseIds: string[] = [];

test.describe('Case-Incident workflow closing reason', { tag: ['@ee', '@workflow'] }, () => {
  test.describe.configure({ mode: 'default' });

  test.beforeAll(async ({ playwright, baseURL }) => {
    admin = await newApiContext(playwright, baseURL);
    await withLoginRateLimit(() => authenticateAdminApi(admin));
    restoreStatuses = await snapshotStatuses(admin, 'Case-Incident');
    await expectNoWorkflow(admin, 'Case-Incident');
    const statuses = await getStatusTemplateIds(admin, ['NEW', 'IN_PROGRESS', 'CLOSED']);
    ownsWorkflow = true;
    await setAndPublishWorkflow(admin, 'Case-Incident', {
      id: 'e2e-case-incident-workflow',
      name: 'E2E incident response workflow',
      initialState: statuses.NEW,
      states: [{ statusId: statuses.NEW }, { statusId: statuses.IN_PROGRESS }, { statusId: statuses.CLOSED }],
      transitions: [
        { from: statuses.NEW, to: statuses.IN_PROGRESS, event: START },
        { from: statuses.IN_PROGRESS, to: statuses.CLOSED, event: CLOSE, closingReason: 'required' },
      ],
    });
  });

  test.afterAll(async () => {
    for (const id of caseIds) {
      await deleteCaseIncident(admin, id).catch(() => undefined);
    }
    if (ownsWorkflow) await deleteWorkflow(admin, 'Case-Incident').catch(() => undefined);
    await runCleanup({ statuses: restoreStatuses });
    await admin?.dispose();
  });

  test('Scenario 3: a required closing reason blocks the transition until picked, then shows on the case', async ({ browser, page }, testInfo) => {
    const id = await createCaseIncident(admin, `Workflow e2e closing reason - ${crypto.randomUUID()}`);
    caseIds.push(id);
    await waitForStatus(admin, id, 'NEW');
    await triggerWorkflowEvent(admin, id, START);
    await waitForStatus(admin, id, 'IN_PROGRESS');

    await test.step('the analyst cannot confirm without a closing reason, then closes as false positive', async () => {
      await asPersona(browser, testInfo, PERSONAS.analystOrgA, async (page) => {
        const transitions = new WorkflowTransitionsPageModel(page);
        await expect(async () => {
          await page.goto(`/dashboard/cases/incidents/${id}`, { waitUntil: 'domcontentloaded', timeout: 30000 });
          expect(await transitions.getShownTransitions()).toContain(CLOSE);
        }).toPass({ timeout: 120000, intervals: [1000] });

        await transitions.fire(CLOSE);
        await expect(transitions.getClosingReasonField()).toBeVisible();
        await expect(transitions.getConfirmButton()).toBeDisabled();
        await transitions.selectClosingReason('false-positive');
        await expect(transitions.getConfirmButton()).toBeEnabled();
        await transitions.confirm();
      });
    });

    await test.step('the case is closed with its closing reason', async () => {
      await waitForStatus(admin, id, 'CLOSED');
      expect((await readEntityWorkflow(admin, id)).x_opencti_closing_reason).toBe('false-positive');
      await page.goto(`/dashboard/cases/incidents/${id}`);
      // The field's heading only: once loaded, the history entry of the close also shows "Closing
      // reason", in a <code>, and a text locator would then resolve to two elements.
      await expect(page.getByRole('heading', { name: 'Closing reason', exact: true })).toBeVisible();
      // The history entry of the close also shows the value, in a <code>, once it has loaded: excluding it
      // keeps this on the closing reason field alone, so the locator never resolves to two elements.
      await expect(page.getByText(/^false-positive$/i).and(page.locator(':not(code)'))).toBeVisible();
    });
  });
});
