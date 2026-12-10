/**
 * Workflow on a standard entity type (issue #20498, scenarios 1, 2, 5 and 6), on Grouping: no other
 * spec runs a workflow on it, so this one owns it from `beforeAll` to `afterAll`.
 *
 *   NEW ──"Start analysis" (Analyst group only)──▶ IN_PROGRESS ──"Submit analysis" (comment required)──▶ ANALYZED ──"Close analysis"──▶ CLOSED
 *   NEW ──"Discard"──▶ CLOSED
 *
 * Entering IN_PROGRESS restricts the grouping to the Analyst group (admin) and the Manager group (edit).
 * Every scenario works on groupings of its own, built through the API, so a retry starts clean.
 * Depends on the personas seeded by the 'init data' project.
 */
import { APIRequestContext, Page } from '@playwright/test';
import { expect, test } from '../fixtures/baseFixtures';
import { authenticateAdminApi, newApiContext } from '../dataForTesting/session.data';
import { PERSONAS, withLoginRateLimit } from '../dataForTesting/threatAdvisory.data';
import {
  createGrouping,
  deleteGrouping,
  deleteWorkflow,
  getGroupIds,
  expectNoWorkflow,
  getStatusTemplateIds,
  inGroupCondition,
  readEntityWorkflow,
  setAndPublishWorkflow,
  snapshotStatuses,
  statusNameOf,
  triggerWorkflowEvent,
  triggerWorkflowEventAs,
  waitForStatus,
} from '../dataForTesting/workflow.data';
import { asPersona } from '../drafts/threatAdvisoryDraftHelpers';
import WorkflowTransitionsPageModel from '../model/workflow/workflowTransitions.pageModel';
import GroupingsPage from '../model/grouping.pageModel';
import TaskPopup from '../model/taskPopup.pageModel';

const START = 'Start analysis';
const SUBMIT = 'Submit analysis';
const CLOSE = 'Close analysis';
const DISCARD = 'Discard';

let admin: APIRequestContext;
let restoreStatuses: (() => Promise<void>) | undefined;
let ownsWorkflow = false;
let groupIds: Record<'Analyst group' | 'Manager group', string>;
const groupingIds: string[] = [];

const newGrouping = async (label: string) => {
  const id = await createGrouping(admin, `Workflow e2e ${label} - ${crypto.randomUUID()}`);
  groupingIds.push(id);
  await waitForStatus(admin, id, 'NEW');
  return id;
};

/**
 * Opens the grouping overview and waits for its workflow controls. A transition runs in the
 * background: the page is reloaded until `event` is offered (the status the test expects is reached).
 */
const openGrouping = async (page: Page, id: string, event?: string) => {
  const transitions = new WorkflowTransitionsPageModel(page);
  await expect(async () => {
    await page.goto(`/dashboard/analyses/groupings/${id}`, { waitUntil: 'domcontentloaded', timeout: 30000 });
    await expect(transitions.getActions()).toBeVisible({ timeout: 20000 });
    if (event) expect(await transitions.getShownTransitions()).toContain(event);
  }).toPass({ timeout: 120000, intervals: [1000] });
  return transitions;
};

test.describe('Grouping workflow', { tag: ['@ee', '@workflow'] }, () => {
  // One worker runs the whole file: the workflow is set once, then removed once.
  test.describe.configure({ mode: 'default' });

  test.beforeAll(async ({ playwright, baseURL }) => {
    admin = await newApiContext(playwright, baseURL);
    await withLoginRateLimit(() => authenticateAdminApi(admin));
    restoreStatuses = await snapshotStatuses(admin, 'Grouping');
    await expectNoWorkflow(admin, 'Grouping');
    const statuses = await getStatusTemplateIds(admin, ['NEW', 'IN_PROGRESS', 'ANALYZED', 'CLOSED']);
    groupIds = await getGroupIds(admin, ['Analyst group', 'Manager group']);
    ownsWorkflow = true;
    await setAndPublishWorkflow(admin, 'Grouping', {
      id: 'e2e-grouping-workflow',
      name: 'E2E grouping workflow',
      initialState: statuses.NEW,
      states: [
        { statusId: statuses.NEW },
        {
          statusId: statuses.IN_PROGRESS,
          onEnter: [{
            type: 'updateAuthorizedMembers',
            params: {
              authorized_members: [
                { id: groupIds['Analyst group'], access_right: 'admin' },
                { id: groupIds['Manager group'], access_right: 'edit' },
              ],
            },
          }],
        },
        { statusId: statuses.ANALYZED },
        { statusId: statuses.CLOSED },
      ],
      transitions: [
        { from: statuses.NEW, to: statuses.IN_PROGRESS, event: START, conditions: inGroupCondition(groupIds['Analyst group']) },
        { from: statuses.IN_PROGRESS, to: statuses.ANALYZED, event: SUBMIT, comment: 'required' },
        { from: statuses.ANALYZED, to: statuses.CLOSED, event: CLOSE },
        { from: statuses.NEW, to: statuses.CLOSED, event: DISCARD },
      ],
    });
  });

  test.afterAll(async () => {
    for (const id of groupingIds) {
      await deleteGrouping(admin, id).catch(() => undefined);
    }
    if (ownsWorkflow) await deleteWorkflow(admin, 'Grouping').catch(() => undefined);
    await restoreStatuses?.().catch(() => undefined);
    await admin.dispose();
  });

  test('Scenario 1: transitions follow the conditions, and on enter actions apply', async ({ browser }, testInfo) => {
    test.setTimeout(300000);
    const id = await newGrouping('standard');

    await test.step('ManagerOrgA is not offered the transition kept for the Analyst group', async () => {
      await asPersona(browser, testInfo, PERSONAS.managerOrgA, async (page) => {
        const transitions = await openGrouping(page, id, DISCARD);
        expect(await transitions.getShownTransitions()).not.toContain(START);
      });
    });

    await test.step('AnalystOrgA starts the analysis', async () => {
      await asPersona(browser, testInfo, PERSONAS.analystOrgA, async (page) => {
        const transitions = await openGrouping(page, id, START);
        await transitions.fireNow(START);
        await openGrouping(page, id, SUBMIT);
      });
    });

    await test.step('The grouping is IN_PROGRESS, restricted by the on enter action', async () => {
      await waitForStatus(admin, id, 'IN_PROGRESS');
      await expect.poll(async () => (await readEntityWorkflow(admin, id)).authorized_members, { timeout: 60000 }).toEqual(expect.arrayContaining([
        { member_id: groupIds['Analyst group'], access_right: 'admin' },
        { member_id: groupIds['Manager group'], access_right: 'edit' },
      ]));
    });
  });

  test('Scenario 2: a required comment blocks the transition until written, cancel changes nothing', async ({ browser, playwright, baseURL }, testInfo) => {
    test.setTimeout(300000);
    const id = await newGrouping('comment');
    const comment = `Analysis done - ${crypto.randomUUID()}`;
    await triggerWorkflowEventAs(playwright, baseURL!, PERSONAS.analystOrgA, id, START);
    await waitForStatus(admin, id, 'IN_PROGRESS');

    await test.step('AnalystOrgA cannot confirm without a comment, and cancels', async () => {
      await asPersona(browser, testInfo, PERSONAS.analystOrgA, async (page) => {
        const transitions = await openGrouping(page, id, SUBMIT);
        await transitions.fire(SUBMIT);
        await expect(transitions.getCommentField()).toBeVisible();
        await expect(transitions.getConfirmButton()).toBeDisabled();
        await transitions.getCancelButton().click();
        await expect(transitions.getCommentField()).toBeHidden();
      });
      expect(statusNameOf(await readEntityWorkflow(admin, id))).toBe('IN_PROGRESS');
    });

    await test.step('AnalystOrgA submits the analysis with a comment', async () => {
      await asPersona(browser, testInfo, PERSONAS.analystOrgA, async (page) => {
        const transitions = await openGrouping(page, id, SUBMIT);
        await transitions.fire(SUBMIT);
        await transitions.getCommentField().fill(comment);
        await expect(transitions.getConfirmButton()).toBeEnabled();
        await transitions.confirm();
        await expect(transitions.getCommentField()).toBeHidden();
      });
      await waitForStatus(admin, id, 'ANALYZED');
      expect((await readEntityWorkflow(admin, id)).workflowInstance?.lastHistoryEntry?.comment).toBe(comment);
    });

    await test.step('ManagerOrgA reads the comment, then closes the analysis', async () => {
      await asPersona(browser, testInfo, PERSONAS.managerOrgA, async (page) => {
        const transitions = await openGrouping(page, id, CLOSE);
        await transitions.openLastComment();
        await expect(page.getByText(comment)).toBeVisible();
        await page.keyboard.press('Escape');
        await transitions.fireNow(CLOSE);
      });
      await waitForStatus(admin, id, 'CLOSED');
    });
  });

  test('Scenario 5: the toolbar offers only the transitions common to the selection, then applies one', async ({ page }) => {
    test.setTimeout(300000);
    const prefix = `Workflow e2e mass ${crypto.randomUUID().slice(0, 8)}`;
    const createInList = async (name: string) => {
      const id = await createGrouping(admin, `${prefix} ${name}`);
      groupingIds.push(id);
      await waitForStatus(admin, id, 'NEW');
      return id;
    };
    const first = await createInList('first');
    const second = await createInList('second');
    const discarded = await createInList('discarded');
    await triggerWorkflowEvent(admin, discarded, DISCARD);
    await waitForStatus(admin, discarded, 'CLOSED');

    const groupingsPage = new GroupingsPage(page);
    const rowOf = (name: string) => page.getByRole('row').filter({ has: page.getByTestId(`${prefix} ${name}`) });
    const openTransitionValues = async () => {
      await page.getByTestId('opencti-toolbar').getByRole('button', { name: 'update', exact: true }).click();
      await page.getByRole('combobox', { name: 'Action type' }).click();
      await page.getByRole('option', { name: 'Replace' }).click();
      await page.getByRole('combobox', { name: 'Field' }).click();
      await page.getByRole('option', { name: 'Workflow transition' }).click();
      await page.getByRole('combobox', { name: 'Values' }).click();
    };

    await test.step('Admin selects the 3 groupings: no transition is common to all of them', async () => {
      await groupingsPage.goto();
      await page.getByPlaceholder('Search these results...').fill(prefix);
      await page.getByPlaceholder('Search these results...').press('Enter');
      for (const name of ['first', 'second', 'discarded']) await expect(rowOf(name)).toBeVisible();
      for (const name of ['first', 'second', 'discarded']) await rowOf(name).getByRole('checkbox').check();
      await openTransitionValues();
      await expect(page.getByText('No transition available for all selected entities')).toBeVisible();
      await page.keyboard.press('Escape');
      await page.getByRole('button', { name: 'Close' }).click();
    });

    await test.step('Admin discards the 2 NEW groupings from the toolbar', async () => {
      await rowOf('discarded').getByRole('checkbox').uncheck();
      await openTransitionValues();
      await page.getByRole('option', { name: `${DISCARD} → CLOSED` }).click();
      await page.getByRole('button', { name: 'Update', exact: true }).click();
      await page.getByRole('button', { name: 'Launch' }).click();
      await expect(new TaskPopup(page).getPage()).toBeHidden();
    });

    await test.step('Both NEW groupings are CLOSED by the background task', async () => {
      await waitForStatus(admin, first, 'CLOSED');
      await waitForStatus(admin, second, 'CLOSED');
    });
  });

  test('Scenario 6: the admin bypass runs the status actions only, and asks for no comment', async ({ page }) => {
    test.setTimeout(300000);
    const withActions = await newGrouping('bypass with actions');
    const statusOnly = await newGrouping('bypass status only');

    await test.step('Admin sets IN_PROGRESS without its actions', async () => {
      const transitions = await openGrouping(page, statusOnly);
      await transitions.bypassTo('IN_PROGRESS', 'statusOnly');
      await waitForStatus(admin, statusOnly, 'IN_PROGRESS');
    });

    // On enter actions run in the background after the status changes. The grouping set with its
    // actions is the control: once its restriction lands, the one set before it has had the same time.
    await test.step('Admin sets IN_PROGRESS and applies its on enter actions', async () => {
      const transitions = await openGrouping(page, withActions);
      await transitions.selectBypassStatus('IN_PROGRESS');
      await expect(transitions.getBypassDialog().getByText('On enter actions')).toBeVisible();
      await transitions.getBypassDialog().getByRole('button', { name: 'Apply actions' }).click();
      await waitForStatus(admin, withActions, 'IN_PROGRESS');
      await expect.poll(async () => (await readEntityWorkflow(admin, withActions)).authorized_members, { timeout: 60000 }).toEqual(expect.arrayContaining([
        { member_id: groupIds['Analyst group'], access_right: 'admin' },
      ]));
    });

    await test.step('The grouping set without its actions got no restriction', async () => {
      expect((await readEntityWorkflow(admin, statusOnly)).authorized_members ?? []).toEqual([]);
    });

    await test.step('Admin skips the comment required by "Submit analysis": the bypass asks for none', async () => {
      const transitions = await openGrouping(page, statusOnly);
      await transitions.selectBypassStatus('ANALYZED');
      await expect(transitions.getBypassDialog().getByRole('textbox', { name: 'Comment' })).toHaveCount(0);
      await transitions.getBypassDialog().getByRole('button', { name: 'Update status', exact: true }).click();
      await waitForStatus(admin, statusOnly, 'ANALYZED');
      expect((await readEntityWorkflow(admin, statusOnly)).workflowInstance?.lastHistoryEntry?.comment ?? null).toBeNull();
    });
  });
});
