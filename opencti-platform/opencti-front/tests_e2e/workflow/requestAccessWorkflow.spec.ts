/**
 * Request access decided on the workflow (issue #20498, scenario 4), on Case-Rfi.
 *
 *   NEW ──"Accept"──▶ APPROVED (shares the requested entity with the requesting organization)
 *       └─"Reject"──▶ DECLINED
 *
 * Request access needs a platform organization, a global setting that changes what every persona
 * can see: this spec runs in a Playwright project of its own ('workflow request access e2e'), and
 * puts the setting, the validator group and the request access workflow back in `afterAll`.
 *
 * OrgC is the platform organization and the admin creates each malware without sharing it, so only
 * OrgC sees it. AnalystOrgA (OrgA) runs into it when creating a malware of the same name and requests
 * access; ManagerOrgC, in the validator group (OrgC Manager group, which can share knowledge),
 * decides. Depends on the personas seeded by the 'init data' project.
 */
import { APIRequestContext, Page } from '@playwright/test';
import { expect, test } from '../fixtures/baseFixtures';
import { authenticateAdminApi, newApiContext } from '../dataForTesting/session.data';
import { loginApi, PERSONAS, withLoginRateLimit } from '../dataForTesting/threatAdvisory.data';
import { deleteWorkflow, expectNoWorkflow, getGroupIds, runCleanup, snapshotStatuses, waitForStatus } from '../dataForTesting/workflow.data';
import {
  canRead,
  createMalware,
  deleteCaseRfi,
  deleteMalware,
  findRequestAccessRfiIds,
  getOrganizationIds,
  migrateRequestAccessWorkflow,
  setPlatformOrganization,
  setValidatorGroups,
  snapshotRequestAccessSetup,
} from '../dataForTesting/requestAccess.data';
import { asPersona } from '../drafts/threatAdvisoryDraftHelpers';
import WorkflowTransitionsPageModel from '../model/workflow/workflowTransitions.pageModel';
import MalwareDetailsPage from '../model/malwareDetails.pageModel';

const ACCEPT = 'Accept';
const REJECT = 'Reject';

let admin: APIRequestContext;
let restoreSetup: Awaited<ReturnType<typeof snapshotRequestAccessSetup>> | undefined;
let restoreStatuses: (() => Promise<void>) | undefined;
let ownsWorkflow = false;
const malwares: { id: string; name: string }[] = [];

/** Creates a malware of the name of one the user cannot see: returns the error that offers to request access. */
const tryToCreate = async (page: Page, name: string) => {
  await page.goto('/dashboard/arsenal/malwares');
  await page.getByRole('button', { name: 'Create Malware' }).click();
  await page.getByRole('textbox', { name: 'Name' }).fill(name);
  await page.getByRole('button', { name: 'Create', exact: true }).click();
  const alert = page.getByRole('alert').filter({ hasText: 'you can request access' });
  await expect(alert).toBeVisible();
  return alert;
};

/** Requests access from the error the creation of a malware the user cannot see raises. */
const requestAccessByCreating = async (page: Page, name: string) => {
  const alert = await tryToCreate(page, name);
  await alert.getByRole('button', { name: 'Request Access' }).click();
  // The analyst belongs to OrgA only: the dialog already selects it.
  const dialog = page.getByRole('dialog', { name: 'Request Access' });
  await expect(dialog.getByRole('combobox', { name: 'Select one of your organization for requesting access to this knowledge' })).toHaveValue('OrgA');
  await dialog.getByRole('textbox', { name: 'Enter justification for requesting access to this knowledge' }).fill(`Needed to work on ${name}`);
  await dialog.getByRole('button', { name: 'Request Access' }).click();
  await expect(page.getByText('Your request for access has been successfully taken into account')).toBeVisible();
};

/** The validator opens the RFI the request created, and confirms the decision. */
const decide = async (page: Page, rfiId: string, event: string, effect: string) => {
  const transitions = new WorkflowTransitionsPageModel(page);
  await expect(async () => {
    await page.goto(`/dashboard/cases/rfis/${rfiId}`, { waitUntil: 'domcontentloaded', timeout: 30000 });
    expect(await transitions.getShownTransitions()).toContain(event);
  }).toPass({ timeout: 120000, intervals: [1000] });
  await transitions.fire(event);
  await expect(page.getByRole('dialog').getByText(effect)).toBeVisible();
  await transitions.confirm();
};

const waitForRequestAccessRfi = async (name: string) => {
  let rfiId = '';
  await expect.poll(async () => {
    [rfiId] = await findRequestAccessRfiIds(admin, name);
    return rfiId;
  }, { message: `Expected the request access RFI of ${name}`, timeout: 60000, intervals: [1000] }).toBeTruthy();
  return rfiId;
};

const newRestrictedMalware = async () => {
  const name = `Request access e2e malware - ${crypto.randomUUID()}`;
  const id = await createMalware(admin, name);
  malwares.push({ id, name });
  return { id, name };
};

test.describe('Request access workflow', { tag: ['@ee', '@workflow'] }, () => {
  test.describe.configure({ mode: 'default' });

  test.beforeAll(async ({ playwright, baseURL }, testInfo) => {
    // The platform organization is a global setting that changes what every persona sees.
    if (testInfo.config.workers > 1) throw new Error('This spec sets the platform organization: run it alone, with --workers=1.');
    admin = await newApiContext(playwright, baseURL);
    await withLoginRateLimit(() => authenticateAdminApi(admin));
    // The migrate refuses to replace a published workflow: refuse to start rather than delete it.
    await expectNoWorkflow(admin, 'Case-Rfi', 'REQUEST_ACCESS');
    restoreStatuses = await snapshotStatuses(admin, 'Case-Rfi');
    restoreSetup = await snapshotRequestAccessSetup(admin);
    const { OrgC } = await getOrganizationIds(admin, ['OrgC']);
    const groups = await getGroupIds(admin, ['OrgC Manager group']);
    await setPlatformOrganization(admin, OrgC);
    await setValidatorGroups(admin, [groups['OrgC Manager group']]);
    ownsWorkflow = true;
    await migrateRequestAccessWorkflow(admin);
  });

  test.afterAll(async () => {
    for (const { id, name } of malwares) {
      for (const rfiId of await findRequestAccessRfiIds(admin, name).catch(() => [])) {
        await deleteCaseRfi(admin, rfiId).catch(() => undefined);
      }
      await deleteMalware(admin, id).catch(() => undefined);
    }
    // afterAll also runs when beforeAll refused to start: never delete a workflow this spec did not create.
    if (ownsWorkflow) await deleteWorkflow(admin, 'Case-Rfi', 'REQUEST_ACCESS').catch(() => undefined);
    // The configuration goes back before the statuses it points at are removed.
    await runCleanup({
      'request access configuration': restoreSetup?.restoreConfiguration,
      'platform organization': restoreSetup?.restorePlatformOrganization,
      statuses: restoreStatuses,
    });
    await admin?.dispose();
  });

  test('Scenario 4: the validator accepts a request access, then rejects another one', async ({ browser, playwright, baseURL }, testInfo) => {
    test.setTimeout(300000);
    const analyst = await loginApi(playwright, baseURL as string, PERSONAS.analystOrgA);
    try {
      const accepted = await newRestrictedMalware();
      const rejected = await newRestrictedMalware();
      expect(await canRead(analyst, accepted.id)).toBe(false);
      expect(await canRead(analyst, rejected.id)).toBe(false);

      await test.step('the analyst requests access to both malwares', async () => {
        await asPersona(browser, testInfo, PERSONAS.analystOrgA, async (page) => {
          await requestAccessByCreating(page, accepted.name);
          await requestAccessByCreating(page, rejected.name);
        });
      });
      const acceptedRfiId = await waitForRequestAccessRfi(accepted.name);
      const rejectedRfiId = await waitForRequestAccessRfi(rejected.name);
      await waitForStatus(admin, acceptedRfiId, 'NEW');
      await waitForStatus(admin, rejectedRfiId, 'NEW');

      await test.step('the validator accepts the first request and rejects the second', async () => {
        await asPersona(browser, testInfo, PERSONAS.managerOrgC, async (page) => {
          await decide(page, acceptedRfiId, ACCEPT, 'This will share the requested entity with OrgA and notify the applicant.');
          await decide(page, rejectedRfiId, REJECT, 'The applicant will be notified.');
        });
      });

      await test.step('access is granted on the accepted malware only', async () => {
        await waitForStatus(admin, acceptedRfiId, 'APPROVED');
        await waitForStatus(admin, rejectedRfiId, 'DECLINED');
        await expect.poll(() => canRead(analyst, accepted.id), { timeout: 60000, intervals: [1000] }).toBe(true);
        expect(await canRead(analyst, rejected.id)).toBe(false);
      });

      // The outcome notification is not checked: CI runs the platform without the publisher manager,
      // which delivers it to the notification center.
      await test.step('the analyst opens the accepted malware, and still runs into the rejected one', async () => {
        await asPersona(browser, testInfo, PERSONAS.analystOrgA, async (page) => {
          await page.goto(`/dashboard/arsenal/malwares/${accepted.id}`);
          await expect(new MalwareDetailsPage(page).getTitle(accepted.name)).toBeVisible();
          await tryToCreate(page, rejected.name);
        });
      });
    } finally {
      await analyst.dispose();
    }
  });
});
