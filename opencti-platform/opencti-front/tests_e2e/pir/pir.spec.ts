import { v4 as uuid } from 'uuid';
import { expect, test } from '../fixtures/baseFixtures';
import LeftBarPage from '../model/menu/leftBar.pageModel';
import PirPage from '../model/pir.pageModel';
import PirFormPageModel from '../model/form/pirForm.pageModel';
import PirDetailsPageModel from '../model/pirDetails.pageModel';
import { addRelationship, deleteRelationship } from '../dataForTesting/relationship.data';
import { awaitUntilCondition } from '../utils';

/**
 * Content of the test
 * -------------------
 * Create a PIR
 * Navigate through PIR tabs
 * Test flag entities
 * Delete PIR
 */
test('Pir CRUD', { tag: ['@pir', '@mutation', '@ee'] }, async ({ page, request }) => {
  const leftNavigation = new LeftBarPage(page);
  const pirPage = new PirPage(page);
  const pirForm = new PirFormPageModel(page);
  const pirDetails = new PirDetailsPageModel(page);

  await pirPage.goto();
  await pirPage.navigateFromMenu();
  // open nav bar once and for all
  await leftNavigation.open();

  // region Create PIR
  // -----------------

  await pirPage.openCreateForm();
  await expect(pirForm.getCreateTitle()).toBeVisible();
  // Step 1: type
  await expect(pirForm.getNextButton()).toBeDisabled();
  await pirForm.getTypeRadio('Threat landscape').click();
  await pirForm.getNextButton().click();
  // Step 2: general settings
  const pirName = `PIR - ${uuid()}`;
  await pirForm.nameField.fill('');
  await expect(pirForm.getNextButton()).toBeDisabled();
  await pirForm.nameField.fill(pirName);
  await expect(pirForm.getNextButton()).toBeEnabled();
  await pirForm.descriptionField.fill('e2e PIR description');
  await pirForm.historicPeriodField.selectOption('No rescan');
  await pirForm.getNextButton().click();
  // Step 3: targets
  await expect(pirForm.getCreateButton()).toBeDisabled();
  await pirForm.locationsField.selectOption('France');
  await expect(pirForm.getCreateButton()).toBeEnabled();
  await pirForm.industriesField.selectOption('Agriculture');
  await pirForm.getCreateButton().click();

  await pirPage.getItemFromList(pirName).click();
  await pirDetails.toggleDetails();
  await expect(pirDetails.getTitle(pirName)).toBeVisible();
  await expect(pirDetails.getDescription('e2e PIR description')).toBeVisible();

  // ---------
  // endregion

  // region Navigate through tabs
  // ----------------------------

  await pirDetails.tabs.goToEntitiesTab();
  await pirDetails.tabs.goToAnalysesTab();
  await pirDetails.tabs.goToActivitiesTab();
  await pirDetails.tabs.goToOverviewTab();

  // ---------
  // endregion

  // region Create a relation that flags entity
  // ------------------------------------------

  await expect(pirDetails.getEntityTypeCount('Malware')).toContainText('0');
  await addRelationship(request, {
    relationship_type: 'targets',
    toId: 'location--5acd8b26-51c2-4608-86ed-e9edd43ad971',
    fromId: 'malware--48534a79-a9d7-4c34-a292-f5f102d26dea',
    createdBy: 'identity--7b82b010-b1c0-4dae-981f-7756374a17df',
  });

  // ---------
  // endregion

  // region Control tab Overview after flagging
  // ------------------------------------------

  // The entity type count and the two top author widgets are fed by separate aggregations,
  // which do not necessarily land on the same refresh. Waiting on the count alone left the
  // top author assertions racing against their own aggregation, so poll on all three.
  const waitForFlagging = async () => {
    await pirPage.navigateFromMenu();
    await pirPage.getItemFromList(pirName).click();
    const text = await pirDetails.getEntityTypeCount('Malware').innerText();
    if (text !== '1') return false;
    const hasTopAuthorEntities = await pirDetails.getTopAuthorEntities('John Doe').isVisible();
    const hasTopAuthorRelationships = await pirDetails.getTopAuthorRelationships('ANSSI').isVisible();
    return hasTopAuthorEntities && hasTopAuthorRelationships;
  };
  await awaitUntilCondition(waitForFlagging, 5000, 20);
  await expect(pirDetails.getEntityTypeCount('Malware')).toContainText('1');
  await expect(pirDetails.getTopAuthorEntities('John Doe')).toBeVisible();
  await expect(pirDetails.getTopAuthorRelationships('ANSSI')).toBeVisible();

  const historyItemName = 'Malware E2E dashboard - Malware - month ago added to PIR';
  const waitForHistory = async () => {
    await pirPage.navigateFromMenu();
    await pirPage.getItemFromList(pirName).click();
    return pirDetails.getNewsFeedItem(historyItemName).isVisible();
  };
  await awaitUntilCondition(waitForHistory, 5000, 20);
  await expect(pirDetails.getNewsFeedItem(historyItemName)).toBeVisible();

  // ---------
  // endregion

  // region Control tab Entities after flagging
  // -----------------------------------------

  await pirDetails.tabs.goToEntitiesTab();
  await expect(pirDetails.dataTable.container.getByText('E2E dashboard - Malware - month ago')).toBeVisible();
  await expect(pirDetails.dataTable.container.getByText('50')).toBeVisible();

  // ---------
  // endregion

  // region Control tab History after flagging
  // -----------------------------------------

  await pirDetails.tabs.goToActivitiesTab();
  await expect(pirDetails.dataTable.container.getByText(historyItemName)).toBeVisible();

  // ---------
  // endregion

  // region Delete relation that flags entity
  // ----------------------------------------

  await pirDetails.tabs.goToOverviewTab();
  await expect(pirDetails.getEntityTypeCount('Malware')).toContainText('1');
  await deleteRelationship(request, {
    relationship_type: 'targets',
    toId: 'location--5acd8b26-51c2-4608-86ed-e9edd43ad971',
    fromId: 'malware--48534a79-a9d7-4c34-a292-f5f102d26dea',
  });

  // ---------
  // endregion

  // region Control tab Overview after unflagging
  // --------------------------------------------

  const waitForUnflagging = async () => {
    await pirPage.navigateFromMenu();
    await pirPage.getItemFromList(pirName).click();
    const text = await pirDetails.getEntityTypeCount('Malware').innerText();
    return text === '0';
  };
  await awaitUntilCondition(waitForUnflagging, 5000, 20);
  await expect(pirDetails.getEntityTypeCount('Malware')).toContainText('0');

  // ---------
  // endregion

  // region Delete the report
  // ------------------------

  await pirDetails.delete();
  await pirPage.navigateFromMenu();
  await expect(pirPage.getItemFromList(pirName)).toBeHidden();

  // ---------
  // endregion
});
