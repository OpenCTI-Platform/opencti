import { Page } from '@playwright/test';
import { expect } from '../../fixtures/baseFixtures';
import TextFieldPageModel from '../field/TextField.pageModel';

/**
 * Wraps the draft overview area (`DraftOverview.tsx`): the read-only `DraftDetails`/
 * `DraftBasicInformation` cards, and the "Update" edition drawer (`DraftEdition.tsx`) which is
 * only rendered when the current user has `canEdit` access on the draft.
 */
export default class DraftOverviewPageModel {
  constructor(private readonly page: Page) {
  }

  getPanels() {
    return this.page.getByTestId('draft-overview-panels');
  }

  getDetailsPanel() {
    return this.getPanels().getByTestId('draft-overview-details');
  }

  getBasicInformationPanel() {
    return this.getPanels().getByTestId('draft-overview-basic-information');
  }

  /**
   * Bounding boxes of the two overview panels, plus the width of the draft page content.
   * The tabs container sits right above the overview and always spans the full content width,
   * so it is a stable reference whatever wraps the panels grid.
   */
  async measurePanels() {
    const details = await this.getDetailsPanel().boundingBox();
    const information = await this.getBasicInformationPanel().boundingBox();
    const content = await this.page.locator('#tabs-container').boundingBox();
    if (!details || !information || !content) {
      throw new Error('Draft overview panels are not rendered');
    }
    return { details, information, contentWidth: content.width };
  }

  getUpdateButton() {
    return this.page.getByRole('button', { name: 'Update', exact: true });
  }

  async assertCanEdit() {
    await expect(this.getUpdateButton()).toBeVisible();
  }

  async assertCannotEdit() {
    await expect(this.getUpdateButton()).toHaveCount(0);
  }

  async assertDescription(text: string) {
    await expect(this.page.getByText(text)).toBeVisible();
  }

  async assertName(name: string) {
    await expect(this.page.getByText(name, { exact: true })).toBeVisible();
  }

  getEditionDrawer() {
    return this.page.locator('.MuiDrawer-paper');
  }

  async openEdition() {
    await this.getUpdateButton().click();
    await expect(this.getEditionDrawer()).toBeVisible();
  }

  async editDescription(description: string) {
    await new TextFieldPageModel(this.page, 'Description', 'text', this.getEditionDrawer()).fill(description);
  }

  async closeEdition() {
    await this.page.keyboard.press('Escape');
  }
}
