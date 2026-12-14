import { Page } from '@playwright/test';

export default class TaskPopup {
  constructor(private page: Page) {}

  getPage() {
    return this.page.getByTestId('background-task-popup');
  }

  async launchAddLabel(labelName: string) {
    // Launch background task on selected
    await this.page.getByLabel('Update', { exact: true }).getByLabel('update').click();
    // The update form opens in a modal drawer rendered after the list page: scoping to it keeps a
    // combobox of the page behind its backdrop from being picked, whose click the backdrop intercepts.
    const updateDrawer = this.page.locator('.MuiDrawer-modal');
    await updateDrawer.getByRole('combobox').first().click();
    await this.page.getByRole('option', { name: 'Add' }).click();
    await updateDrawer.getByRole('combobox').nth(1).click();
    await this.page.getByRole('option', { name: 'Labels' }).click();
    await this.page.getByLabel('Values').click();

    await this.page.getByRole('option', { name: labelName }).click({ timeout: 5000 });
    await this.page.getByRole('button', { name: 'Update' }).click();
    await this.page.getByRole('button', { name: 'Launch' }).click();
  }
}
