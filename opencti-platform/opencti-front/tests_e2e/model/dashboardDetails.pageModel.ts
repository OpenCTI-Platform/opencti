import { expect, Page } from '@playwright/test';
import SelectFieldPageModel from './field/SelectField.pageModel';
import DateFieldPageModel from './field/DateField.pageModel';

export default class DashboardDetailsPage {
  accessSelect: SelectFieldPageModel;
  startDateField: DateFieldPageModel;
  endDateField: DateFieldPageModel;
  constructor(private page: Page) {
    this.accessSelect = new SelectFieldPageModel(this.page, 'Relative time', false);
    this.startDateField = new DateFieldPageModel(this.page, 'Start date');
    this.endDateField = new DateFieldPageModel(this.page, 'End date');
  }

  getDashboardDetailsPage() {
    return this.page.getByTestId('dashboard-details-page');
  }

  getTitle(name: string) {
    return this.page.getByRole('heading', { name });
  }

  getActionsPopover() {
    return this.page.getByLabel('Popover of actions');
  }

  getActionButton(name: string) {
    return this.page.getByRole('menuitem', { name });
  }

  getEditButton() {
    return this.page.getByRole('button', { name: 'Update' });
  }

  getExportButton() {
    return this.page.getByRole('button', { name: 'Export', exact: true });
  }

  async delete() {
    const confirmButton = this.page.getByRole('dialog').getByRole('button', { name: 'Confirm' });
    const deleteItem = this.page.getByRole('menuitem', { name: 'Delete' });
    // A click on Delete can be lost while the menu is still opening, and nothing replays it:
    // pick it again until the confirmation dialog shows, otherwise Confirm is never rendered.
    await expect(async () => {
      if (await confirmButton.isVisible()) {
        return;
      }
      if (!(await deleteItem.isVisible())) {
        await this.page.getByRole('button', { name: 'Popover of actions workspace' }).click({ timeout: 3000 });
      }
      await deleteItem.click({ timeout: 3000 });
      await expect(confirmButton).toBeVisible({ timeout: 3000 });
    }).toPass({ timeout: 30000 });
    return confirmButton.click();
  }

  getConfirmButton() {
    return this.page.getByRole('button', { name: 'Confirm' });
  }

  getDuplicateButton() {
    return this.page.getByRole('button', { name: 'Duplicate' });
  }

  getExportPDFButton() {
    return this.page.getByRole('button', { name: 'Export to PDF' });
  }

  getExportPDFButtonThemeMenu(darkOrLight: string) {
    return this.page.getByRole('menuitem', { name: darkOrLight });
  }
}
