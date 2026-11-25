import { expect, Locator, Page } from '@playwright/test';
import AccessRestrictionPageModel, { AccessLevelLocator } from './AccessRestriction.pageModel';
import SelectFieldPageModel from './field/SelectField.pageModel';

/** The "Columns and views" panel of a list, from the table settings, the menu of a column header or the "+" at the end of the headers. */
export default class DataTableColumnsPanelPageModel {
  private readonly panel: Locator;
  private readonly viewSelect: SelectFieldPageModel;

  constructor(private page: Page) {
    // The panel is a popover: the root of the popover has no name, the title is what identifies it.
    this.panel = this.page.getByRole('presentation').filter({ has: this.page.getByRole('heading', { name: 'Columns and views', exact: true }) });
    this.viewSelect = new SelectFieldPageModel(this.page, 'View', false, this.panel, true);
  }

  getColumnHeader(name: string) {
    return this.page.getByRole('columnheader', { name, exact: true });
  }

  /** While the panel is open the page behind it is hidden from the accessibility tree: role queries do not see it. */
  getColumnHeaderBehindPanel(name: string) {
    return this.page.locator('[role="columnheader"]').filter({ hasText: new RegExp(`^${name}$`) });
  }

  async open() {
    await this.page.getByRole('button', { name: 'Table settings' }).click();
    await this.page.getByRole('menuitem', { name: 'Columns and views' }).click();
    await expect(this.getTitle()).toBeVisible();
  }

  /** From the menu of a column header (the icon shows when the header is hovered), instead of the table settings. */
  async openFromColumnHeader(columnName: string) {
    const header = this.getColumnHeader(columnName).locator('xpath=..');
    await header.hover();
    await header.getByRole('button', { name: 'View more' }).click();
    await this.page.getByRole('menuitem', { name: 'Columns and views' }).click();
    await expect(this.getTitle()).toBeVisible();
  }

  /** From the "+" at the end of the column headers. */
  async openFromAddColumn() {
    await this.page.getByRole('button', { name: 'Columns and views' }).click();
    await expect(this.getTitle()).toBeVisible();
  }

  getTitle() {
    return this.page.getByRole('heading', { name: 'Columns and views', exact: true });
  }

  /**
   * The columns of a list are saved in the profile a moment after they changed (the saves of a quick
   * series of changes are grouped): create this wait BEFORE the change, and await it before leaving
   * or reloading the page, which would drop a save that has not been sent yet.
   */
  waitForColumnsSaved() {
    return this.page.waitForResponse((response) => (
      response.url().includes('/graphql')
      && (response.request().postData() ?? '').includes('useListColumnsPreferenceMutation')
      && response.ok()
    ));
  }

  // The button, not the Escape key: after a view is deleted the focus is lost with the button of the view,
  // and the popover no longer receives the key.
  async close() {
    await this.panel.getByRole('button', { name: 'Cancel', exact: true }).click();
    await expect(this.getTitle()).toBeHidden();
  }

  getColumnCheckbox(label: string) {
    return this.panel.getByRole('checkbox', { name: label, exact: true });
  }

  getApplyButton() {
    return this.panel.getByRole('button', { name: 'Apply', exact: true });
  }

  getViewSelect() {
    return this.viewSelect.getInput();
  }

  selectView(name: string) {
    return this.viewSelect.selectOption(name);
  }

  getSaveAsNewViewButton() {
    return this.panel.getByRole('button', { name: 'Save as new view', exact: true });
  }

  getUpdateViewButton() {
    return this.panel.getByRole('button', { name: 'Update view', exact: true });
  }

  getEditViewButton() {
    return this.panel.getByRole('button', { name: 'Edit view', exact: true });
  }

  getDeleteViewButton() {
    return this.panel.getByRole('button', { name: 'Delete view', exact: true });
  }

  // region Dialogs
  private getDialog() {
    return this.page.getByRole('dialog');
  }

  private async shareWith(identity: string, level: AccessLevelLocator) {
    await this.getDialog().getByText('Sharing', { exact: true }).click();
    await new AccessRestrictionPageModel(this.page).addAccess(identity, level);
  }

  /** Saves the columns of the panel as a new view, optionally shared with a user: the panel is applied and closed. */
  async saveAsNewView(name: string, share?: { identity: string; level: AccessLevelLocator }) {
    await this.getSaveAsNewViewButton().click();
    await this.getDialog().getByLabel('Name').fill(name);
    if (share) await this.shareWith(share.identity, share.level);
    await this.getDialog().getByRole('button', { name: 'Save', exact: true }).click();
    await expect(this.getDialog()).toBeHidden();
  }

  async renameView(name: string) {
    await this.getEditViewButton().click();
    await this.getDialog().getByLabel('Name').fill(name);
    await this.getDialog().getByRole('button', { name: 'Save', exact: true }).click();
    await expect(this.getDialog()).toBeHidden();
  }

  async deleteView() {
    await this.getDeleteViewButton().click();
    await this.getDialog().getByRole('button', { name: 'Confirm', exact: true }).click();
    await expect(this.getDialog()).toBeHidden();
  }
  // endregion
}
