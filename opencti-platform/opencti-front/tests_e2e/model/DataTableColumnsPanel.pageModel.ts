import { expect, Locator, Page } from '@playwright/test';

/** The "Columns" panel of a list, from the table settings, the menu of a column header or the "+" at the end of the headers. */
export default class DataTableColumnsPanelPageModel {
  private readonly panel: Locator;

  constructor(private page: Page) {
    // The panel is a popover: the root of the popover has no name, the title is what identifies it.
    this.panel = this.page.getByRole('presentation').filter({ has: this.page.getByRole('heading', { name: 'Columns', exact: true }) });
  }

  getColumnHeader(name: string) {
    return this.page.getByRole('columnheader', { name, exact: true });
  }

  async open() {
    await this.page.getByRole('button', { name: 'Table settings' }).click();
    await this.page.getByRole('menuitem', { name: 'Columns' }).click();
    await expect(this.getTitle()).toBeVisible();
  }

  /** From the menu of a column header (the icon shows when the header is hovered), instead of the table settings. */
  async openFromColumnHeader(columnName: string) {
    const header = this.getColumnHeader(columnName).locator('xpath=..');
    await header.hover();
    await header.getByRole('button', { name: 'View more' }).click();
    await this.page.getByRole('menuitem', { name: 'Columns' }).click();
    await expect(this.getTitle()).toBeVisible();
  }

  /** From the "+" at the end of the column headers. */
  async openFromAddColumn() {
    await this.page.getByRole('button', { name: 'Columns' }).click();
    await expect(this.getTitle()).toBeVisible();
  }

  getTitle() {
    return this.page.getByRole('heading', { name: 'Columns', exact: true });
  }

  getColumnCheckbox(label: string) {
    return this.panel.getByRole('checkbox', { name: label, exact: true });
  }

  getApplyButton() {
    return this.panel.getByRole('button', { name: 'Apply', exact: true });
  }

  /** Shows the columns of the panel in the list: the view that is open then has changes not saved. */
  async apply() {
    await this.getApplyButton().click();
    await expect(this.getTitle()).toBeHidden();
  }
}
