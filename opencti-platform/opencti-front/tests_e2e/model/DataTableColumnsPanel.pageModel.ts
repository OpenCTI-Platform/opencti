import { expect, Locator, Page } from '@playwright/test';

/** The "Columns" panel of a list, from the table settings or the "+" at the end of the column headers. */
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

  /** From the "+" at the end of the column headers. */
  async openFromAddColumn() {
    // Replayed until the panel shows: a first click on "+" can leave it closed, and its title then never appears.
    await expect(async () => {
      if (await this.getTitle().isHidden()) {
        await this.page.getByRole('button', { name: 'Columns' }).click();
      }
      await expect(this.getTitle()).toBeVisible({ timeout: 3000 });
    }).toPass({ timeout: 30000 });
  }

  getTitle() {
    return this.page.getByRole('heading', { name: 'Columns', exact: true });
  }

  getColumnCheckbox(label: string) {
    return this.panel.getByRole('checkbox', { name: label, exact: true });
  }

  /** Closes the panel with a click outside: the columns it shows are applied to the list, and saved when something changed. */
  async close() {
    await this.page.mouse.click(1, 1);
    await expect(this.getTitle()).toBeHidden();
  }

  /**
   * Closes the panel and waits for the answers of the API that save the columns, so that a reload (or a read of the saved columns)
   * does not lose them. The first save of a list is two calls, one after the other: the view is created, then the profile of the user
   * is told which view the list opens (`createsView`). The next saves only patch the view.
   */
  async closeAndWaitForSave({ createsView = false }: { createsView?: boolean } = {}) {
    const isCall = (name: RegExp) => (response: { url: () => string; request: () => { postData: () => string | null } }) => response.url().includes('/graphql')
      && name.test(response.request().postData() ?? '');
    // Both are waited for before the panel closes: the second call starts when the first one is answered.
    const saved = this.page.waitForResponse(isCall(/dataTableView(Add|FieldPatch)/));
    const preferencesSaved = createsView ? this.page.waitForResponse(isCall(/useDefaultViewPreferencesMutation/)) : undefined;
    await this.close();
    await saved;
    await preferencesSaved;
  }

  /** "Reset to default" closes the panel: it waits for the answer of the API that deletes the view. */
  async resetToDefault() {
    const deleted = this.page.waitForResponse((response) => response.url().includes('/graphql')
      && (response.request().postData() ?? '').includes('dataTableViewDelete'));
    await this.panel.getByRole('button', { name: 'Reset to default' }).click();
    await expect(this.getTitle()).toBeHidden();
    await deleted;
  }
}
