import { expect, Locator, Page } from '@playwright/test';
import AccessRestrictionPageModel, { AccessLevelLocator } from './AccessRestriction.pageModel';

/** The views of a list: its tabs (the default view and the views the user keeps open), their menu, and "All views". */
export default class DataTableViewsPageModel {
  private readonly tabList: Locator;

  constructor(private page: Page) {
    this.tabList = this.page.getByRole('tablist', { name: 'Views' });
  }

  /**
   * The tab of a view, by the exact name of its label: the name of a tab also holds what is inside it (its marker of changes not
   * saved, its button of actions), and the name of a view can start the name of another (a copy).
   */
  getTab(name: string) {
    return this.tabList.getByRole('tab').filter({ has: this.page.getByText(name, { exact: true }) });
  }

  getFirstTab() {
    return this.tabList.getByRole('tab').first();
  }

  getNewViewTab() {
    return this.tabList.getByRole('tab', { name: 'New view' });
  }

  /** The tab of the view that is open. */
  getSelectedTab() {
    return this.tabList.getByRole('tab', { selected: true });
  }

  getUnsavedMarker(tabName: string) {
    return this.getTab(tabName).getByRole('img', { name: 'Unsaved changes' });
  }

  getSaveButton() {
    return this.page.getByRole('button', { name: 'Save', exact: true });
  }

  getAllViewsButton() {
    return this.page.getByRole('button', { name: 'All views', exact: true });
  }

  /** "+": creates a view at once, which is named in its tab. */
  async createView(name: string) {
    await this.getNewViewTab().click();
    const nameInput = this.page.getByRole('textbox', { name: 'View name' });
    await expect(nameInput).toBeVisible();
    await nameInput.fill(name);
    await nameInput.press('Enter');
    await expect(nameInput).toBeHidden();
    await expect(this.getTab(name)).toHaveAttribute('aria-selected', 'true');
  }

  /** Waits for what the user keeps of the views (tabs, view that opens first) to be saved in the profile: create it BEFORE the action. */
  waitForPreferencesSaved() {
    return this.page.waitForResponse((response) => (
      response.url().includes('/graphql')
      && (response.request().postData() ?? '').includes('useDataTableViewPreferencesMutation')
      && response.ok()
    ));
  }

  /** The ⌄ in a tab shows when the tab is hovered or open. */
  async openActions(tabName: string) {
    const tab = this.getTab(tabName);
    await tab.hover();
    await tab.getByRole('button', { name: 'View actions' }).click();
  }

  getAction(name: string) {
    return this.page.getByRole('menuitem', { name, exact: true });
  }

  async doAction(tabName: string, action: string) {
    await this.openActions(tabName);
    await this.getAction(action).click();
  }

  /** From the "Share view" action of the tab: the members the view is shared with are listed at once in the dialog. */
  async shareView(tabName: string, identity: string, level: AccessLevelLocator) {
    await this.doAction(tabName, 'Share view');
    const dialog = this.page.getByRole('dialog');
    await expect(dialog).toBeVisible();
    await new AccessRestrictionPageModel(this.page).addAccess(identity, level);
    await dialog.getByRole('button', { name: 'Save', exact: true }).click();
    await expect(dialog).toBeHidden();
  }

  async deleteView(tabName: string) {
    await this.doAction(tabName, 'Delete view');
    const dialog = this.page.getByRole('dialog');
    await dialog.getByRole('button', { name: 'Confirm', exact: true }).click();
    await expect(dialog).toBeHidden();
  }

  /** A view whose tab is closed, or shared with the user and not opened yet, is found in "All views" and opens as a tab. */
  async openFromAllViews(viewName: string) {
    await this.getAllViewsButton().click();
    await this.page.getByRole('menuitem').filter({ has: this.page.getByText(viewName, { exact: true }) }).click();
  }
}
