import { Locator, Page } from '@playwright/test';
import { expect } from '../../fixtures/baseFixtures';

/**
 * The workflow controls of an entity overview ("Processing status"): the transition buttons (or the
 * "Next status" menu when there are several), the transition dialog (comment, closing reason), the
 * admin bypass status select and the last comment popover.
 */
export default class WorkflowTransitionsPageModel {
  constructor(private page: Page) {}

  getActions() {
    return this.page.getByTestId('workflow-transitions-actions');
  }

  getNextStatusMenu() {
    return this.getActions().getByRole('button', { name: 'Next status' });
  }

  /**
   * Waits for the transitions to render: the actions box is `display: contents`, so its visibility
   * says nothing. At least one button (a transition, or "Next status") is expected.
   */
  private async waitForTransitions() {
    await expect(this.getActions().getByRole('button').first()).toBeVisible();
  }

  /** Opens the "Next status" menu and waits for its items to render. */
  private async openNextStatusMenu() {
    await this.getNextStatusMenu().click();
    await expect(this.page.getByRole('menuitem').first()).toBeVisible();
  }

  /** A transition the current user can fire: a button of its own, or an item of the "Next status" menu. */
  async getTransition(event: string): Promise<Locator> {
    await this.waitForTransitions();
    if (await this.getNextStatusMenu().isVisible()) {
      await this.openNextStatusMenu();
      return this.page.getByRole('menuitem', { name: event, exact: true });
    }
    return this.getActions().getByRole('button', { name: event, exact: true });
  }

  /**
   * The response of a workflow mutation. Navigating or closing the page right after the click
   * cancels the request in flight, so the specs wait for it before moving on.
   */
  private waitForMutation(operationName: string) {
    return this.page.waitForResponse((response) => response.url().includes('/graphql')
      && (response.request().postData() ?? '').includes(operationName));
  }

  /** Clicks the transition: it fires at once, or opens the dialog when it asks for an input. */
  async fire(event: string) {
    const transition = await this.getTransition(event);
    await expect(transition).toBeEnabled();
    await transition.click();
  }

  /** Fires a transition that asks for no input, and waits for the platform to answer. */
  async fireNow(event: string) {
    const triggered = this.waitForMutation('WorkflowStatusTriggerMutation');
    await this.fire(event);
    await triggered;
  }

  /** Confirms the transition dialog, and waits for the platform to answer. */
  async confirm() {
    const triggered = this.waitForMutation('WorkflowStatusTriggerMutation');
    await this.getConfirmButton().click();
    await triggered;
  }

  /** Every transition shown to the user, enabled or not (menu items, or buttons). */
  async getShownTransitions(): Promise<string[]> {
    await this.waitForTransitions();
    if (await this.getNextStatusMenu().isVisible()) {
      await this.openNextStatusMenu();
      const items = await this.page.getByRole('menuitem').allInnerTexts();
      await this.page.keyboard.press('Escape');
      return items.map((item) => item.trim());
    }
    const buttons = await this.getActions().getByRole('button').allInnerTexts();
    return buttons.map((button) => button.trim());
  }

  getCommentField() {
    return this.page.getByRole('dialog').getByRole('textbox', { name: 'Comment' });
  }

  getClosingReasonField() {
    return this.page.getByRole('dialog').getByRole('combobox', { name: 'Closing reason' });
  }

  getConfirmButton() {
    return this.page.getByRole('dialog').getByRole('button', { name: 'Confirm' });
  }

  getCancelButton() {
    return this.page.getByRole('dialog').getByRole('button', { name: 'Cancel' });
  }

  /** `reason` is the vocabulary key (e.g. `false-positive`): the option's accessible name is its description. */
  async selectClosingReason(reason: string) {
    await this.getClosingReasonField().click();
    await this.page.getByRole('option').filter({ has: this.page.getByText(reason, { exact: true }) }).click();
  }

  /** Opens the popover of the last transition comment. */
  async openLastComment() {
    await this.page.getByRole('button', { name: 'View last comment' }).click();
  }

  // Admin bypass: the status select of a user who can set any status of the workflow.

  getBypassStatusSelect() {
    return this.page.getByRole('combobox', { name: 'Status' });
  }

  getBypassDialog() {
    return this.page.getByRole('dialog').filter({ has: this.page.getByText('Update status', { exact: true }) });
  }

  async selectBypassStatus(statusName: string) {
    await this.getBypassStatusSelect().click();
    // The option's name also carries the status order ("2 IN_PROGRESS"): match the status chip.
    await this.page.getByRole('option').filter({ has: this.page.getByText(statusName, { exact: true }) }).click();
    await expect(this.getBypassDialog()).toBeVisible();
  }

  /**
   * Sets the status through the bypass dialog: `withActions` runs the on exit / on enter actions of
   * the statuses ("Apply actions"), otherwise only the status changes ("Update status only"). With
   * no action configured, the dialog only offers "Update status".
   */
  async bypassTo(statusName: string, mode: 'withActions' | 'statusOnly' | 'noActions') {
    await this.selectBypassStatus(statusName);
    const dialog = this.getBypassDialog();
    const button = {
      withActions: 'Apply actions',
      statusOnly: 'Update status only',
      noActions: 'Update status',
    }[mode];
    const statusSet = this.waitForMutation('WorkflowStatusSetStatusMutation');
    await dialog.getByRole('button', { name: button, exact: true }).click();
    await statusSet;
    await expect(dialog).toBeHidden();
  }
}
