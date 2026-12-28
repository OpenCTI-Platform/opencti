import { expect, Page } from '@playwright/test';

/**
 * The panel is rendered by the external `@filigran/chatbot` package, which
 * ships no `data-testid`. Since 3.25.0 every icon-only control of its header
 * carries its tooltip label as accessible name, so the controls are located
 * by role and name. The name is matched exactly: the conversation list has a
 * 'New conversation' entry of its own.
 */
const CGU_STATUS_FIELD = 'filigran_chatbot_ai_cgu_status';

export default class AskArianePageModel {
  constructor(private page: Page) {}

  // The top bar button opens the panel. Its accessible name comes from the
  // tooltip, not from the visible 'Ask Ariane' label.
  getOpenButton() {
    return this.page.getByRole('button', { name: 'Open chatbot' });
  }

  getPanel() {
    return this.page.locator('#ask-ariane-portal .filigran-chatbot');
  }

  getPromptInput() {
    return this.getPanel().getByPlaceholder('Ask a question...');
  }

  getPromptSuggestion(suggestion: string) {
    return this.getPanel().getByRole('button', { name: suggestion });
  }

  getConversationHistoryButton() {
    return this.getPanel().getByRole('button', { name: 'Conversation history' });
  }

  getNewChatButton() {
    return this.getPanel().getByRole('button', { name: 'New chat', exact: true });
  }

  // region Filigran AI terms
  // The chatbot stays behind a CGU gate until an administrator accepts the
  // terms, and a fresh platform starts with the status 'pending'. Clicking the
  // top bar button then opens the acceptance dialog instead of the panel.
  getTermsDialog() {
    return this.page.getByRole('dialog').filter({ hasText: 'Validate the Filigran AI Terms' });
  }

  getTermsAgreeButton() {
    return this.getTermsDialog().getByRole('button', { name: 'I Agree to Filigran AI Terms' });
  }

  /**
   * Opens the panel, accepting the Filigran AI terms first when the platform
   * has not accepted them yet, so the test does not depend on the CGU status it
   * starts from. Accepting is a platform-wide setting and is left enabled.
   */
  async open() {
    await this.getOpenButton().click();
    // Race the two possible outcomes of the click instead of probing for the
    // dialog, which is not rendered yet at that point.
    await this.getPanel().or(this.getTermsDialog()).waitFor();
    if (await this.getTermsDialog().isVisible()) {
      await this.getTermsDialog().getByRole('checkbox').check();
      // The dialog closes on click without waiting for its own mutation, so the
      // button would still read the old 'pending' status and just reopen it.
      const cguPatched = this.page.waitForResponse((response) => response.url().includes('/graphql')
        && (response.request().postData() ?? '').includes(CGU_STATUS_FIELD));
      await this.getTermsAgreeButton().click();
      await cguPatched;
      // The button reads the CGU status from the settings it rendered with, which can still say 'pending' right
      // after the response: its click then reopens the terms dialog instead of the panel. Accept again and click
      // until the panel shows.
      await expect(async () => {
        if (await this.getPanel().isVisible()) {
          return;
        }
        if (await this.getTermsDialog().isVisible()) {
          await this.getTermsDialog().getByRole('checkbox').check();
          await this.getTermsAgreeButton().click();
          await this.getTermsDialog().waitFor({ state: 'hidden', timeout: 3000 });
        }
        await this.getOpenButton().click();
        await expect(this.getPanel()).toBeVisible({ timeout: 3000 });
      }).toPass({ timeout: 30000 });
    }
  }
  // endregion
}
