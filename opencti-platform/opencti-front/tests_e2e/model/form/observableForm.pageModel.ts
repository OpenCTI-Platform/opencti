import { expect, Page } from '@playwright/test';
import TextFieldPageModel from '../field/TextField.pageModel';

export default class ObservableFormPage {
  private readonly formLocator;
  private readonly bulkLocator;

  valueField;
  bulkValuesField;
  emailMessageBodyField;
  emailMessageSubjectField;

  constructor(private page: Page) {
    const name = 'Create an observable';
    const bulkName = 'Create multiple observables';
    this.formLocator = this.page.getByRole('heading', { name }).locator('../../..');
    this.bulkLocator = this.page.getByRole('heading', { name: bulkName }).locator('..');

    this.valueField = new TextFieldPageModel(this.page, 'value', 'text', this.formLocator);
    this.bulkValuesField = new TextFieldPageModel(this.page, 'Values (one per line)', 'text', this.bulkLocator);
    this.emailMessageBodyField = new TextFieldPageModel(this.page, 'body', 'text', this.formLocator);
    this.emailMessageSubjectField = new TextFieldPageModel(this.page, 'subject', 'text', this.formLocator);
  }

  chooseType(name: string) {
    return this.formLocator.getByRole('button', { name, exact: true }).click();
  }

  openBulk() {
    return this.formLocator.getByRole('button', { name: 'Create multiple observables', exact: true }).click();
  }

  validateBulk(objectToCreateCount: number) {
    return this.bulkLocator.getByRole('button', { name: `Create ${objectToCreateCount} objects`, exact: true }).click();
  }

  cancelBulk() {
    return this.bulkLocator.getByRole('button', { name: 'Cancel', exact: true }).click();
  }

  async closeBulk() {
    // A lost Close click leaves the bulk dialog over the list and blocks the next click:
    // click again until the dialog's heading is gone.
    const closeButton = this.bulkLocator.getByRole('button', { name: 'Close', exact: true });
    await expect(async () => {
      if (await closeButton.isVisible()) await closeButton.click();
      await expect(this.page.getByRole('heading', { name: 'Create multiple observables' })).toBeHidden({ timeout: 3000 });
    }).toPass({ timeout: 30000 });
  }

  submitButton() {
    return this.formLocator.getByRole('button', { name: 'Create', exact: true });
  }

  submit() {
    return this.submitButton().click();
  }

  cancel() {
    return this.formLocator.getByRole('button', { name: 'Cancel', exact: true }).click();
  }
}
