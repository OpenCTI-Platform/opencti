import { Locator, Page } from '@playwright/test';
import TextFieldPageModel from '../field/TextField.pageModel';
import SelectFieldPageModel from '../field/SelectField.pageModel';
import AutocompleteFieldPageModel from '../field/AutocompleteField.pageModel';

export default class PirFormPageModel {
  formTitle = 'Create priority intelligence requirement';
  formLocator: Locator;

  nameField: TextFieldPageModel;
  descriptionField: TextFieldPageModel;
  historicPeriodField: SelectFieldPageModel;
  locationsField: AutocompleteFieldPageModel;
  industriesField: AutocompleteFieldPageModel;

  constructor(private page: Page) {
    this.formLocator = this.page.getByRole('dialog', { name: this.formTitle });
    this.nameField = new TextFieldPageModel(this.page, 'Name', 'text', this.formLocator);
    this.descriptionField = new TextFieldPageModel(this.page, 'Description', 'text-area', this.formLocator);
    this.historicPeriodField = new SelectFieldPageModel(this.page, 'Historic look back', false, this.formLocator);
    this.locationsField = new AutocompleteFieldPageModel(this.page, 'Targeted locations', true, this.formLocator);
    this.industriesField = new AutocompleteFieldPageModel(this.page, 'Targeted industries', true, this.formLocator);
  }

  getCreateTitle() {
    return this.page.getByRole('heading', { name: this.formTitle });
  }

  getTypeRadio(type: 'Threat landscape') {
    return this.formLocator.getByRole('radio', { name: type });
  }

  getCreateButton() {
    return this.page.getByRole('button', { name: 'Create', exact: true });
  }

  getNextButton() {
    return this.formLocator.getByRole('button', { name: 'Next', exact: true });
  }

  getCancelButton() {
    return this.page.getByRole('button', { name: 'Cancel' });
  }
}
