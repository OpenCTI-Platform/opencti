import { Page } from '@playwright/test';

export default class ArtifactImportPage {
  constructor(private page: Page) {}

  getFileInput() {
    return this.page.getByLabel('file');
  }

  getCreateArtifactImportButton() {
    // Exact name on purpose: "Create" alone also matches the page's "Create Artifact" button behind the
    // drawer, whose click the open drawer intercepts, so the form's own button would never be pressed.
    return this.page.getByRole('button', { name: 'Create', exact: true });
  }

  getErrorMessage() {
    return this.page.getByText('This field is required');
  }
}
