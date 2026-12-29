import { expect, test } from '../fixtures/baseFixtures';
import ImportFilesDialogPageModel from '../model/formIntake/importFilesDialog.pageModel';

test('Import data tooltip stays closed after a mouse click on Cancel', { tag: ['@ce'] }, async ({ page }) => {
  const importDialog = new ImportFilesDialogPageModel(page);
  await page.goto('/dashboard');
  await importDialog.open();
  await importDialog.getRoot().getByRole('button', { name: 'Cancel' }).click();
  await expect(importDialog.getRoot()).toBeHidden();
  await expect(page.getByRole('button', { name: 'Import data' })).toBeFocused();
  await page.mouse.move(960, 540);
  await expect(page.getByRole('tooltip', { name: 'Import data' })).toHaveCount(0);
});
