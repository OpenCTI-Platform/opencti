import { describe, expect, it } from 'vitest';
import { screen } from '@testing-library/react';
import Drawer from './Drawer';
import testRender from '../../../../utils/tests/test-render';

describe('Drawer', () => {
  it('gives nested drawers distinct accessible title ids', () => {
    testRender(
      <Drawer title="Outer drawer" open onClose={() => {}}>
        <Drawer title="Inner drawer" open onClose={() => {}}>
          <div />
        </Drawer>
      </Drawer>,
    );

    const outer = screen.getByRole('dialog', { name: 'Outer drawer', hidden: true });
    const inner = screen.getByRole('dialog', { name: 'Inner drawer', hidden: true });
    expect(outer.getAttribute('aria-labelledby')).not.toBe(inner.getAttribute('aria-labelledby'));
  });

  describe('Layering', () => {
    const drawerRootOf = (title: string) => screen.getByRole('dialog', { name: title, hidden: true }).closest('.MuiDrawer-root') as HTMLElement;

    it('keeps its default layer when no zIndex is given', () => {
      testRender(<Drawer title="Default layer" open onClose={() => {}}><div /></Drawer>);
      expect(getComputedStyle(drawerRootOf('Default layer')).zIndex).toBe('1202');
    });

    it('takes the layer it is given, to show over a full-screen view', () => {
      testRender(<Drawer title="Raised layer" open onClose={() => {}} zIndex={1251}><div /></Drawer>);
      expect(getComputedStyle(drawerRootOf('Raised layer')).zIndex).toBe('1251');
    });
  });
});
