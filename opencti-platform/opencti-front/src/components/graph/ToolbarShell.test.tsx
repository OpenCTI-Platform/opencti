import React from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, screen, within } from '@testing-library/react';
import testRender from '../../utils/tests/test-render';
import ToolbarShell, { type ToolbarAction, type ToolbarSlot } from './ToolbarShell';

const row = vi.hoisted(() => ({ width: 2000 }));
vi.mock('../../utils/hooks/useResizeObserver', () => ({ default: () => ({ width: row.width, height: 54 }) }));
// Width drawn for each wide control, by action id; every other element measures 0.
const widths = vi.hoisted(() => ({ posture: 300 } as Record<string, number>));

type Group = 'a' | 'b' | 'posture';
const GROUPS: Group[] = ['a', 'b', 'posture'];
const LABELS: Record<Group, string> = { a: 'Group A', b: 'Group B', posture: 'Security posture' };

type WideControlAction = Extract<ToolbarAction<Group>, { render: unknown }>;
type PanelAction = Extract<ToolbarAction<Group>, { panel: unknown }>;

const icon = (id: string, group: Group, priority = 50): ToolbarAction<Group> => (
  { id, group, priority, label: id, icon: <span />, onSelect: vi.fn() }
);

const posture = (render = vi.fn(() => <button type="button">Kill chain</button>)): WideControlAction => ({
  id: 'posture',
  group: 'posture',
  priority: 40,
  width: 300,
  label: 'Compare with my security posture',
  icon: <span />,
  render,
  submenu: () => <input aria-label="Platform" />,
});

const DEFAULT_LAYOUT: ToolbarSlot<Group>[] = [
  { kind: 'group', group: 'a' },
  { kind: 'group', group: 'b' },
  { kind: 'group', group: 'posture' },
];

const shellElement = (actions: ToolbarAction<Group>[], layout: ToolbarSlot<Group>[] = DEFAULT_LAYOUT) => (
  <ToolbarShell<Group>
    label="Test toolbar"
    layout={layout}
    actions={actions}
    groups={GROUPS}
    groupLabels={LABELS}
    height={54}
    pushMoreActionsRight
  />
);

const renderShell = (actions: ToolbarAction<Group>[], layout: ToolbarSlot<Group>[] = DEFAULT_LAYOUT) => {
  const element = shellElement(actions, layout);
  return { element, ...testRender(element) };
};

describe('ToolbarShell', () => {
  beforeEach(() => {
    // A spy, not a deleted getter: the next test files of the worker need jsdom's.
    vi.spyOn(HTMLElement.prototype, 'offsetWidth', 'get').mockImplementation(function offsetWidth(this: HTMLElement) {
      const id = this.getAttribute('data-toolbar-action');
      if (id) return widths[id] ?? 0;
      // A pinned part is as wide as the test content it holds says.
      if (this.hasAttribute('data-toolbar-pinned')) return Number(this.querySelector('[data-test-width]')?.getAttribute('data-test-width') ?? 0);
      return 0;
    });
  });

  afterEach(() => {
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    row.width = 2000;
    widths.posture = 300;
  });

  it('draws the slots in order with a divider between groups, the first one without', () => {
    renderShell([icon('one', 'a'), icon('two', 'b')], [
      { kind: 'pinned', key: 'note', render: () => <span>Note</span> },
      { kind: 'group', group: 'a' },
      { kind: 'group', group: 'b' },
    ]);
    const toolbar = screen.getByRole('toolbar', { name: 'Test toolbar' });
    const children = Array.from(toolbar.children);
    expect(children[0]).toHaveTextContent('Note');
    expect(within(toolbar).getAllByRole('separator', { hidden: true })).toHaveLength(2);
    expect(within(toolbar).getByRole('group', { name: 'Group A' })).toContainElement(screen.getByRole('button', { name: 'one' }));
  });

  it('draws no divider before the first group when nothing is drawn before it', () => {
    renderShell([icon('one', 'a'), icon('two', 'b')]);
    const toolbar = screen.getByRole('toolbar', { name: 'Test toolbar' });
    expect(within(toolbar).getAllByRole('separator', { hidden: true })).toHaveLength(1);
  });

  it('draws every non-rare action while the row is not measured', () => {
    row.width = 0;
    renderShell([icon('one', 'a'), icon('two', 'b'), posture()]);
    expect(screen.getByRole('button', { name: 'one' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'two' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Kill chain' })).toBeInTheDocument();
  });

  it('keeps "More actions" stuck to the right edge, over pinned parts wider than the row', () => {
    row.width = 200;
    renderShell([posture()]);

    expect(screen.getByRole('button', { name: 'More actions' }).closest('[data-toolbar-pinned]')).toHaveStyle({ position: 'sticky' });
  });

  it('measures a wide control and moves it to "More actions" as a submenu when it has no room', async () => {
    const { user, rerender, element } = renderShell([icon('one', 'a'), posture()]);
    expect(screen.getByRole('button', { name: 'Kill chain' })).toBeInTheDocument();
    row.width = 200;
    rerender(element);
    expect(screen.queryByRole('button', { name: 'Kill chain' })).toBeNull();
    await user.click(screen.getByRole('button', { name: 'More actions' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Compare with my security posture' }));
    expect(await screen.findByRole('textbox', { name: 'Platform' })).toBeInTheDocument();
  });

  it('keeps the width measured in the row while the control waits in "More actions"', () => {
    const render = vi.fn(() => <button type="button">Kill chain</button>);
    const { rerender, element } = renderShell([posture(render)]);
    widths.posture = 330;
    rerender(element);
    row.width = 200;
    rerender(element);
    expect(screen.queryByRole('button', { name: 'Kill chain' })).toBeNull();
    // The 300 px estimate would fit here; the 330 px measured do not.
    row.width = 360;
    rerender(element);
    expect(screen.queryByRole('button', { name: 'Kill chain' })).toBeNull();
    row.width = 1000;
    rerender(element);
    expect(screen.getByRole('button', { name: 'Kill chain' })).toBeInTheDocument();
    expect(render.mock.calls.length).toBeLessThan(10);
  });

  it('lets a field inside a submenu take the keys typed in it', async () => {
    row.width = 200;
    const { user } = renderShell([posture()]);
    await user.click(screen.getByRole('button', { name: 'More actions' }));
    // By keyboard: jsdom has no pointer grace area, so moving the pointer off the trigger closes the submenu.
    const trigger = await screen.findByRole('menuitem', { name: 'Compare with my security posture' });
    act(() => trigger.focus());
    await user.keyboard('{ArrowRight}');
    const input = await screen.findByRole('textbox', { name: 'Platform' });
    act(() => input.focus());
    await user.keyboard('ab');
    expect(input).toHaveValue('ab');
    // The arrow that closes a submenu moves the caret instead.
    await user.keyboard('{ArrowLeft}c');
    expect(input).toHaveValue('acb');
    expect(input).toHaveFocus();
  });

  it('keeps the focus in a submenu field on Tab, as in any menu', async () => {
    row.width = 200;
    const { user } = renderShell([posture()]);
    await user.click(screen.getByRole('button', { name: 'More actions' }));
    const trigger = await screen.findByRole('menuitem', { name: 'Compare with my security posture' });
    act(() => trigger.focus());
    await user.keyboard('{ArrowRight}');
    const input = await screen.findByRole('textbox', { name: 'Platform' });
    act(() => input.focus());
    await user.keyboard('{Tab}');
    expect(input).toHaveFocus();
  });

  it('keeps the hooks of a wide control working, and the value its caller holds, when it moves to "More actions" and back', async () => {
    // The caller holds the value: the control itself unmounts while it is in "More actions".
    const Caller = () => {
      const [count, setCount] = React.useState(0);
      const action: WideControlAction = {
        ...posture(),
        // A hook written in the render function itself, as a caller may do.
        render: () => {
          const [label] = React.useState('Kill chain');
          return <><span>{label}</span><button type="button" onClick={() => setCount(count + 1)}>{`Clicked ${count}`}</button></>;
        },
      };
      return (
        <ToolbarShell<Group>
          label="Test toolbar"
          layout={[{ kind: 'group', group: 'a' }, { kind: 'group', group: 'posture' }]}
          actions={[icon('one', 'a'), action]}
          groups={GROUPS}
          groupLabels={LABELS}
          height={54}
        />
      );
    };
    const { user, rerender } = testRender(<Caller />);
    await user.click(screen.getByRole('button', { name: 'Clicked 0' }));
    expect(screen.getByRole('button', { name: 'Clicked 1' })).toBeInTheDocument();
    row.width = 200;
    rerender(<Caller />);
    expect(screen.queryByText('Kill chain')).toBeNull();
    row.width = 2000;
    rerender(<Caller />);
    expect(screen.getByText('Kill chain')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Clicked 1' })).toBeInTheDocument();
  });

  it('shows the control itself in "More actions" when it has no submenu of its own', async () => {
    row.width = 200;
    const { user } = renderShell([{ ...posture(), submenu: undefined }]);
    await user.click(screen.getByRole('button', { name: 'More actions' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Compare with my security posture' }));
    expect(await screen.findByRole('button', { name: 'Kill chain' })).toBeInTheDocument();
  });

  it('focuses the first field of a submenu opened by keyboard', async () => {
    row.width = 200;
    const { user } = renderShell([posture()]);
    await user.click(screen.getByRole('button', { name: 'More actions' }));
    const trigger = await screen.findByRole('menuitem', { name: 'Compare with my security posture' });
    act(() => trigger.focus());
    await user.keyboard('{ArrowRight}');
    const input = await screen.findByRole('textbox', { name: 'Platform' });
    await vi.waitFor(() => expect(input).toHaveFocus());
    await user.keyboard('ab');
    expect(input).toHaveValue('ab');
  });

  it('reaches a wide control with the arrow keys', async () => {
    const { user } = renderShell([icon('one', 'a'), posture()]);
    screen.getByRole('button', { name: 'one' }).focus();
    await user.keyboard('{ArrowRight}');
    expect(screen.getByRole('button', { name: 'Kill chain' })).toHaveFocus();
  });

  it('reaches a select and a combobox trigger with the arrow keys, the row keeping one tab stop', async () => {
    const selects = posture(vi.fn(() => (
      <>
        <select aria-label="Kill chain"><option>mitre-attack</option></select>
        <button type="button" role="combobox" aria-expanded={false} aria-controls="none" aria-label="Platforms" />
      </>
    )));
    const { user } = renderShell([icon('one', 'a'), selects]);
    const toolbar = screen.getByRole('toolbar', { name: 'Test toolbar' });
    screen.getByRole('button', { name: 'one' }).focus();
    await user.keyboard('{ArrowRight}');
    expect(screen.getByRole('combobox', { name: 'Kill chain' })).toHaveFocus();
    await user.keyboard('{ArrowRight}');
    expect(screen.getByRole('combobox', { name: 'Platforms' })).toHaveFocus();
    expect(toolbar.querySelectorAll('[tabindex="0"]')).toHaveLength(1);
  });

  it('plans the row again when a wide control grows by itself', () => {
    const observers: { callback: ResizeObserverCallback; targets: Element[] }[] = [];
    vi.stubGlobal('ResizeObserver', class {
      targets: Element[] = [];

      constructor(public callback: ResizeObserverCallback) {
        observers.push(this);
      }

      observe(target: Element) {
        this.targets.push(target);
      }

      unobserve() {}

      disconnect() {}
    });
    row.width = 400;
    renderShell([posture()]);
    expect(screen.getByRole('button', { name: 'Kill chain' })).toBeInTheDocument();
    // The control grows on its own: only its observer can tell the toolbar.
    widths.posture = 380;
    const wrapper = document.querySelector('[data-toolbar-action="posture"]');
    act(() => {
      observers.filter(({ targets }) => wrapper && targets.includes(wrapper)).forEach((observer) => observer.callback([], observer as unknown as ResizeObserver));
    });
    expect(screen.queryByRole('button', { name: 'Kill chain' })).toBeNull();
  });

  it('moves Tab and Shift+Tab between the fields of a submenu, wrapping around, past what the control keeps out of the tab order', async () => {
    row.width = 200;
    const action: WideControlAction = {
      ...posture(),
      submenu: () => (
        <>
          <input type="hidden" name="platforms" />
          <input aria-label="Platform" />
          <button type="button" tabIndex={-1}>Open the list</button>
          <button type="button">Clear the platforms</button>
        </>
      ),
    };
    const { user } = renderShell([action]);
    await user.click(screen.getByRole('button', { name: 'More actions' }));
    const trigger = await screen.findByRole('menuitem', { name: 'Compare with my security posture' });
    act(() => trigger.focus());
    await user.keyboard('{ArrowRight}');
    const input = await screen.findByRole('textbox', { name: 'Platform' });
    const clear = screen.getByRole('button', { name: 'Clear the platforms' });
    act(() => input.focus());
    await user.keyboard('{Tab}');
    expect(clear).toHaveFocus();
    await user.keyboard('{Tab}');
    expect(input).toHaveFocus();
    await user.keyboard('{Shift>}{Tab}{/Shift}');
    expect(clear).toHaveFocus();
  });

  describe('panel action', () => {
    const panelAction = (patch: Partial<PanelAction> = {}): PanelAction => ({
      id: 'linked',
      group: 'a',
      priority: 50,
      label: 'Filter by linked entity',
      icon: <span />,
      panel: () => (
        <>
          <input aria-label="Entity" />
          <button type="button">Pick</button>
        </>
      ),
      ...patch,
    });

    it('takes a panel or a wide control, not both: the type refuses the pair', () => {
      // @ts-expect-error `render` and `panel` are exclusive: one of them would be silently ignored.
      const both: ToolbarAction<Group> = { ...panelAction(), render: () => <span /> };
      expect(both.panel).toBeDefined();
    });

    it('opens a panel action in a popover anchored to its button, out of the row\'s keyboard path', async () => {
      const onKeyDown = vi.fn();
      const { user } = testRender(
        // eslint-disable-next-line jsx-a11y/no-static-element-interactions
        <div onKeyDown={onKeyDown}>
          <ToolbarShell<Group>
            label="Test toolbar"
            layout={[{ kind: 'group', group: 'a' }]}
            actions={[icon('one', 'a'), panelAction(), icon('two', 'a')]}
            groups={GROUPS}
            groupLabels={LABELS}
            height={54}
          />
        </div>,
      );
      const toolbar = screen.getByRole('toolbar', { name: 'Test toolbar' });
      const button = within(toolbar).getByRole('button', { name: 'Filter by linked entity' });
      expect(button).toHaveAttribute('aria-haspopup', 'dialog');
      expect(button).toHaveAttribute('aria-expanded', 'false');

      await user.click(button);
      const dialog = await screen.findByRole('dialog', { name: 'Filter by linked entity' });
      expect(button).toHaveAttribute('aria-expanded', 'true');
      expect(toolbar).not.toContainElement(dialog);
      // The first field takes the focus, and the keys typed in the panel stay there.
      const input = within(dialog).getByRole('textbox', { name: 'Entity' });
      await vi.waitFor(() => expect(input).toHaveFocus());
      await user.keyboard('ab');
      expect(input).toHaveValue('ab');
      const pick = within(dialog).getByRole('button', { name: 'Pick' });
      act(() => pick.focus());
      await user.keyboard('{ArrowRight}{End}');
      expect(pick).toHaveFocus();
      expect(pick).not.toHaveAttribute('tabindex', '-1');
      expect(onKeyDown).not.toHaveBeenCalled();

      await user.keyboard('{Escape}');
      await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
      expect(button).toHaveFocus();
      expect(button).toHaveAttribute('aria-expanded', 'false');
    });

    it('leaves the panel open when a field inside it takes Escape for its own list', async () => {
      const action = panelAction({
        panel: () => (
          <input
            aria-label="Entity"
            onKeyDown={(event) => {
              if (event.key === 'Escape') event.preventDefault();
            }}
          />
        ),
      });
      const { user } = renderShell([action]);
      await user.click(screen.getByRole('button', { name: 'Filter by linked entity' }));
      const input = await screen.findByRole('textbox', { name: 'Entity' });
      await vi.waitFor(() => expect(input).toHaveFocus());
      await user.keyboard('{Escape}');
      expect(screen.getByRole('dialog', { name: 'Filter by linked entity' })).toBeInTheDocument();
    });

    it('opens no panel while the action is disabled', async () => {
      const { user } = renderShell([panelAction({ disabledReason: 'No link' })]);
      const control = screen.getByRole('button', { name: 'Filter by linked entity' });
      expect(control).toHaveAttribute('aria-disabled', 'true');
      await user.click(control);
      expect(screen.queryByRole('dialog')).toBeNull();
    });

    // A picked value drawn as a chip before the field: its delete button comes first in the panel.
    const pickedPanel = () => (
      <>
        <button type="button">Remove APT A</button>
        <input aria-label="Entity" data-autofocus="" />
      </>
    );

    it('focuses the field the panel marks, not the first one, when it opens', async () => {
      const { user } = renderShell([panelAction({ panel: pickedPanel })]);
      await user.click(screen.getByRole('button', { name: 'Filter by linked entity' }));
      const input = await screen.findByRole('textbox', { name: 'Entity' });
      await vi.waitFor(() => expect(input).toHaveFocus());
    });

    it('focuses the first field inside a marked control that is not itself a field', async () => {
      const panel = () => (
        <>
          <button type="button">Reset</button>
          <div data-autofocus="">
            <span role="slider" tabIndex={0} aria-label="Minimum" aria-valuenow={1} />
          </div>
        </>
      );
      const { user } = renderShell([panelAction({ panel })]);
      await user.click(screen.getByRole('button', { name: 'Filter by linked entity' }));
      const slider = await screen.findByRole('slider', { name: 'Minimum' });
      await vi.waitFor(() => expect(slider).toHaveFocus());
    });

    it('focuses the field the panel marks in its "More actions" submenu too', async () => {
      row.width = 60;
      const { user } = renderShell([panelAction({ panel: pickedPanel })]);
      await user.click(screen.getByRole('button', { name: 'More actions' }));
      const trigger = await screen.findByRole('menuitem', { name: 'Filter by linked entity' });
      act(() => trigger.focus());
      await user.keyboard('{ArrowRight}');
      const input = await screen.findByRole('textbox', { name: 'Entity' });
      await vi.waitFor(() => expect(input).toHaveFocus());
    });

    it('closes the panel when the action becomes disabled, and keeps it closed once available again', async () => {
      const { user, rerender } = renderShell([panelAction()]);
      await user.click(screen.getByRole('button', { name: 'Filter by linked entity' }));
      await screen.findByRole('dialog', { name: 'Filter by linked entity' });

      rerender(shellElement([panelAction({ disabledReason: 'No link' })]));
      await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
      rerender(shellElement([panelAction()]));
      expect(screen.queryByRole('dialog')).toBeNull();
      expect(screen.getByRole('button', { name: 'Filter by linked entity' })).toHaveAttribute('aria-expanded', 'false');
    });

    // A note before the actions that a pick inside the panel shows or hides, as the matrix note follows its filters.
    // The row holds both actions without the note, one with it: "one" goes first by priority.
    const NoteCaller = ({ noteShown }: { noteShown: boolean }) => {
      const [note, setNote] = React.useState(noteShown);
      return (
        <ToolbarShell<Group>
          label="Test toolbar"
          layout={[
            { kind: 'pinned', key: 'note', render: () => (note ? <span data-test-width="100">Note</span> : null) },
            { kind: 'group', group: 'a' },
          ]}
          actions={[
            icon('one', 'a', 90),
            panelAction({ panel: () => <button type="button" onClick={() => setNote(!note)}>Pick</button> }),
          ]}
          groups={GROUPS}
          groupLabels={LABELS}
          height={54}
        />
      );
    };

    it('keeps an open panel in the row when a pick in it takes room from the row', async () => {
      row.width = 200;
      const { user } = testRender(<NoteCaller noteShown={false} />);
      await user.click(screen.getByRole('button', { name: 'Filter by linked entity' }));
      const pick = within(await screen.findByRole('dialog', { name: 'Filter by linked entity' })).getByRole('button', { name: 'Pick' });
      await user.click(pick);
      expect(screen.getByText('Note')).toBeInTheDocument();
      expect(screen.getByRole('dialog', { name: 'Filter by linked entity' })).toBeInTheDocument();
      expect(pick).toHaveFocus();
      // The other action made room for it.
      expect(screen.queryByRole('button', { name: 'one' })).toBeNull();
    });

    it('keeps an open "More actions" submenu there when a pick in it gives room back to the row', async () => {
      row.width = 200;
      const { user } = testRender(<NoteCaller noteShown />);
      expect(screen.queryByRole('button', { name: 'Filter by linked entity' })).toBeNull();
      await user.click(screen.getByRole('button', { name: 'More actions' }));
      const trigger = await screen.findByRole('menuitem', { name: 'Filter by linked entity' });
      act(() => trigger.focus());
      await user.keyboard('{ArrowRight}');
      const pick = await screen.findByRole('button', { name: 'Pick' });
      await vi.waitFor(() => expect(pick).toHaveFocus());
      await user.keyboard('{Enter}');
      expect(screen.queryByText('Note')).toBeNull();
      expect(screen.getByRole('button', { name: 'Pick' })).toBe(pick);
      expect(screen.queryByRole('button', { name: 'Filter by linked entity' })).toBeNull();
    });

    it('keeps the panel where it opened while a pick in it moves its button along the row', async () => {
      // The note a pick shows pushes the button 200 px to the right.
      vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function rect(this: HTMLElement) {
        const isButton = this.getAttribute('aria-label') === 'Filter by linked entity' && this.tagName === 'BUTTON';
        const left = isButton && screen.queryByText('Note') ? 300 : 100;
        return { left, top: 500, right: left + 32, bottom: 532, width: isButton ? 32 : 0, height: isButton ? 32 : 0, x: left, y: 500, toJSON: () => ({}) } as DOMRect;
      });
      const { user } = testRender(<NoteCaller noteShown={false} />);
      await user.click(screen.getByRole('button', { name: 'Filter by linked entity' }));
      const dialog = await screen.findByRole('dialog', { name: 'Filter by linked entity' });
      await vi.waitFor(() => expect(dialog.style.left).not.toBe(''));
      const openedAt = dialog.style.left;

      await user.click(within(dialog).getByRole('button', { name: 'Pick' }));
      expect(screen.getByText('Note')).toBeInTheDocument();
      expect(dialog.style.left).toBe(openedAt);
    });

    it('opens the panel above the toolbar, not over it', async () => {
      // The toolbar starts 20 px above its buttons.
      vi.spyOn(HTMLElement.prototype, 'getBoundingClientRect').mockImplementation(function rect(this: HTMLElement) {
        const top = this.getAttribute('role') === 'toolbar' ? 480 : 500;
        return { left: 100, top, right: 132, bottom: top + 32, width: 32, height: 32, x: 100, y: top, toJSON: () => ({}) } as DOMRect;
      });
      const { user } = renderShell([panelAction()]);
      await user.click(screen.getByRole('button', { name: 'Filter by linked entity' }));
      const dialog = await screen.findByRole('dialog', { name: 'Filter by linked entity' });
      // The panel ends 8 px above the toolbar: jsdom gives it no height, so its top is its bottom.
      await vi.waitFor(() => expect(dialog.style.top).toBe('472px'));
    });

    it('keeps the toolbar one tab stop after a pick in the panel changed the row and Escape closed it', async () => {
      // While the panel is open, MUI hides the rest of the page from assistive technologies, the toolbar with it.
      const { user } = testRender(<NoteCaller noteShown={false} />);
      const button = screen.getByRole('button', { name: 'Filter by linked entity' });
      await user.click(button);
      const dialog = await screen.findByRole('dialog', { name: 'Filter by linked entity' });
      await user.click(within(dialog).getByRole('button', { name: 'Pick' }));
      expect(screen.getByText('Note')).toBeInTheDocument();
      await user.keyboard('{Escape}');
      await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
      expect(button).toHaveFocus();
      expect(button).toHaveAttribute('tabindex', '0');

      // Out of the toolbar and back: the keyboard comes back to the button.
      act(() => button.blur());
      await user.tab();
      expect(button).toHaveFocus();
    });

    it('forgets a panel opened from the row once its action leaves the row, and does not bring it back with the room', async () => {
      row.width = 200;
      const shell = (noteWidth: number) => shellElement(
        [panelAction()],
        [
          { kind: 'pinned', key: 'note', render: () => <span data-test-width={noteWidth}>Note</span> },
          { kind: 'group', group: 'a' },
        ],
      );
      const { user, rerender } = testRender(shell(0));
      await user.click(screen.getByRole('button', { name: 'Filter by linked entity' }));
      await screen.findByRole('dialog', { name: 'Filter by linked entity' });

      // The pinned part takes more than the row: not even the open action fits.
      rerender(shell(300));
      await vi.waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
      expect(screen.queryByRole('button', { name: 'Filter by linked entity' })).toBeNull();

      rerender(shell(0));
      expect(screen.queryByRole('dialog')).toBeNull();
      expect(screen.getByRole('button', { name: 'Filter by linked entity' })).toHaveAttribute('aria-expanded', 'false');
      expect(screen.queryByRole('textbox', { name: 'Entity' })).toBeNull();
      expect(document.body).toHaveFocus();
    });

    it('becomes a submenu of "More actions" holding the panel when the row has no room for it', async () => {
      // The padding leaves 36 px: not enough for a button and its divider.
      row.width = 60;
      const { user } = renderShell([panelAction()]);
      expect(screen.queryByRole('button', { name: 'Filter by linked entity' })).toBeNull();
      await user.click(screen.getByRole('button', { name: 'More actions' }));
      const trigger = await screen.findByRole('menuitem', { name: 'Filter by linked entity' });
      act(() => trigger.focus());
      await user.keyboard('{ArrowRight}');
      const input = await screen.findByRole('textbox', { name: 'Entity' });
      await vi.waitFor(() => expect(input).toHaveFocus());
      await user.keyboard('ab{ArrowLeft}c');
      expect(input).toHaveValue('acb');
    });
  });

  it('names a disabled wide control and says why, in the row as in "More actions"', async () => {
    const action: ToolbarAction<Group> = {
      ...posture(vi.fn(() => <input aria-label="Platform" disabled />)),
      disabledReason: 'No attack pattern in this investigation',
    };
    const { user, rerender, element } = renderShell([action]);
    const control = screen.getByRole('button', { name: 'Compare with my security posture' });
    expect(control).toHaveAttribute('aria-disabled', 'true');
    expect(control).toHaveAccessibleDescription('No attack pattern in this investigation');
    // The field is only drawn: the wrapper is what the keyboard and the reader reach.
    expect(screen.queryByRole('textbox', { name: 'Platform' })).toBeNull();
    await user.hover(control);
    expect(await screen.findByRole('tooltip')).toHaveTextContent('Compare with my security postureNo attack pattern in this investigation');

    row.width = 200;
    rerender(element);
    await user.click(screen.getByRole('button', { name: 'More actions' }));
    const item = await screen.findByRole('menuitem', { name: /Compare with my security posture/ });
    expect(item).toHaveAttribute('aria-disabled', 'true');
    expect(item).toHaveTextContent('No attack pattern in this investigation');
  });
});
