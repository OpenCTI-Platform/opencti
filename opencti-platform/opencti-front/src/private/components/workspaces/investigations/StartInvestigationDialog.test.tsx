import React, { ComponentProps } from 'react';
import { fireEvent, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import StartInvestigationDialog from './StartInvestigationDialog';

const onAdd = vi.fn();
const onClose = vi.fn();

const dialog = (props: Partial<ComponentProps<typeof StartInvestigationDialog>> = {}) => {
  testRender(<StartInvestigationDialog defaultName="APT28 +2 (17/12/2026 11:32)" creating={false} onAdd={onAdd} onClose={onClose} {...props} />);
  return {
    name: screen.getByRole('textbox', { name: /Name/ }),
    description: screen.getByRole('textbox', { name: /Description/ }),
    add: screen.getByRole('button', { name: 'Add' }),
    cancel: screen.getByRole('button', { name: 'Cancel' }),
  };
};

describe('StartInvestigationDialog', () => {
  beforeEach(() => {
    onAdd.mockReset();
    onClose.mockReset();
  });

  it('proposes the default name and adds the investigation with what was written', () => {
    const { name, description, add } = dialog();
    expect(screen.getByText('Add to investigation')).toBeInTheDocument();
    expect(name).toHaveValue('APT28 +2 (17/12/2026 11:32)');

    fireEvent.change(name, { target: { value: '  APT28 techniques  ' } });
    fireEvent.change(description, { target: { value: 'For the **heatmap**' } });
    fireEvent.click(add);

    expect(onAdd).toHaveBeenCalledWith('APT28 techniques', 'For the **heatmap**');
  });

  it('adds the investigation on Enter in the name', () => {
    const { name } = dialog();
    fireEvent.keyDown(name, { key: 'Enter' });
    expect(onAdd).toHaveBeenCalledWith('APT28 +2 (17/12/2026 11:32)', '');
  });

  it('refuses a name shorter than two characters, as the platform does, and says why', () => {
    const { name, add } = dialog();
    fireEvent.change(name, { target: { value: ' X ' } });

    expect(add).toBeDisabled();
    expect(screen.getByText('Name must be at least 2 characters')).toBeInTheDocument();
    fireEvent.keyDown(name, { key: 'Enter' });
    expect(onAdd).not.toHaveBeenCalled();

    // One character for the platform, though two for JavaScript
    fireEvent.change(name, { target: { value: '🔎' } });
    expect(add).toBeDisabled();
  });

  it('says why the creation failed inside the dialog', () => {
    dialog({ error: 'You are not allowed to do this.' });
    expect(screen.getByRole('alert')).toHaveTextContent('You are not allowed to do this.');
  });

  it('closes on Cancel and on Escape', () => {
    const { cancel } = dialog();
    fireEvent.click(cancel);
    fireEvent.keyDown(document.activeElement ?? document.body, { key: 'Escape' });
    expect(onClose).toHaveBeenCalledTimes(2);
  });

  it('cannot be added twice nor closed while the investigation is being created', () => {
    const { name, description, add, cancel } = dialog({ creating: true });

    expect(name).toBeDisabled();
    expect(description).toBeDisabled();
    expect(add).toBeDisabled();
    expect(cancel).toBeDisabled();
    fireEvent.keyDown(name, { key: 'Enter' });
    fireEvent.keyDown(name, { key: 'Escape' });
    expect(onAdd).not.toHaveBeenCalled();
    expect(onClose).not.toHaveBeenCalled();
  });

  it('previews the description as the investigation will display it', () => {
    const { description } = dialog();
    fireEvent.change(description, { target: { value: 'Seen in **two** campaigns' } });
    fireEvent.click(screen.getByRole('radio', { name: 'Preview' }));

    expect(screen.getByText('two').tagName).toBe('STRONG');
  });

  it('previews links as text, since their warning could not open over the dialog', () => {
    const { description } = dialog();
    fireEvent.change(description, { target: { value: 'See [the report](https://example.com/report)' } });
    fireEvent.click(screen.getByRole('radio', { name: 'Preview' }));

    expect(screen.getByText('See the report')).toBeInTheDocument();
    expect(screen.queryByRole('link', { name: 'the report' })).not.toBeInTheDocument();
  });
});
