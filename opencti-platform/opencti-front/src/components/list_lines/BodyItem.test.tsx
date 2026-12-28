import React from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { screen } from '@testing-library/react';
import MarkdownDisplay from '../markdownDisplay/MarkdownDisplay';
import { mockTextWidth } from '../../utils/tests/mockTextWidth';
import testRender from '../../utils/tests/test-render';
import BodyItem from './BodyItem';
import ListLineText from './ListLineText';

describe('BodyItem, the cell of a list line', () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it('shows in full, on keyboard focus, a text cut by its column', async () => {
    mockTextWidth(500, 100);
    const { user } = testRender(<BodyItem style={{ width: '20%' }}>A long name</BodyItem>);
    await user.tab();
    // The tooltip, open on focus, holds the same text
    expect(screen.getAllByText('A long name')[0]).toHaveFocus();
    expect(await screen.findByRole('tooltip')).toHaveTextContent('A long name');
  });

  it('shows in full a text cut by less than a pixel, which also ends with an ellipsis', async () => {
    mockTextWidth(93, 92.72);
    const { user } = testRender(<BodyItem>e@example.org</BodyItem>);
    await user.tab();
    expect(screen.getAllByText('e@example.org')[0]).toHaveFocus();
    expect(await screen.findByRole('tooltip')).toHaveTextContent('e@example.org');
  });

  it('adds no tab stop to a text that fits', async () => {
    mockTextWidth(92.72, 92.72);
    const { user } = testRender(<BodyItem>Name</BodyItem>);
    await user.tab();
    expect(screen.getByText('Name')).not.toHaveFocus();
  });

  it('draws consecutive texts as a single one, next to the other children', () => {
    testRender(
      <BodyItem>
        {30} days
        <svg data-testid="icon" />
      </BodyItem>,
    );
    const text = screen.getByText('30 days');
    expect(text).toHaveClass('truncate');
    expect(text).not.toContainElement(screen.getByTestId('icon'));
    expect(text.nextElementSibling).toBe(screen.getByTestId('icon'));
  });

  it('draws zero as a value, not as an empty text', () => {
    testRender(<BodyItem>{0}</BodyItem>);
    expect(screen.getByText('0')).toBeInTheDocument();
  });

  it('leaves alone a cell without text', () => {
    testRender(<BodyItem><svg data-testid="icon" /></BodyItem>);
    expect(screen.getByTestId('icon').parentElement?.querySelector('.truncate')).toBeNull();
  });

  it('shows a formatted text in full too', async () => {
    mockTextWidth(500, 100);
    const { user } = testRender(<ListLineText><p>A <code>formatted</code> message</p></ListLineText>);
    await user.tab();
    expect(await screen.findByRole('tooltip')).toHaveTextContent('A formatted message');
  });

  it('keeps a formatted text on the line it measures, so that a cut is seen', () => {
    // The rule of index.css that makes a markdown paragraph cut its own text
    const css = document.createElement('style');
    css.textContent = 'div.markdown p { overflow: hidden; text-overflow: ellipsis; }';
    document.head.appendChild(css);
    const { container } = testRender(
      <ListLineText>
        <MarkdownDisplay content="`admin` creates a group" remarkGfmPlugin={true} commonmark={true} />
      </ListLineText>,
    );
    const markdown = container.querySelector('.truncate .markdown');
    const paragraph = container.querySelector('.truncate .markdown p');
    expect(markdown).toHaveStyle({ display: 'inline', overflow: 'visible', wordBreak: 'normal', overflowWrap: 'normal' });
    expect(paragraph).toHaveStyle({ display: 'inline', overflow: 'visible' });
    css.remove();
  });
});
