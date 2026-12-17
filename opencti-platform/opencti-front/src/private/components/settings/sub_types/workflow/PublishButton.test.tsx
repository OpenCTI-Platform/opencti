import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { createTheme, ThemeOptions, ThemeProvider } from '@mui/material/styles';
import PublishButton from './PublishButton';
import ThemeDark from '../../../../../components/ThemeDark';
import { OVERLAY_POPUP_Z_INDEX } from '../../../../../components/graph/utils/useGraphFullscreen';

// Mock useFormatter
vi.mock('../../../../../components/i18n', () => ({
  default: () => {},
  useFormatter: () => ({
    t_i18n: (key: string) => key,
  }),
}));

// Create a test theme with all required properties
const testTheme = createTheme(ThemeDark() as ThemeOptions);

// Helper to render with theme
const renderWithTheme = (component: React.ReactElement) => {
  return render(
    <ThemeProvider theme={testTheme}>
      {component}
    </ThemeProvider>,
  );
};

describe('PublishButton', () => {
  const mockOnPublish = vi.fn();
  const mockOnReset = vi.fn();
  const mockOnRestore = vi.fn();

  beforeEach(() => {
    vi.clearAllMocks();
  });

  describe('Null validation status', () => {
    it('should return null when validationStatus is null', () => {
      const { container } = renderWithTheme(
        <PublishButton
          validationStatus={null}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
        />,
      );
      expect(container.firstChild).toBeNull();
    });
  });

  describe('Published state (green)', () => {
    it('should render published button when published and no errors', () => {
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: false, validationErrors: [] }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
        />,
      );

      const button = screen.getByRole('button', { name: /Published/i });
      expect(button).toBeInTheDocument();
      expect(button).toBeDisabled();
    });
  });

  describe('Unpublished with errors (red)', () => {
    const validationErrors = [
      {
        type: 'duplicate_state',
        message: 'State "open" is duplicated',
        path: [{ id: 'state-1', entity_type: 'Status' }],
      },
      {
        type: 'missing_transition',
        message: 'No transitions defined for state "closed"',
        path: null,
      },
    ];

    it('should render enabled button when not published and has errors', () => {
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: true, validationErrors }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
        />,
      );

      const button = screen.getByRole('button', { name: /Publish/i });
      expect(button).toBeInTheDocument();
      expect(button).not.toBeDisabled();
    });

    it('should call onPublish when button is clicked (to trigger toast)', async () => {
      const user = userEvent.setup();
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: true, validationErrors }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
        />,
      );

      await user.click(screen.getByRole('button', { name: /Publish/i }));
      expect(mockOnPublish).toHaveBeenCalledTimes(1);
    });
  });

  describe('Request access errors', () => {
    const requestAccessErrors = [
      { type: 'REQUEST_ACCESS_OUTCOME_COUNT', message: 'Request access workflow must have exactly one Approved state, but found 0', path: null },
      { type: 'MISSING_REQUEST_ACCESS_SHARE_ACTION', message: "Approved state 'approved' must have a shareRequestedEntities action on enter", path: null },
    ];

    it('PublishButton lists REQUEST_ACCESS_* errors with their messages', async () => {
      const user = userEvent.setup();
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: true, validationErrors: requestAccessErrors }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
        />,
      );

      await user.hover(screen.getByRole('button', { name: /Publish/i }));

      const list = await screen.findByTestId('workflow-publish-errors');
      expect(list).toHaveTextContent('Request access workflow must have exactly one Approved state, but found 0');
      expect(list).toHaveTextContent("Approved state 'approved' must have a shareRequestedEntities action on enter");
    });

    it('lists no errors when the workflow is valid', async () => {
      const user = userEvent.setup();
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: true, validationErrors: [] }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
        />,
      );

      await user.hover(screen.getByRole('button', { name: /Publish/i }));
      await screen.findByText('Click to publish this workflow version');
      expect(screen.queryByTestId('workflow-publish-errors')).toBeNull();
    });
  });

  describe('Unpublished without errors (orange)', () => {
    it('should render enabled button when not published and no errors', () => {
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: true, validationErrors: [] }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
        />,
      );

      const button = screen.getByRole('button', { name: /Publish/i });
      expect(button).toBeInTheDocument();
      expect(button).not.toBeDisabled();
    });

    it('should call onPublish when button is clicked', async () => {
      const user = userEvent.setup();
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: true, validationErrors: [] }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
        />,
      );

      const button = screen.getByRole('button', { name: /Publish/i });
      await user.click(button);

      expect(mockOnPublish).toHaveBeenCalledTimes(1);
    });
  });

  describe('Reset flow', () => {
    it('should open reset confirmation and call onReset when confirmed', async () => {
      const user = userEvent.setup();
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: true, validationErrors: [] }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
        />,
      );

      await user.click(screen.getByRole('button', { name: /More workflow options/i }));
      await user.click(screen.getByRole('menuitem', { name: /Reset workflow/i }));
      await user.click(screen.getByRole('button', { name: /^Reset$/i }));

      expect(mockOnReset).toHaveBeenCalledTimes(1);
    });
  });

  describe('Restore flow', () => {
    it('should open restore confirmation when "Restore published version" menu item is clicked', async () => {
      const user = userEvent.setup();
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: true, validationErrors: [] }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
        />,
      );

      await user.click(screen.getByRole('button', { name: /More workflow options/i }));
      await user.click(screen.getByRole('menuitem', { name: /Restore published version/i }));

      expect(screen.getByRole('button', { name: /^Restore$/i })).toBeInTheDocument();
    });

    it('should call onRestore when restore is confirmed', async () => {
      const user = userEvent.setup();
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: true, validationErrors: [] }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
        />,
      );

      await user.click(screen.getByRole('button', { name: /More workflow options/i }));
      await user.click(screen.getByRole('menuitem', { name: /Restore published version/i }));
      await user.click(screen.getByRole('button', { name: /^Restore$/i }));

      expect(mockOnRestore).toHaveBeenCalledTimes(1);
    });

    it('should not call onRestore when restore is cancelled', async () => {
      const user = userEvent.setup();
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: true, validationErrors: [] }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
        />,
      );

      await user.click(screen.getByRole('button', { name: /More workflow options/i }));
      await user.click(screen.getByRole('menuitem', { name: /Restore published version/i }));
      await user.click(screen.getByRole('button', { name: /Cancel/i }));

      expect(mockOnRestore).not.toHaveBeenCalled();
    });

    it('should disable "Restore published version" menu item when already published', async () => {
      const user = userEvent.setup();
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: false, validationErrors: [] }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
        />,
      );

      await user.click(screen.getByRole('button', { name: /More workflow options/i }));
      const restoreItem = screen.getByRole('menuitem', { name: /Restore published version/i });
      expect(restoreItem).toHaveAttribute('aria-disabled', 'true');
    });

    it('should disable "Restore published version" menu item when workflow has never been published', async () => {
      const user = userEvent.setup();
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: true, validationErrors: [] }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={false}
        />,
      );

      await user.click(screen.getByRole('button', { name: /More workflow options/i }));
      const restoreItem = screen.getByRole('menuitem', { name: /Restore published version/i });
      expect(restoreItem).toHaveAttribute('aria-disabled', 'true');
    });
  });

  describe('Layering', () => {
    const openDropdown = async (popupZIndex?: number) => {
      const user = userEvent.setup();
      renderWithTheme(
        <PublishButton
          validationStatus={{ hasUnpublishedChanges: true, validationErrors: [] }}
          onPublish={mockOnPublish}
          onReset={mockOnReset}
          onRestore={mockOnRestore}
          hasPublishedVersion={true}
          popupZIndex={popupZIndex}
        />,
      );
      await user.click(screen.getByRole('button', { name: /More workflow options/i }));
      return screen.getByRole('menuitem', { name: /Reset workflow/i }).closest('[data-popper-placement]') as HTMLElement;
    };

    it('raises the publish dropdown above the full-screen overlay', async () => {
      const popper = await openDropdown(OVERLAY_POPUP_Z_INDEX);
      expect(getComputedStyle(popper).zIndex).toBe(String(OVERLAY_POPUP_Z_INDEX));
    });

    it('closes the dropdown on Escape and marks the key handled, so full screen stays open', async () => {
      const onKeyDown = vi.fn();
      document.addEventListener('keydown', onKeyDown);
      const user = userEvent.setup();
      await openDropdown(OVERLAY_POPUP_Z_INDEX);
      // Focus outside the menu list: Escape must still close the menu first
      (document.activeElement as HTMLElement | null)?.blur();
      await user.keyboard('{Escape}');
      document.removeEventListener('keydown', onKeyDown);
      expect(screen.queryByRole('menuitem', { name: /Reset workflow/i })).not.toBeInTheDocument();
      expect(onKeyDown.mock.calls[0][0].defaultPrevented).toBe(true);
    });

    it('keeps the publish dropdown at its normal layer outside full screen', async () => {
      const popper = await openDropdown();
      expect(getComputedStyle(popper).zIndex).toBe('1');
    });
  });
});
