import React from 'react';
import { screen, waitFor, within } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import testRender from '../../../../utils/tests/test-render';
import StixDomainObjectHeader from './StixDomainObjectHeader';

const mocks = vi.hoisted(() => ({
  commitMutation: vi.fn(),
  fileExportProps: vi.fn(),
  enforceReferences: false,
  granted: true,
  overflow: false,
  crossTypeMerge: false,
}));

vi.mock('../../../../utils/hooks/useHelper', () => ({
  default: () => ({ isFeatureEnable: (id: string) => id === 'CROSS_TYPE_MERGE' && mocks.crossTypeMerge }),
}));

vi.mock('./change_type/StixDomainObjectChangeTypeDrawer', () => ({
  default: ({ open }: { open: boolean }) => (open ? <div data-testid="change-type-drawer" /> : null),
}));

// jsdom measures no width: when asked, report every alias as overflowing, which shows the "+N" counter opening the dialog.
vi.mock('../../../../components/common/tag/useTagsOverflowDetection', async (importOriginal) => {
  const original = await importOriginal<typeof import('../../../../components/common/tag/useTagsOverflowDetection')>();
  return {
    ...original,
    useTagsOverflowDetection: (args: Parameters<typeof original.useTagsOverflowDetection>[0]) => {
      const detection = original.useTagsOverflowDetection(args);
      return mocks.overflow ? { ...detection, visibleCount: 0, overflowCount: args.totalCount } : detection;
    },
  };
});

vi.mock('react-relay', async (importOriginal) => ({
  ...(await importOriginal<typeof import('react-relay')>()),
  graphql: (query: TemplateStringsArray) => query,
  useLazyLoadQuery: () => ({}),
}));

vi.mock('../../../../relay/environment', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../relay/environment')>()),
  commitMutation: mocks.commitMutation,
}));

vi.mock('../../../../utils/hooks/useEntitySettings', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../utils/hooks/useEntitySettings')>()),
  useIsEnforceReference: () => mocks.enforceReferences,
}));

vi.mock('../../../../utils/hooks/useGranted', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../../../../utils/hooks/useGranted')>()),
  default: () => mocks.granted,
}));

vi.mock('../../../../utils/Security', async (importOriginal) => {
  const Passthrough = ({ children }: { children: React.ReactNode }) => <>{children}</>;
  return {
    ...(await importOriginal<typeof import('../../../../utils/Security')>()),
    default: Passthrough,
    CollaborativeSecurity: Passthrough,
  };
});

// Unrelated header parts with their own queries.
vi.mock('../stix_core_objects/StixCoreObjectSharingList', () => ({ default: () => null }));
vi.mock('../stix_core_objects/StixCoreObjectQuickSubscription', () => ({ default: () => null }));
vi.mock('../stix_core_objects/StixCoreObjectFileExport', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../stix_core_objects/StixCoreObjectFileExport')>()),
  default: (props: Record<string, unknown>) => {
    mocks.fileExportProps(props);
    return null;
  },
}));
vi.mock('../stix_core_objects/StixCoreObjectFileExportButton', () => ({ default: () => null }));
vi.mock('../stix_core_objects/StixCoreObjectEnrichment', () => ({ default: () => null }));
vi.mock('../stix_core_objects/StixCoreObjectEnrollPlaybook', () => ({ default: () => null }));
vi.mock('../stix_core_objects/StixCoreObjectSharing', () => ({ default: () => null }));
vi.mock('../stix_core_objects/StixCoreObjectContainer', () => ({ default: () => null }));
vi.mock('../form/FormAuthorizedMembersDialog', () => ({ default: () => null }));
vi.mock('../form/CommitMessage', () => ({
  default: ({ open }: { open: boolean }) => (open ? <div data-testid="commit-message" /> : null),
}));

const stixDomainObject = {
  id: 'intrusion-set-1',
  entity_type: 'Intrusion-Set',
  name: 'APT 1',
  aliases: ['Comment Crew'],
  currentUserAccessRight: 'admin',
};

const renderHeader = () => testRender(
  <StixDomainObjectHeader stixDomainObject={stixDomainObject} entityType="Intrusion-Set" DeleteComponent={() => null} />,
);

const openAliasesDialog = async (user: ReturnType<typeof testRender>['user']) => {
  await user.click(screen.getByRole('button', { name: 'Alias' }));
  return screen.findByRole('dialog', { name: 'Entity aliases' });
};

describe('StixDomainObjectHeader aliases dialog', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.enforceReferences = false;
    mocks.granted = true;
    mocks.overflow = false;
  });

  it('hides the add alias button and the delete cross of the tags without Create / Update knowledge', () => {
    mocks.granted = false;
    renderHeader();
    expect(screen.getAllByText('Comment Crew').length).toBeGreaterThan(0);
    expect(screen.queryByRole('button', { name: 'Alias' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /remove/i })).not.toBeInTheDocument();
  });

  it('shows the delete cross of the tags with Create / Update knowledge', () => {
    renderHeader();
    expect(screen.getByRole('button', { name: /remove/i })).toBeInTheDocument();
  });

  it('lists the aliases without the add field nor delete buttons in the dialog opened from the counter, without Create / Update knowledge', async () => {
    mocks.granted = false;
    mocks.overflow = true;
    const { user } = renderHeader();
    // The counter is named after the aliases it hides.
    await user.click(screen.getByRole('button', { name: 'Comment Crew' }));
    const dialog = await screen.findByRole('dialog', { name: 'Entity aliases' });

    expect(within(dialog).getByText('Comment Crew')).toBeInTheDocument();
    expect(within(dialog).queryByLabelText('New alias')).not.toBeInTheDocument();
    expect(within(dialog).queryByRole('button', { name: 'delete' })).not.toBeInTheDocument();
  });

  it('focuses the new alias field once the dialog has opened', async () => {
    const { user } = renderHeader();
    const dialog = await openAliasesDialog(user);
    await waitFor(() => expect(within(dialog).getByLabelText('New alias')).toHaveFocus());
  });

  it('adds the typed alias with the Add button', async () => {
    const { user } = renderHeader();
    const dialog = await openAliasesDialog(user);

    await user.type(within(dialog).getByLabelText('New alias'), 'APT-1 bis');
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));

    await waitFor(() => expect(mocks.commitMutation).toHaveBeenCalledOnce());
    expect(mocks.commitMutation.mock.calls[0][0].variables.input).toEqual({ key: 'aliases', value: ['Comment Crew', 'APT-1 bis'] });
  });

  it('adds the typed alias with Enter, once', async () => {
    const { user } = renderHeader();
    const dialog = await openAliasesDialog(user);

    await user.type(within(dialog).getByLabelText('New alias'), 'APT-1 bis{Enter}');

    await waitFor(() => expect(mocks.commitMutation).toHaveBeenCalledOnce());
  });

  it('adds nothing when the field is empty', async () => {
    const { user } = renderHeader();
    const dialog = await openAliasesDialog(user);

    await user.click(within(dialog).getByRole('button', { name: 'Add' }));

    expect(mocks.commitMutation).not.toHaveBeenCalled();
  });

  it('asks for references before adding when they are enforced', async () => {
    mocks.enforceReferences = true;
    const { user } = renderHeader();
    const dialog = await openAliasesDialog(user);

    await user.type(within(dialog).getByLabelText('New alias'), 'APT-1 bis');
    await user.click(within(dialog).getByRole('button', { name: 'Add' }));

    // Exactly one: an unused hidden create form used to open a second one.
    await waitFor(() => expect(screen.getAllByTestId('commit-message')).toHaveLength(1));
    expect(mocks.commitMutation).not.toHaveBeenCalled();
  });
});

describe('RFC-OCTI-0013/TST-005 StixDomainObjectHeader change type', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.granted = true;
    mocks.crossTypeMerge = true;
  });

  const renderWithChangeType = (enableChangeType: boolean) => testRender(
    <StixDomainObjectHeader stixDomainObject={stixDomainObject} entityType="Intrusion-Set" DeleteComponent={() => null} enableChangeType={enableChangeType} />,
  );

  it('opens the Change type drawer from the menu when the feature is enabled', async () => {
    const { user } = renderWithChangeType(true);

    await user.click(screen.getByRole('button', { name: 'Popover of actions' }));
    await user.click(await screen.findByRole('menuitem', { name: 'Change type' }));

    expect(await screen.findByTestId('change-type-drawer')).toBeInTheDocument();
  });

  it('hides Change type behind its feature flag', async () => {
    mocks.crossTypeMerge = false;
    const { user } = renderWithChangeType(true);

    await user.click(screen.getByRole('button', { name: 'Popover of actions' }));

    expect(screen.queryByRole('menuitem', { name: 'Change type' })).not.toBeInTheDocument();
  });

  it('hides Change type on the types the page does not enable it for', async () => {
    const { user } = renderWithChangeType(false);

    await user.click(screen.getByRole('button', { name: 'Popover of actions' }));

    expect(screen.queryByRole('menuitem', { name: 'Change type' })).not.toBeInTheDocument();
  });

  it('hides Change type without the merge permission', () => {
    mocks.granted = false;
    renderWithChangeType(true);

    expect(screen.queryByRole('menuitem', { name: 'Change type' })).not.toBeInTheDocument();
  });
});

describe('StixDomainObjectHeader file export', () => {
  beforeEach(() => {
    vi.clearAllMocks();
    mocks.granted = true;
  });

  it('passes the entity title as scoName to StixCoreObjectFileExport', () => {
    renderHeader();

    expect(mocks.fileExportProps).toHaveBeenCalledWith(expect.objectContaining({
      scoId: 'intrusion-set-1',
      scoName: 'APT 1',
      scoEntityType: 'Intrusion-Set',
    }));
  });

  it('passes representative.main as scoName when name is absent', () => {
    testRender(
      <StixDomainObjectHeader
        stixDomainObject={{
          id: 'vuln-1',
          entity_type: 'Vulnerability',
          representative: { main: 'CVE-2026-0001' },
          currentUserAccessRight: 'admin',
        }}
        entityType="Vulnerability"
        DeleteComponent={() => null}
      />,
    );

    expect(mocks.fileExportProps).toHaveBeenCalledWith(expect.objectContaining({
      scoId: 'vuln-1',
      scoName: 'CVE-2026-0001',
      scoEntityType: 'Vulnerability',
    }));
  });
});
