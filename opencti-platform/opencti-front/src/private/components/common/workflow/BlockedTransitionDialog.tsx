import React, { FunctionComponent, ReactNode, RefObject, Suspense, useMemo, useRef } from 'react';
import { PreloadedQuery } from 'react-relay';
import { Button, Dialog, DialogBody, DialogContent, DialogDescription, DialogFooter, DialogTitle, Text } from '@filigran/design-system';
import { useFormatter } from '../../../../components/i18n';
import { useEntityEditionOpener } from '../../../../components/entityEditionOpener';
import FilterValues from '../../../../components/filters/FilterValues';
import FilterKeyLabel from '../../../../components/filters/FilterKeyLabel';
import useFilterRepresentatives from '../../../../components/filters/useFilterRepresentatives';
import { filterValuesContentQuery } from '../../../../components/FilterValuesContent';
import type { FilterValuesContentQuery } from '../../../../components/__generated__/FilterValuesContentQuery.graphql';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import { normalizeFilterGroupForBackend } from '../../../../utils/filters/filtersUtils';
import { logger } from '../../../../utils/logging/logger';
import type { Filter, FilterGroup } from '../../../../utils/filters/filtersHelpers-types';
import { parseBlockingConditions } from './blockedTransitionConditions';

// One row per top-level condition, and one row per nested group.
const toRows = (filters: FilterGroup): { id: string; group: FilterGroup }[] => [
  ...(filters.filters ?? []).map((f, i) => ({ id: `filter-${i}`, group: { mode: filters.mode, filters: [f], filterGroups: [] } })),
  ...(filters.filterGroups ?? []).map((g, i) => ({ id: `group-${i}`, group: g })),
];

interface GroupConditionsProps {
  group: FilterGroup;
  entityTypes: string[];
  filterKeysMap: ReturnType<typeof useFilterRepresentatives>['filterKeysMap'];
  filtersRepresentativesMap: ReturnType<typeof useFilterRepresentatives>['filtersRepresentativesMap'];
  modeLabel: (mode: string) => string;
}

// A group's conditions joined by its own mode; a group inside it is shown in
// parentheses, so its own mode is not mistaken for the outer one.
const GroupConditions: FunctionComponent<GroupConditionsProps> = ({ group, ...props }) => {
  const parts = [
    ...(group.filters ?? []).map((filter: Filter, i) => (
      <FilterValues
        key={`filter-${i}`}
        label={<FilterKeyLabel filter={filter} filterKeysMap={props.filterKeysMap} truncateLabel={false} />}
        tooltip
        currentFilter={filter}
        filtersRepresentativesMap={props.filtersRepresentativesMap}
        entityTypes={props.entityTypes}
      />
    )),
    ...(group.filterGroups ?? []).map((inner, i) => (
      <span key={`group-${i}`}>(<GroupConditions group={inner} {...props} />)</span>
    )),
  ];
  return (
    <>
      {parts.map((part, i) => (
        <React.Fragment key={part.key}>
          {i > 0 && ` ${props.modeLabel(group.mode)} `}
          {part}
        </React.Fragment>
      ))}
    </>
  );
};

interface ConditionRowsProps {
  filters: FilterGroup;
  entityType: string;
  queryRef: PreloadedQuery<FilterValuesContentQuery>;
}

const ConditionRows: FunctionComponent<ConditionRowsProps> = ({ filters, entityType, queryRef }) => {
  const { t_i18n } = useFormatter();
  const entityTypes = useMemo(() => [entityType], [entityType]);
  const { filtersRepresentativesMap, filterKeysMap } = useFilterRepresentatives({
    filtersRepresentativesQueryRef: queryRef,
    entityTypes,
  });
  const modeLabel = (mode: string) => t_i18n((mode ?? 'and').toUpperCase());
  return (
    <div style={{ display: 'flex', flexDirection: 'column', gap: 8 }}>
      {toRows(filters).map((row, rowIndex) => (
        <React.Fragment key={row.id}>
          {rowIndex > 0 && (
            <Text as="span" variant="content-compact" className="text-default-secondary">
              {modeLabel(filters.mode)}
            </Text>
          )}
          <div
            data-testid="workflow-blocked-dialog-condition"
            style={{ overflowWrap: 'anywhere', whiteSpace: 'normal' }}
          >
            <GroupConditions
              group={row.group}
              entityTypes={entityTypes}
              filterKeysMap={filterKeysMap}
              filtersRepresentativesMap={filtersRepresentativesMap}
              modeLabel={modeLabel}
            />
          </div>
        </React.Fragment>
      ))}
    </div>
  );
};

const ConditionsLoadError = () => {
  const { t_i18n } = useFormatter();
  return (
    <Text as="span" variant="content-compact" className="text-default-secondary">
      {t_i18n('The conditions could not be loaded.')}
    </Text>
  );
};

// A failed conditions query must not reach the page boundary: Close and Edit stay usable.
// The boundary unmounts with the dialog body, so the next opening tries again.
class ConditionsErrorBoundary extends React.Component<{ children: ReactNode }, { failed: boolean }> {
  constructor(props: { children: ReactNode }) {
    super(props);
    this.state = { failed: false };
  }

  static getDerivedStateFromError() {
    return { failed: true };
  }

  // Logged like the app's ErrorBoundary: a render bug or a rejected filter key
  // must not only show up as the message above. A network failure is not a bug.
  componentDidCatch(error: Error & { res?: unknown; data?: { res?: unknown } }, errorInfo: React.ErrorInfo) {
    if (error?.data?.res ?? error?.res) return;
    logger.error('React component tree crashed', {
      eventName: 'opencti.frontend.component_crashed',
      error,
      data: { component: { stack: errorInfo.componentStack } },
    });
  }

  render() {
    return this.state.failed ? <ConditionsLoadError /> : this.props.children;
  }
}

const BlockingConditions: FunctionComponent<{ filters: FilterGroup; entityType: string }> = ({ filters, entityType }) => {
  const queryRef = useQueryLoading<FilterValuesContentQuery>(filterValuesContentQuery, {
    filters: normalizeFilterGroupForBackend(filters),
    // Conditions such as "assignee is @me" are legitimate here.
    isMeValueForbidden: false,
  });
  if (!queryRef) return null;
  return (
    <ConditionsErrorBoundary>
      <Suspense fallback={<span />}>
        <ConditionRows filters={filters} entityType={entityType} queryRef={queryRef} />
      </Suspense>
    </ConditionsErrorBoundary>
  );
};

const isFocusable = (element: HTMLElement | null | undefined): element is HTMLElement => (
  !!element && element.isConnected && !element.matches(':disabled')
);

// An opener disabled while the status refreshes gets focus back once it is
// enabled again, unless the user has moved focus elsewhere meanwhile.
const focusWhenEnabled = (element: HTMLElement) => {
  const observer = new MutationObserver(() => {
    if (element.matches(':disabled')) return;
    observer.disconnect();
    const focusIsLost = !document.activeElement || document.activeElement === document.body;
    if (element.isConnected && focusIsLost) element.focus();
  });
  observer.observe(element, { attributes: true, attributeFilter: ['disabled'] });
  setTimeout(() => observer.disconnect(), 10000);
};

interface BlockedTransitionDialogProps {
  open: boolean;
  onClose: () => void;
  event: string;
  entityType: string;
  toStatusName: string | undefined;
  blockingConditions: string | null | undefined;
  // The dialog has no Radix trigger (it opens from a menu item or a locked
  // button), so Radix cannot restore focus on close: this element gets it back.
  returnFocusTo?: RefObject<HTMLElement | null>;
  // When the opener is gone on close (e.g. the transition is no longer locked),
  // focus goes to the first enabled control of this area instead of the page body.
  focusFallback?: RefObject<HTMLElement | null>;
  // Only an entity's own transitions offer Edit: the registered opener belongs
  // to the entity page, so a draft-level dialog would open the wrong drawer.
  allowEntityEdition?: boolean;
}

const BlockedTransitionDialog: FunctionComponent<BlockedTransitionDialogProps> = ({
  open,
  onClose,
  event,
  entityType,
  toStatusName,
  blockingConditions,
  returnFocusTo,
  focusFallback,
  allowEntityEdition = false,
}) => {
  const { t_i18n } = useFormatter();
  const registeredOpener = useEntityEditionOpener();
  const openEdition = allowEntityEdition ? registeredOpener : null;
  const filters = useMemo(() => parseBlockingConditions(blockingConditions), [blockingConditions]);
  const entityLabel = t_i18n(`entity_${entityType}`);
  // Radix restores focus after the drawer has taken it: after Edit, focus stays in the drawer.
  const closedForEdition = useRef(false);
  const handleEdit = () => {
    closedForEdition.current = true;
    onClose();
    openEdition?.();
  };
  return (
    <Dialog
      open={open}
      onOpenChange={(isOpen) => {
        if (!isOpen) onClose();
      }}
    >
      <DialogContent
        size="sm"
        data-testid="workflow-blocked-dialog"
        onCloseAutoFocus={(e) => {
          if (closedForEdition.current) {
            closedForEdition.current = false;
            e.preventDefault();
            return;
          }
          const opener = returnFocusTo?.current;
          if (isFocusable(opener)) {
            e.preventDefault();
            opener.focus();
            return;
          }
          if (opener?.isConnected) {
            e.preventDefault();
            focusWhenEnabled(opener);
            return;
          }
          const fallback = focusFallback?.current?.querySelector<HTMLElement>('button:not(:disabled)');
          if (fallback) {
            e.preventDefault();
            fallback.focus();
          }
        }}
      >
        <DialogTitle>{t_i18n('“{event}” is not available yet', { values: { event } })}</DialogTitle>
        <DialogDescription>
          {!filters && t_i18n('This transition depends on conditions that are not met yet.')}
          {filters && toStatusName && t_i18n('Moving to {status} depends on the conditions below.', { values: { status: toStatusName } })}
          {filters && !toStatusName && t_i18n('This transition depends on the conditions below.')}
        </DialogDescription>
        <DialogBody>
          {open && filters && <BlockingConditions filters={filters} entityType={entityType} />}
        </DialogBody>
        <DialogFooter>
          <Button priority="secondary" onClick={onClose} data-testid="workflow-blocked-dialog-close">
            {t_i18n('Close')}
          </Button>
          {openEdition && (
            <Button priority="primary" onClick={handleEdit} data-testid="workflow-blocked-dialog-edit">
              {t_i18n('Edit {entityType}', { values: { entityType: entityLabel } })}
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
};

export default BlockedTransitionDialog;
