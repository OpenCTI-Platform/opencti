import React, { ComponentProps } from 'react';
import Drawer from '@mui/material/Drawer';
import DataTableToolBar from './DataTableToolBar';
import useAuth from '../../../utils/hooks/useAuth';
import { OPEN_BAR_WIDTH, SMALL_BAR_WIDTH } from '@components/nav/navBarConstants';
import useDraftContext, { DRAFT_TOOLBAR_HEIGHT } from '../../../utils/hooks/useDraftContext';
import { useTheme } from '@mui/material/styles';
import type { Theme } from '../../../components/Theme';

const bottomNavSx = {
  padding: 0,
  zIndex: 1,
  display: 'flex',
  height: 50,
  overflow: 'hidden',
};

const bottomNavWithLargePaddingSx = {
  zIndex: 1100,
  padding: '0 250px 0 0',
  display: 'flex',
  height: 50,
  overflow: 'hidden',
};

const bottomNavWithMediumPaddingSx = {
  zIndex: 1100,
  padding: '0 200px 0 0',
  display: 'flex',
  height: 50,
  overflow: 'hidden',
};

export const maxNumberOfObservablesToCopy = 1000;

type ToolBarProps = Pick<ComponentProps<typeof DataTableToolBar>,
  | 'numberOfSelectedElements'
  | 'handleClearSelectedElements'
  | 'selectedElements'
  | 'deSelectedElements'
  | 'selectAll'
  | 'filters'
  | 'container'
  | 'variant'
  | 'deleteDisable'
  | 'mergeDisable'
  | 'trashOperationsEnabled'
  | 'warning'
  | 'warningMessage'
  | 'type'
  | 'noAuthor'
  | 'noWarning'
  | 'noMarking'
  | 'handleCopy'
  | 'search'
  | 'taskScope'
  | 'knowledgeEntityId'
>;

const ToolBar = ({
  numberOfSelectedElements,
  handleClearSelectedElements,
  selectedElements,
  deSelectedElements,
  selectAll,
  filters,
  container,
  variant,
  deleteDisable,
  mergeDisable,
  trashOperationsEnabled,
  warning,
  warningMessage,
  type,
  noAuthor,
  noWarning,
  noMarking,
  handleCopy,
  search,
  taskScope,
  knowledgeEntityId,
}: ToolBarProps) => {
  const theme = useTheme<Theme>();
  const { bannerSettings } = useAuth();
  const draftContext = useDraftContext();
  const navOpen = localStorage.getItem('navOpen') === 'true';
  const isOpen = numberOfSelectedElements > 0;
  const posBottom = draftContext ? DRAFT_TOOLBAR_HEIGHT : 0;

  let paperSx;
  switch (variant) {
    case 'large':
      paperSx = bottomNavWithLargePaddingSx;
      break;
    case 'medium':
      paperSx = bottomNavWithMediumPaddingSx;
      break;
    default:
      paperSx = bottomNavSx;
  }

  return (
    <Drawer
      anchor="bottom"
      variant="persistent"
      open={isOpen}
      slotProps={{
        paper: {
          variant: 'elevation',
          elevation: 1,
          sx: paperSx,
          style: {
            marginLeft: navOpen ? OPEN_BAR_WIDTH : SMALL_BAR_WIDTH,
            bottom: (bannerSettings?.bannerHeightNumber ?? 0) + posBottom,
            zIndex: theme.zIndex.appBar - 2,
          },
        },
      }}
    >
      <DataTableToolBar
        search={search}
        numberOfSelectedElements={numberOfSelectedElements}
        handleClearSelectedElements={handleClearSelectedElements}
        selectedElements={selectedElements}
        deSelectedElements={deSelectedElements}
        selectAll={selectAll}
        filters={filters}
        container={container}
        variant={variant}
        deleteDisable={deleteDisable}
        warning={warning}
        warningMessage={warningMessage}
        type={type}
        noAuthor={noAuthor}
        noWarning={noWarning}
        noMarking={noMarking}
        mergeDisable={mergeDisable}
        trashOperationsEnabled={trashOperationsEnabled}
        handleCopy={handleCopy}
        taskScope={taskScope}
        knowledgeEntityId={knowledgeEntityId}
      />
    </Drawer>
  );
};

export default ToolBar;
