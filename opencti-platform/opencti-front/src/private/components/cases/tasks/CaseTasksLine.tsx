import ListItem from '@mui/material/ListItem';
import ListItemIcon from '@mui/material/ListItemIcon';
import ListItemText from '@mui/material/ListItemText';
import { styled } from '@mui/material/styles';
import React, { FunctionComponent, useState } from 'react';
import { graphql, useFragment } from 'react-relay';
import Skeleton from '@mui/material/Skeleton';
import IconButton from '@common/button/IconButton';
import MoreVert from '@mui/icons-material/MoreVert';
import Drawer from '@components/common/drawer/Drawer';
import CaseTaskOverview from '@components/cases/tasks/CaseTaskOverview';
import { NorthEastOutlined } from '@mui/icons-material';
import { Link } from 'react-router';
import { ListItemButton } from '@mui/material';
import ItemIcon from '../../../../components/ItemIcon';
import { useTasksDataColumns } from './tasksDataColumns';
import { useFormatter } from '../../../../components/i18n';
import { CaseTasksLine_data$key } from './__generated__/CaseTasksLine_data.graphql';
import TaskPopover from './TaskPopover';
import { CaseTasksLinesQuery$variables } from './__generated__/CaseTasksLinesQuery.graphql';
import { bodyItemStyle } from '../../../../components/list_lines/listLineStyles';

const BodyItem = styled('div')(bodyItemStyle);

const CaseTaskFragment = graphql`
  fragment CaseTasksLine_data on Task {
    id
    standard_id
    entity_type
    name
    x_opencti_short_id
    draftVersion {
      draft_id
      draft_operation
    }
    due_date
    description
    workflowEnabled
    objectMarking {
      definition
      definition_type
      id
    }
    objectLabel {
      id
      value
      color
    }
    objectAssignee {
      entity_type
      id
      name
    }
    status {
      template {
        name
        color
      }
    }
    ...CaseTaskOverview_task
  }
`;

interface CaseTasksLineProps {
  node: CaseTasksLine_data$key;
  entityId?: string;
  paginationOptions: CaseTasksLinesQuery$variables;
  enableReferences: boolean;
}

export const CaseTasksLine: FunctionComponent<CaseTasksLineProps> = ({
  node,
  entityId,
  paginationOptions,
  enableReferences,
}) => {
  const { fld, t_i18n } = useFormatter();
  const task = useFragment(CaseTaskFragment, node);
  const tasksDataColumns = useTasksDataColumns();
  const [open, setOpen] = useState(false);
  return (
    <>
      <ListItem
        divider={true}
        disablePadding
        secondaryAction={(
          <TaskPopover
            id={task.id}
            objectId={entityId}
            paginationOptions={paginationOptions}
            variant="inLine"
          />
        )}
      >
        <ListItemButton
          sx={{ paddingLeft: '15px', height: 50 }}
          onClick={() => setOpen(true)}
        >
          <ListItemIcon sx={{ color: 'primary.main', minWidth: 52 }}>
            <ItemIcon type="Task" />
          </ListItemIcon>
          <ListItemText
            primary={(
              <>
                {Object.values(tasksDataColumns).map((value) => (
                  <BodyItem
                    key={value.label}
                    style={{ width: value.width }}
                  >
                    {value.render?.(task, { fld })}
                  </BodyItem>
                ))}
              </>
            )}
          />
        </ListItemButton>
      </ListItem>
      <Drawer
        open={open}
        title={task.name}
        onClose={() => setOpen(false)}
        header={(
          <IconButton
            aria-label={t_i18n('Go to')}
            size="small"
            component={Link}
            to={`/dashboard/cases/tasks/${task.id}`}
            style={{ position: 'absolute', right: 10 }}
          >
            <NorthEastOutlined />
          </IconButton>
        )}
      >
        <CaseTaskOverview tasksData={task} enableReferences={enableReferences} />
      </Drawer>
    </>
  );
};

export const CaseTasksLineDummy = () => {
  const { t_i18n } = useFormatter();
  const tasksDataColumns = useTasksDataColumns();
  return (
    <ListItem
      sx={{ paddingLeft: '15px', height: 50 }}
      divider={true}
      secondaryAction={(
        <IconButton
          aria-label={t_i18n('Open menu')}
          disabled={true}
          style={{ marginTop: 3 }}
        >
          <MoreVert />
        </IconButton>
      )}
    >
      <ListItemIcon sx={{ color: 'primary.main', minWidth: 52 }}>
        <Skeleton animation="wave" variant="circular" width={30} height={30} />
      </ListItemIcon>
      <ListItemText
        primary={(
          <div>
            {Object.values(tasksDataColumns).map((value) => (
              <BodyItem
                key={value.label}
                style={{ width: value.width }}
              >
                <Skeleton
                  animation="wave"
                  variant="rectangular"
                  width="90%"
                  height="100%"
                />
              </BodyItem>
            ))}
          </div>
        )}
      />
    </ListItem>
  );
};
