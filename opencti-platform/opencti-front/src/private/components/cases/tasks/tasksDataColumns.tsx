import React, { useMemo } from 'react';
import { DataColumns } from '../../../../components/list_lines';
import StixCoreObjectLabels from '../../common/stix_core_objects/StixCoreObjectLabels';
import ItemStatus from '../../../../components/ItemStatus';
import ItemDueDate from '../../../../components/ItemDueDate';
import { EMPTY_VALUE } from '../../../../utils/String';
import { getMainRepresentative } from '../../../../utils/defaultRepresentatives';
import { defaultRender } from '../../../../components/dataGrid/dataTableUtils';
import { TasksLine_node$data } from '@components/cases/__generated__/TasksLine_node.graphql';
import { ShortIdEntity, useIsCaseNumberingEnabled } from '@components/common/short_id/shortIdUtils';
import { ShortIdCell } from '@components/common/short_id/ShortId';

export const tasksDataColumns: DataColumns = {
  name: {
    label: 'Name',
    width: '35%',
    isSortable: true,
    render: (task: TasksLine_node$data) => {
      return defaultRender(getMainRepresentative(task));
    },
  },
  due_date: {
    label: 'Due Date',
    width: '19%',
    isSortable: true,
    render: (task: TasksLine_node$data) => (
      <ItemDueDate due_date={task.due_date} variant="inList" />
    ),
  },
  objectAssignee: {
    label: 'Assignees',
    width: '17%',
    isSortable: true,

    render: (task: TasksLine_node$data) => ((task.objectAssignee ?? []).length > 0
      ? (task.objectAssignee ?? []).map((node) => node.name).join(', ')
      : EMPTY_VALUE),
  },
  objectLabel: {
    label: 'Labels',
    width: '17%',
    isSortable: false,
    render: (task: TasksLine_node$data) => (
      <StixCoreObjectLabels variant="inList" labels={task.objectLabel} />
    ),
  },
  x_opencti_workflow_id: {
    label: 'Status',
    width: '12%',
    isSortable: true,
    render: (task: TasksLine_node$data) => (
      <ItemStatus
        status={task.status}
        disabled={!task.workflowEnabled}
      />
    ),
  },
};

// Short ID column, first in the list. Not sortable: the short ID is a keyword, so IR-10 would sort before IR-9.
const shortIdColumn: DataColumns = {
  x_opencti_short_id: {
    label: 'Short ID',
    width: '17%',
    isSortable: false,
    render: (task: ShortIdEntity) => <ShortIdCell entity={task} />,
  },
};

export const useTasksDataColumns = (): DataColumns => {
  const isShortIdEnabled = useIsCaseNumberingEnabled();
  return useMemo(() => {
    if (!isShortIdEnabled) {
      return tasksDataColumns;
    }
    return {
      ...shortIdColumn,
      ...tasksDataColumns,
      name: { ...tasksDataColumns.name, width: '25%' },
      objectAssignee: { ...tasksDataColumns.objectAssignee, width: '14%' },
      objectLabel: { ...tasksDataColumns.objectLabel, width: '13%' },
    };
  }, [isShortIdEnabled]);
};
