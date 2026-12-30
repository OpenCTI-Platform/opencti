import Button from '@common/button/Button';
import Dialog from '@common/dialog/Dialog';
import Drawer from '@components/common/drawer/Drawer';
import { AddOutlined, ContentPasteGoOutlined } from '@mui/icons-material';
import { Form, Formik } from 'formik';
import { FunctionComponent, useEffect, useState } from 'react';
import { graphql, PreloadedQuery } from 'react-relay';
import IconButton from '../../../../components/common/button/IconButton';
import Card from '../../../../components/common/card/Card';
import WidgetNoData from '../../../../components/dashboard/WidgetNoData';
import FormButtonContainer from '../../../../components/common/form/FormButtonContainer';
import { useFormatter } from '../../../../components/i18n';
import ListLines from '../../../../components/list_lines/ListLines';
import { handleErrorInForm } from '../../../../relay/environment';
import { FieldOption } from '../../../../utils/field';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import usePreloadedPaginationFragment from '../../../../utils/hooks/usePreloadedPaginationFragment';
import CaseTemplateField from '../../common/form/CaseTemplateField';
import { caseSetTemplateQuery, generateConnectionId } from '../CaseUtils';
import { CaseTasksLines_data$key } from './__generated__/CaseTasksLines_data.graphql';
import { CaseTasksLinesQuery, CaseTasksLinesQuery$variables } from './__generated__/CaseTasksLinesQuery.graphql';
import CaseTaskCreation from './CaseTaskCreation';
import { CaseTasksLine } from './CaseTasksLine';
import { tasksDataColumns } from './tasksDataColumns';

const TASKS_PAGE_SIZE = 100;

export const caseTasksLinesQuery = graphql`
  query CaseTasksLinesQuery(
    $count: Int
    $filters: FilterGroup
    $cursor: ID
    $orderBy: TasksOrdering
    $orderMode: OrderingMode
  ) {
    ...CaseTasksLines_data
    @arguments(
      count: $count
      filters: $filters
      cursor: $cursor
      orderBy: $orderBy
      orderMode: $orderMode
    )
  }
`;

const caseTasksLinesFragment = graphql`
  fragment CaseTasksLines_data on Query
  @argumentDefinitions(
    count: { type: "Int", defaultValue: 25 }
    filters: { type: "FilterGroup" }
    cursor: { type: "ID" }
    orderBy: { type: "TasksOrdering" }
    orderMode: { type: "OrderingMode", defaultValue: desc }
  )
  @refetchable(queryName: "TasksRefetch") {
    tasks(
      first: $count
      filters: $filters
      after: $cursor
      orderBy: $orderBy
      orderMode: $orderMode
    ) @connection(key: "Pagination_tasks") {
      edges {
        node {
          id
          ...CaseTasksLine_data
        }
      }
    }
  }
`;

interface CaseTasksLinesProps {
  caseId: string;
  queryRef: PreloadedQuery<CaseTasksLinesQuery>;
  paginationOptions: CaseTasksLinesQuery$variables;
  defaultMarkings?: FieldOption[];
  sortBy: string | undefined;
  orderAsc: boolean | undefined;
  handleSort?: (field: string, order: boolean) => void;
  enableReferences: boolean;
}

const CaseTasksLines: FunctionComponent<CaseTasksLinesProps> = ({
  caseId,
  queryRef,
  paginationOptions,
  defaultMarkings,
  sortBy,
  orderAsc,
  handleSort,
  enableReferences,
}) => {
  const { t_i18n } = useFormatter();
  const [open, setOpen] = useState(false);
  const [openCaseTemplate, setOpenCaseTemplate] = useState(false);
  const handleOpen = () => setOpen(true);
  const handleClose = () => setOpen(false);
  const [commit] = useApiMutation(caseSetTemplateQuery);
  const { data, hasMore, isLoading, loadMore } = usePreloadedPaginationFragment<CaseTasksLinesQuery,
    CaseTasksLines_data$key>({
    queryRef,
    linesQuery: caseTasksLinesQuery,
    linesFragment: caseTasksLinesFragment,
  });
  const { count: _, ...tasksFilters } = paginationOptions;
  const [hasLoadingFailed, setHasLoadingFailed] = useState(false);
  const loadNextPage = () => {
    setHasLoadingFailed(false);
    loadMore(TASKS_PAGE_SIZE, {
      onComplete: (error: Error | null) => setHasLoadingFailed(!!error),
    });
  };
  // The card has no scrollbar of its own, so every page is loaded. Depending on
  // data only means a failed page waits for the user to retry.
  useEffect(() => {
    if (hasMore() && !isLoading) {
      loadNextPage();
    }
  }, [data]);
  return (
    <div style={{ height: '100%' }}>
      <Dialog
        open={openCaseTemplate}
        onClose={() => setOpenCaseTemplate(false)}
        title={t_i18n('Apply case templates')}
      >
        <Formik
          initialValues={{ caseTemplates: [] }}
          onSubmit={(values, { setSubmitting, setErrors }) => {
            commit({
              variables: {
                id: caseId,
                caseTemplatesId: values.caseTemplates.map(
                  ({ value }) => value,
                ),
                connections: [
                  generateConnectionId({
                    key: 'Pagination_tasks',
                    params: tasksFilters,
                  }),
                ],
              },
              onCompleted: () => {
                setSubmitting(false);
                setOpenCaseTemplate(false);
              },
              onError: (error: Error) => {
                handleErrorInForm(error, setErrors);
                setSubmitting(false);
              },
            });
          }}
        >
          {({ setFieldValue, submitForm, handleReset, isSubmitting }) => (
            <Form style={{ minWidth: 400 }}>
              <CaseTemplateField
                onChange={setFieldValue}
                label="Case templates"
              />
              <FormButtonContainer>
                <Button
                  variant="secondary"
                  onClick={() => {
                    handleReset();
                    setOpenCaseTemplate(false);
                  }}
                  disabled={isSubmitting}
                >
                  {t_i18n('Cancel')}
                </Button>
                <Button
                  onClick={submitForm}
                  disabled={isSubmitting}
                >
                  {t_i18n('Apply')}
                </Button>
              </FormButtonContainer>
            </Form>
          )}
        </Formik>
      </Dialog>
      <Drawer
        open={open}
        title={t_i18n('Create a task')}
        onClose={handleClose}
      >
        <CaseTaskCreation
          caseId={caseId}
          onClose={handleClose}
          paginationOptions={paginationOptions}
          defaultMarkings={defaultMarkings}
        />
      </Drawer>
      <Card
        title={t_i18n('Tasks')}
        action={(
          <>
            <IconButton tooltip={t_i18n('Add a task to this container')} onClick={handleOpen}>
              <AddOutlined fontSize="small" />
            </IconButton>
            <IconButton tooltip={t_i18n('Apply a new case template')} onClick={() => setOpenCaseTemplate(true)}>
              <ContentPasteGoOutlined fontSize="small" />
            </IconButton>
          </>
        )}
      >
        {(data?.tasks?.edges ?? []).length === 0 ? <WidgetNoData /> : (
          <ListLines
            sortBy={sortBy}
            orderAsc={orderAsc}
            handleSort={handleSort}
            dataColumns={tasksDataColumns}
            inline={true}
            secondaryAction={true}
            iconExtension
          >
            {(data?.tasks?.edges ?? []).map(({ node }) => (
              <CaseTasksLine
                key={node.id}
                node={node}
                entityId={caseId}
                paginationOptions={tasksFilters}
                enableReferences={enableReferences}
              />
            ))}
          </ListLines>
        )}
        {hasLoadingFailed && (
          <div role="alert" style={{ textAlign: 'center', paddingTop: 10 }}>
            <p>{t_i18n('Some tasks could not be loaded.')}</p>
            <Button variant="secondary" onClick={loadNextPage}>
              {t_i18n('Retry')}
            </Button>
          </div>
        )}
      </Card>
    </div>
  );
};

export default CaseTasksLines;
