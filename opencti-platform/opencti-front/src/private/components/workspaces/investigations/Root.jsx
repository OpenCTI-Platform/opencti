import { useMemo } from 'react';
import { Route, Routes, useParams } from 'react-router';
import { graphql, useSubscription } from 'react-relay';
import { QueryRenderer } from '../../../../relay/environment';
import Investigation from './Investigation';
import { InvestigationNeighborsRequestProvider } from './InvestigationNeighborsRequest';
import Loader from '../../../../components/Loader';
import ErrorNotFound from '../../../../components/ErrorNotFound';

const subscription = graphql`
  subscription RootInvestigationSubscription($id: ID!) {
    workspace(id: $id) {
      ...Investigation_workspace
    }
  }
`;

const investigationQuery = graphql`
  query RootInvestigationQuery($id: String!) {
    workspace(id: $id) {
      id
      name
      type
      ...Investigation_workspace
    }
  }
`;

const RootInvestigation = () => {
  const { workspaceId } = useParams();
  const subConfig = useMemo(
    () => ({
      subscription,
      variables: { id: workspaceId },
    }),
    [workspaceId],
  );
  useSubscription(subConfig);
  // Div is required below, if not set, graph is showing a scrollbar
  return (
    <div data-testid="investigation-details-page">
      <InvestigationNeighborsRequestProvider key={workspaceId}>
        <QueryRenderer
          query={investigationQuery}
          variables={{ id: workspaceId }}
          render={({ props }) => {
            if (props) {
              if (props.workspace) {
                return (
                  <Routes>
                    <Route
                      path="/*"
                      element={(
                        <Investigation
                          workspace={props.workspace}
                        />
                      )}
                    />
                  </Routes>
                );
              }
              return <ErrorNotFound />;
            }
            return <Loader />;
          }}
        />
      </InvestigationNeighborsRequestProvider>
    </div>
  );
};

export default RootInvestigation;
