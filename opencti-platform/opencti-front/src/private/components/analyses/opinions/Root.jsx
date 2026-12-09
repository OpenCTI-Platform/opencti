import { useMemo } from 'react';
import { Route, Routes, useParams } from 'react-router';
import { graphql, useSubscription } from 'react-relay';
import StixCoreRelationship from '../../common/stix_core_relationships/StixCoreRelationship';
import { QueryRenderer } from '../../../../relay/environment';
import Opinion from './Opinion';
import Loader from '../../../../components/Loader';
import ErrorNotFound from '../../../../components/ErrorNotFound';

const subscription = graphql`
  subscription RootOpinionSubscription($id: ID!) {
    stixDomainObject(id: $id) {
      ... on Opinion {
        ...Opinion_opinion
        ...OpinionEditionContainer_opinion
      }
      ...FileImportViewer_entity
      ...FileExportViewer_entity
      ...FileExternalReferencesViewer_entity
      ...WorkbenchFileViewer_entity
      ...PictureManagementViewer_entity
    }
  }
`;

const opinionQuery = graphql`
  query RootOpinionQuery($id: String!) {
    opinion(id: $id) {
      standard_id
      entity_type
      ...Opinion_opinion
      ...OpinionDetails_opinion
      ...ContainerHeader_container
      ...ContainerStixDomainObjects_container
      ...ContainerStixObjectsOrStixRelationships_container
      ...FileImportViewer_entity
      ...FileExportViewer_entity
      ...FileExternalReferencesViewer_entity
      ...WorkbenchFileViewer_entity
      ...PictureManagementViewer_entity
    }
    connectorsForExport {
      ...FileManager_connectorsExport
    }
    connectorsForImport {
      ...FileManager_connectorsImport
    }
  }
`;

const RootOpinion = () => {
  const { opinionId } = useParams();
  const subConfig = useMemo(
    () => ({
      subscription,
      variables: { id: opinionId },
    }),
    [opinionId],
  );
  useSubscription(subConfig);
  return (
    <>
      <QueryRenderer
        query={opinionQuery}
        variables={{ id: opinionId }}
        render={({ props }) => {
          if (props) {
            if (props.opinion) {
              return (
                <Routes>
                  <Route
                    path="/"
                    element={(
                      <Opinion opinion={props.opinion} enableReferences={false} />
                    )}
                  />
                  <Route
                    path="/knowledge/relations/:relationId"
                    element={(
                      <StixCoreRelationship />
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
    </>
  );
};

export default RootOpinion;
