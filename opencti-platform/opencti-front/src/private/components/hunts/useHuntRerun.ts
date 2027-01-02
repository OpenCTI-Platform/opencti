import { useState } from 'react';
import { graphql } from 'react-relay';
import { useNavigate } from 'react-router';
import useApiMutation from '../../../utils/hooks/useApiMutation';
import { huntRefusalOf } from './huntUtils';
import { useHuntRerunMutation } from './__generated__/useHuntRerunMutation.graphql';

const huntRerunMutation = graphql`
  mutation useHuntRerunMutation($id: ID!) {
    huntRunRerun(id: $id) {
      id
      hunt_id
    }
  }
`;

// Launches the same search as an earlier run, then opens the new run.
const useHuntRerun = () => {
  const navigate = useNavigate();
  const [refusal, setRefusal] = useState<ReturnType<typeof huntRefusalOf> | null>(null);
  const [commit, rerunning] = useApiMutation<useHuntRerunMutation>(huntRerunMutation);
  const rerun = (runId: string) => {
    setRefusal(null);
    commit({
      variables: { id: runId },
      onError: (error) => setRefusal(huntRefusalOf(error)),
      onCompleted: (response) => {
        const run = response.huntRunRerun;
        if (run) navigate(`/dashboard/hunts/${run.hunt_id}/runs/${run.id}`);
      },
    });
  };
  return { rerun, rerunning, refusal };
};

export default useHuntRerun;
