import { useContext, useRef, useState } from 'react';
import { graphql } from 'react-relay';
import { UserContext } from '../../../../utils/hooks/useAuth';
import useApiMutation from '../../../../utils/hooks/useApiMutation';
import { parseViewPreferences, serializeViewPreferences } from '../model/dataTableViewPreferences';
import type { ListViewPreferences } from '../model/dataTableViewTypes';
import type { useDataTableViewPreferencesMutation } from './__generated__/useDataTableViewPreferencesMutation.graphql';

const viewPreferencesMutation = graphql`
  mutation useDataTableViewPreferencesMutation($input: [EditInput]!) {
    meEdit(input: $input) {
      id
      datatable_view_preferences
    }
  }
`;

/**
 * The view that opens first and the views shown as tabs in a list, saved in the profile of the user so that they follow
 * the user on any browser. They only change when the user acts (opens a view, closes a tab, sets a default view), never
 * on the changes of the list itself.
 */
const useDataTableViewPreferences = (listKey: string) => {
  const { me } = useContext(UserContext);
  const [commit] = useApiMutation<useDataTableViewPreferencesMutation>(viewPreferencesMutation);
  const saved = me?.datatable_view_preferences;
  // The profile is only refreshed once an update is done: the next change starts from the last one sent.
  const latest = useRef<string | undefined | null>(undefined);
  // The change shows at once: a ref does not render again, and the profile only comes back with the answer of the API.
  const [, setSentCount] = useState(0);
  if (latest.current !== undefined && latest.current === saved) latest.current = undefined;
  const allPreferences = parseViewPreferences(latest.current ?? saved);
  const preferences: ListViewPreferences | undefined = allPreferences[listKey];

  const savePreferences = (next: ListViewPreferences) => {
    const value = serializeViewPreferences({ ...parseViewPreferences(latest.current ?? saved), [listKey]: next });
    latest.current = value;
    setSentCount((count) => count + 1);
    commit({
      variables: { input: [{ key: 'datatable_view_preferences', value: [value] }] },
      // Not stored: the list shows what the profile holds again
      onError: () => {
        latest.current = undefined;
        setSentCount((count) => count + 1);
      },
    });
  };

  return { preferences, savePreferences };
};

export default useDataTableViewPreferences;
