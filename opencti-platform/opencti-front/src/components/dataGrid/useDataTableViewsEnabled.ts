import useHelper from '../../utils/hooks/useHelper';

// Columns chosen by the user (Manage columns panel, saved in the profile) and views of the lists.
// Without the feature, the lists behave as before: the Columns submenu, with the configuration kept in the browser.
const useDataTableViewsEnabled = (): boolean => {
  const { isFeatureEnable } = useHelper();
  return isFeatureEnable('DATATABLE_VIEWS');
};

export default useDataTableViewsEnabled;
