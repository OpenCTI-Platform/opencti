import useHelper from '../../utils/hooks/useHelper';

// Columns chosen by the user (Manage columns panel) and saved in a private view of the list.
// Without the feature, the lists behave as before: the Columns submenu, with the configuration kept in the browser.
const useDataTableColumnsEnabled = (): boolean => {
  const { isFeatureEnable } = useHelper();
  return isFeatureEnable('DATATABLE_COLUMNS');
};

export default useDataTableColumnsEnabled;
