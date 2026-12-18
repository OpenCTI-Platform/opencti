import { createContext, useContext } from 'react';
import type { ExtraColumnsRows } from './DataTableExtraColumns';

/** The extra columns loaded for the rows of the table, by row id. Empty when no extra column is displayed. */
const DataTableExtraColumnsContext = createContext<ExtraColumnsRows>({});

export const useDataTableExtraColumnsContext = () => useContext(DataTableExtraColumnsContext);

export default DataTableExtraColumnsContext;
