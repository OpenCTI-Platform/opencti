import { registerGraphqlSchema } from '../../graphql/schema';
import dataTableViewTypeDefs from './dataTableView.graphql';
import dataTableViewResolver from './dataTableView-resolver';

registerGraphqlSchema({
  schema: dataTableViewTypeDefs,
  resolver: dataTableViewResolver,
});
