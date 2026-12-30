import React, { FunctionComponent } from 'react';
import Grid from '@mui/material/Grid';
import { PreloadedQuery } from 'react-relay';
import { useFormatter } from '../../../../components/i18n';
import useQueryLoading from '../../../../utils/hooks/useQueryLoading';
import GroupUsersLines, { groupUsersLinesQuery } from './GroupUsersLines';
import SearchInput from '../../../../components/SearchInput';
import { usePaginationLocalStorage } from '../../../../utils/hooks/useLocalStorage';
import { GroupUsersLinesQuery, GroupUsersLinesQuery$variables } from './__generated__/GroupUsersLinesQuery.graphql';
import ColumnsLinesTitles from '../../../../components/ColumnsLinesTitles';
import { UserLineDummy } from './UserLine';
import Card from '../../../../components/common/card/Card';

interface GroupUsersProps {
  groupId: string;
}

export const initialStaticPaginationForGroupUsers = {
  searchTerm: '',
  sortBy: 'name',
  orderAsc: true,
  count: 25,
  numberOfElements: {
    number: 0,
    symbol: '',
  },
};

const GroupUsers: FunctionComponent<GroupUsersProps> = ({ groupId }) => {
  const { t_i18n, ftd } = useFormatter();
  const LOCAL_STORAGE_KEY = `group-${groupId}-users`;
  const {
    viewStorage,
    helpers,
    paginationOptions: paginationOptionsFromStorage,
  } = usePaginationLocalStorage<GroupUsersLinesQuery$variables>(
    LOCAL_STORAGE_KEY,
    {
      id: groupId,
      ...initialStaticPaginationForGroupUsers,
    },
    true,
  );
  const { searchTerm, sortBy, orderAsc } = viewStorage;
  const paginationOptions = {
    ...paginationOptionsFromStorage,
    count: 25,
  };
  const queryRef = useQueryLoading<GroupUsersLinesQuery>(
    groupUsersLinesQuery,
    paginationOptions,
  );
  const dataColumns = {
    // The widths stop short of 100%: the arrow at the end of the line is drawn over the row
    name: {
      label: 'Name',
      width: '16%',
      isSortable: true,
    },
    user_email: {
      label: 'Email',
      width: '16%',
      isSortable: true,
    },
    firstname: {
      label: 'Firstname',
      width: '10%',
      isSortable: true,
    },
    lastname: {
      label: 'Lastname',
      width: '10%',
      isSortable: true,
    },
    effective_confidence_level: {
      label: 'Max Confidence',
      width: '10%',
      isSortable: false,
    },
    otp: {
      label: '2FA',
      width: '5%',
      isSortable: false,
    },
    password_valid_until: {
      label: 'Password valid until',
      width: '14.5%',
      isSortable: true,
      render: (v: string) => ftd(v),
    },
    created_at: {
      label: 'Platform creation date',
      width: '14.5%',
      isSortable: true,
    },
  };
  return (
    <Grid style={{ marginTop: 10 }} size={12}>
      <Card
        title={t_i18n('Members')}
        titleSx={{ alignItems: 'end' }}
        action={(
          <SearchInput
            variant="thin"
            onSubmit={helpers.handleSearch}
            keyword={searchTerm}
          />
        )}
      >
        <ColumnsLinesTitles
          dataColumns={dataColumns}
          sortBy={sortBy}
          orderAsc={orderAsc}
          handleSort={helpers.handleSort}
        />
        {queryRef && (
          <React.Suspense
            fallback={(
              <>
                {Array(20)
                  .fill(0)
                  .map((_, idx) => (
                    <UserLineDummy key={idx} dataColumns={dataColumns} />
                  ))}
              </>
            )}
          >
            <GroupUsersLines
              dataColumns={dataColumns}
              queryRef={queryRef as PreloadedQuery<GroupUsersLinesQuery>}
              paginationOptions={paginationOptions}
            />
          </React.Suspense>
        )}
      </Card>
    </Grid>
  );
};

export default GroupUsers;
