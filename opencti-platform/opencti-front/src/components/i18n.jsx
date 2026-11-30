import React, { Component, useContext } from 'react';
import { useIntl } from 'react-intl';
import { bytesFormat, numberFormat } from '../utils/Number';
import { EMPTY_VALUE } from '../utils/String';
import { UserContext } from '../utils/hooks/useAuth';
import { DEFAULT_DATE_DISPLAY } from '../utils/dateDisplay';
import { buildDateFormatters } from '../utils/dateFormatters';

export { isDateStringNone, isNone } from '../utils/dateFormatters';

const buildNumberFormatters = (intl) => ({
  n: (number) => {
    if (number === null || number === '') {
      return EMPTY_VALUE;
    }
    return `${intl.formatNumber(numberFormat(number).number)}${numberFormat(number).symbol}`;
  },
  b: (number) => `${intl.formatNumber(bytesFormat(number).number)}${bytesFormat(number).symbol}`,
});

const inject18n = (WrappedComponent) => {
  class InjectIntl extends Component {
    render() {
      const { children, intl, dateDisplay } = this.props;
      return (
        <WrappedComponent
          {...this.props}
          t={(message) => intl.formatMessage({ id: message })}
          {...buildNumberFormatters(intl)}
          {...buildDateFormatters(intl, dateDisplay)}
        >
          {children}
        </WrappedComponent>
      );
    }
  }
  const WithIntl = (props) => (
    <InjectIntl
      {...props}
      intl={useIntl()}
      dateDisplay={useContext(UserContext).dateDisplay ?? DEFAULT_DATE_DISPLAY}
    />
  );
  WithIntl.displayName = `WithIntl(${
    WrappedComponent.displayName || WrappedComponent.name || 'Component'
  })`;
  return WithIntl;
};

export const useFormatter = () => {
  const intl = useIntl();
  const dateDisplay = useContext(UserContext).dateDisplay ?? DEFAULT_DATE_DISPLAY;
  return {
    t_i18n: (message, { id, values } = {}) => intl.formatMessage({ id: id ?? message }, values),
    ...buildNumberFormatters(intl),
    ...buildDateFormatters(intl, dateDisplay),
  };
};

export default inject18n;
