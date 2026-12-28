import React, { ComponentType, ReactNode, useContext } from 'react';
import { IntlShape, PrimitiveType, useIntl } from 'react-intl';
import { bytesFormat, numberFormat } from '../utils/Number';
import { EMPTY_VALUE } from '../utils/String';
import { UserContext } from '../utils/hooks/useAuth';
import { DateDisplay, DEFAULT_DATE_DISPLAY } from '../utils/dateDisplay';
import { buildDateFormatters, DateFormatters } from '../utils/dateFormatters';

export { isDateStringNone, isNone } from '../utils/dateFormatters';

// A tag of a message (e.g. <b>…</b>), as typed by intl-messageformat, which react-intl does not export.
type FormatXMLElementFn<T, R = string | T | (string | T)[]> = (parts: Array<string | T>) => R;

// Values of a message, as an object type or an interface.
type TextValues<V> = { [K in keyof V]: PrimitiveType | FormatXMLElementFn<string, string> };
type RichValues<V> = { [K in keyof V]: PrimitiveType | ReactNode | FormatXMLElementFn<ReactNode, ReactNode> };

/**
 * Translates a message. With values that are only text, the result is a string; with React elements
 * among them (e.g. a bold part), it is React content.
 */
export interface Translate {
  <V extends TextValues<V>>(message: string | null | undefined, options?: { id?: string; values?: V }): string;
  <V extends RichValues<V>>(message: string | null | undefined, options: { id?: string; values: V }): ReactNode;
}

interface NumberFormatters {
  /** Number with its unit symbol: "1.2K". */
  n: (number: number | null | undefined | '') => string;
  /** Size in bytes with its unit: "1.2MB". */
  b: (number: number) => string;
}

/** Props given by inject18n to the component it wraps. */
export interface InjectedI18nProps extends NumberFormatters, DateFormatters {
  t: (message: string) => string;
  intl: IntlShape;
  dateDisplay: DateDisplay;
}

// The components wrapped by inject18n are JavaScript ones with untyped props.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type AnyProps = any;

const buildNumberFormatters = (intl: IntlShape): NumberFormatters => ({
  n: (number) => {
    if (number === null || number === '') {
      return EMPTY_VALUE;
    }
    return `${intl.formatNumber(numberFormat(number as number).number)}${numberFormat(number as number).symbol}`;
  },
  b: (number) => `${intl.formatNumber(bytesFormat(number).number)}${bytesFormat(number).symbol}`,
});

/** The date display of the user, or the default one outside a session (public dashboards). */
export const useDateDisplay = () => useContext(UserContext).dateDisplay ?? DEFAULT_DATE_DISPLAY;

/**
 * Gives the wrapped component the translation, number and date helpers of the language and the date display of the user.
 * Kept for class components; function components use useFormatter.
 */
const inject18n = (WrappedComponent: ComponentType<AnyProps>) => {
  const WithIntl = (props: AnyProps) => {
    const intl = useIntl();
    const dateDisplay = useDateDisplay();
    const injected: InjectedI18nProps = {
      intl,
      dateDisplay,
      t: (message) => intl.formatMessage({ id: message }),
      ...buildNumberFormatters(intl),
      ...buildDateFormatters(intl, dateDisplay),
    };
    return <WrappedComponent {...props} {...injected} />;
  };
  WithIntl.displayName = `WithIntl(${WrappedComponent.displayName || WrappedComponent.name || 'Component'})`;
  return WithIntl;
};

/**
 * Translation, number and date helpers of the language and the date display of the user.
 */
export const useFormatter = () => {
  const intl = useIntl();
  const dateDisplay = useDateDisplay();
  const translate = (
    message: string | null | undefined,
    { id, values }: { id?: string; values?: Record<string, PrimitiveType | FormatXMLElementFn<string, string>> } = {},
  ) => intl.formatMessage({ id: (id ?? message) as string }, values);
  return {
    t_i18n: translate as Translate,
    ...buildNumberFormatters(intl),
    ...buildDateFormatters(intl, dateDisplay),
  };
};

export default inject18n;
