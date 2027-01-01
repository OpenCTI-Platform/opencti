import { graphql, loadQuery, usePreloadedQuery } from 'react-relay';
import { useState } from 'react';
import { useVocabularyCategoryQuery, VocabularyCategory } from './__generated__/useVocabularyCategoryQuery.graphql';
import { ApplicationError, environment } from '../../relay/environment';
import { findAttributeCategory } from '../vocabulary/vocabularyCategory';

export interface VocabularyDefinition {
  key: string;
  description: string;
  closed: boolean;
  entity_types: string[];
  fields: {
    key: string;
    required: boolean;
    multiple: boolean;
  }[];
}

export const vocabCategoriesQuery = graphql`
  query useVocabularyCategoryQuery {
    vocabularyCategories {
      key
      description
      closed
      entity_types
      fields {
        key
        required
        multiple
      }
    }
  }
`;

export const vocabFragment = graphql`
  fragment useVocabularyCategory_Vocabularynode on Vocabulary {
    id
    entity_type
    name
    description
    usages
    aliases
    builtIn
    order
    is_hidden
    color
    category {
      key
      closed
      entity_types
      fields {
        key
        required
        multiple
      }
    }
  }
`;

const queryRef = loadQuery<useVocabularyCategoryQuery>(
  environment,
  vocabCategoriesQuery,
  {},
);

const useVocabularyCategory = () => {
  const data = usePreloadedQuery<useVocabularyCategoryQuery>(
    vocabCategoriesQuery,
    queryRef,
  );
  const vocabularyCategories = () => data.vocabularyCategories.map(({ key }) => key);
  const categories = vocabularyCategories();
  // The category a type names, hyphenated or not (malware-type-ov, malware_type_ov), or undefined when the platform has none
  const findCategory = (type: string): VocabularyCategory | undefined => {
    const formattedType = type.toLowerCase().replaceAll('-', '_');
    return categories.find((v) => v === formattedType);
  };
  const typeToCategory = (type: string): VocabularyCategory => {
    const value = findCategory(type);
    if (!value) {
      throw new ApplicationError(`Invalid vocabulary category ${type}`);
    }
    return value;
  };
  const fieldToCategory = (
    entityType: string | undefined,
    field: string,
  ): VocabularyCategory | undefined => {
    const entityCategories = entityType
      ? data.vocabularyCategories.filter((v) => v.entity_types.includes(entityType))
      : data.vocabularyCategories;
    const findCategory = entityCategories.find((e) => e.fields.map((f) => f.key).includes(field));
    return findCategory?.key;
  };
  const attributeToCategory = (entityType: string | null | undefined, attribute: string): VocabularyCategory | undefined => {
    return findAttributeCategory(data.vocabularyCategories, entityType, attribute);
  };
  const isVocabularyField = (entityType: string | undefined, field: string): boolean => {
    return fieldToCategory(entityType, field) !== undefined;
  };
  const isClosedCategory = (category: VocabularyCategory): boolean => {
    return data.vocabularyCategories.find(({ key }) => key === category)?.closed ?? false;
  };

  const allFields = data.vocabularyCategories.flatMap((vc) => vc.fields);

  return {
    categories,
    fields: allFields.map(({ key }) => key),
    getFieldDefinition: (f: string) => allFields.find(({ key }) => f === key),
    isVocabularyField,
    isClosedCategory,
    fieldToCategory,
    attributeToCategory,
    findCategory,
    typeToCategory,
    categoriesOptions: categories.map((cat) => ({ value: cat, label: cat })),
  };
};

export const useVocabularyCategoryAsQuery = () => {
  const [searchTerm, setSearchTerm] = useState('');
  const [sortBy, setSortBy] = useState('name');
  const [orderAsc, setOrderAsc] = useState(true);
  const data = usePreloadedQuery<useVocabularyCategoryQuery>(
    vocabCategoriesQuery,
    queryRef,
  );
  const definitions = data.vocabularyCategories;
  const categories = definitions
    .filter(({ key }) => key.includes(searchTerm))
    .sort((a, b) => {
      let value;
      switch (sortBy) {
        case 'description':
          value = (a.description ?? '').localeCompare(b.description ?? '');
          break;
        default:
          value = (a.key ?? '').localeCompare(b.key ?? '');
          break;
      }
      return orderAsc ? value : -value;
    });
  return {
    handleSort: (field: string, order: boolean) => {
      if (field) {
        setSortBy(field);
      }
      if (order !== orderAsc) {
        setOrderAsc(order);
      }
    },
    handleSearch: (value: string) => setSearchTerm(value),
    searchTerm,
    orderAsc,
    sortBy,
    categories: categories.map((cat) => ({ node: cat })),
  };
};

export default useVocabularyCategory;
