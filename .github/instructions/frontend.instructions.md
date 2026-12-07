---
applyTo: "opencti-platform/opencti-front/**"
description: "Frontend architecture, component structure, and Relay patterns"
---

# Frontend (opencti-front)

## Scope
The `opencti-front` module provides the web-based user interface for the OpenCTI platform.
It uses **Relay** for data fetching and **Material UI** for styling.

## Architecture

### Tech Stack
- **Framework**: React 19
- **Bundler**: Vite
- **Data Fetching**: Relay (GraphQL)
- **UI Library**: the Filigran Design System first, Material UI (MUI) v6 as the
  fallback. The rule and the per-component status live in `AGENTS.md` at the
  repository root — read it before writing UI code. Do not infer from the
  surrounding file: most of this codebase predates the migration.
- **Routing**: Internal routing
- **Testing**: Vitest, Playwright (E2E)

### Key Directories
- `src/`: Source code
  - `components/`: Reusable strict UI components
  - `private/`: Authenticated application logic & components
  - `public/`: Public pages (login, registration)
  - `utils/`: Helper functions
  - `relay/`: Relay environment configuration
- `packages/`: Monorepo packages (if any)
- `tests_e2e/`: End-to-End tests
  - CI runs them on the built front: never select MUI icons by test id (`getByTestId('DeleteIcon')`), they only exist in dev. Use a role or accessible name (ESLint catches literal test ids and `data-testid` selectors naming an `...Icon` id, not ids held in a variable or a prefix match such as `^="Cancel"`).

### Aliases (tsconfig.json)
- `@common/*`: `src/components/common/*`
- `@components/*`: `src/private/components/*`
- `src/*`: `src/*`

## Setup & Build

### Prerequisites
- **Yarn 4.14**: Enabled via `corepack enable`.
- **Relay Compiler**: Essential for GraphQL fragment generation.

### Commands
The front is a workspace of the repository-root Yarn project: `yarn install` from the root installs it, `yarn workspaces focus opencti-front` installs it alone.

```bash
# Installation
yarn install

# Development
yarn relay        # 1. Compile Relay artifacts (CRITICAL)
yarn dev          # 2. Start Vite dev server (relay + vite)
yarn start        # Alt: relay + Node-based dev server (SSR-like)

# Build
yarn build        # Production build

# Linting & Types
yarn check-ts     # Check types
yarn lint         # Run ESLint

# Testing
yarn test         # Unit tests (Vitest)
yarn test:e2e     # E2E (Playwright)
```

## Implementation Patterns

> **Detailed Patterns**:
> - [Relay Data Fetching](frontend/patterns/relay-data-fetching.md)
> - [Component Structure](frontend/patterns/component-structure.md)
> - [Forms & Validation](frontend/patterns/forms-validation.md)
> - [Styling](frontend/patterns/styling-mui.md)
> - [Components](frontend/patterns/components.md)
> - [Graph badges and node actions](frontend/patterns/graph-badges.md)

## Common Issues
- **Missing Data**: Did you run `yarn relay`?
- **Type Errors**: Check generated types in `__generated__` folders.
- **Build Failures**: Ensure node_modules/ dependencies are consistent.
