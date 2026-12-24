# SecureStor web interface

React, built with [Vite](https://vite.dev) and tested with [Vitest](https://vitest.dev). Needs Node.js 22.

| Command | What it does |
|---|---|
| `npm ci` | Install the dependencies |
| `npm start` | Development server on http://localhost:3000; sends `/api` to port 80 of the same host |
| `npm test` | Run all tests once; add a path to run only some: `npm test -- src/features/builds` |
| `npm run test:watch` | Run tests again whenever a file changes |
| `npm run lint` | Check the code; errors stop CI, warnings do not |
| `npm run build` | Production build in `build/` |

Settings are `REACT_APP_*` variables from the environment or `.env` files (see `.env.example`). They
become part of the page that everyone can read, so never put a secret in them.
