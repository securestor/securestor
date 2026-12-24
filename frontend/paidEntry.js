// The paid screens are in src/ee, which only the private repository has.
// Vite resolves the import 'paid-screens' to this file, so the
// core also builds without src/ee.
const { existsSync } = require('fs');
const { join } = require('path');

const paid = join(__dirname, 'src/ee/index.js');

module.exports = existsSync(paid) ? paid : join(__dirname, 'src/extension/none.js');
