// What the Enterprise image adds to the screens. The code is in src/ee, which
// only the private repository has; without it the lists below stay empty and
// the core shows its upgrade notices. Menu entries, access rules and plans of
// these screens stay in the core (navigation.js, screenAccess.js,
// screenEntitlements.js), because Community shows them too.
//
// src/ee/index.js exports:
//   screens:     { [screen ID]: { Component, className? } }
//   signInForms: { [protocol]: Component }   settings in the sign-in provider dialog

const loadPaid = () => {
  if (process.env.NODE_ENV === 'test') {
    // Jest has no require.context; webpack leaves this branch out
    const { existsSync } = require('fs');
    const { join } = require('path');
    return existsSync(join(__dirname, '..', 'ee', 'index.js')) ? require('../ee').default : {};
  }
  // Unlike an import, this also builds when src/ee does not exist
  const found = require.context('..', true, /^\.\/ee\/index\.js$/);
  return found.keys().length ? found('./ee/index.js').default : {};
};

const { screens = {}, signInForms = {} } = loadPaid();

export const paidScreen = (screenId) => (Object.hasOwn(screens, screenId) ? screens[screenId] : null);

export const signInForm = (protocol) => (Object.hasOwn(signInForms, protocol) ? signInForms[protocol] : null);
