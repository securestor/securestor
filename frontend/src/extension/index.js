// What the Enterprise image adds to the screens. The code is in src/ee, which
// only the private repository has; without it the lists below stay empty and
// the core shows its upgrade notices. Menu entries, access rules and plans of
// these screens stay in the core (navigation.js, screenAccess.js,
// screenEntitlements.js), because Community shows them too.
//
// src/ee/index.js exports:
//   screens:     { [screen ID]: { Component, className? } }
//   signInForms: { [protocol]: Component }   settings in the sign-in provider dialog
//   panels:      { [place]: Component }      a part of a core screen

import paid from 'paid-screens'; // src/ee, or none.js without it (see paidEntry.js)

const { screens = {}, signInForms = {}, panels = {} } = paid;

export const paidScreen = (screenId) => (Object.hasOwn(screens, screenId) ? screens[screenId] : null);

export const signInForm = (protocol) => (Object.hasOwn(signInForms, protocol) ? signInForms[protocol] : null);

export const paidPanel = (place) => (Object.hasOwn(panels, place) ? panels[place] : null);
