// confirmAction asks the user in the app's own dialog, in place of
// window.confirm. It resolves to true when they agree:
//
//   if (!await confirmAction({ action: 'delete', title: `Delete ${name}?`, message: 'This cannot be undone.' })) return;
//
// action names the button (common:confirm.*). ConfirmDialogHost, mounted once
// in App, shows the question. Without it the answer is no.
let show = null;

export const confirmAction = (question) => (show ? show(question) : Promise.resolve(false));

export const setConfirmHost = (host) => {
  show = host;
  return () => { if (show === host) show = null; };
};
