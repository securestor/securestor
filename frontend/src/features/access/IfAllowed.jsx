import { useCurrentUser } from '../../hooks/useCurrentUser';

// IfAllowed renders its children only when the user's roles meet `need` (one
// of ACCESS in ./screenAccess), and `fallback` otherwise. Use it for actions
// a screen offers that not everyone who can open the screen may take.
export const IfAllowed = ({ need, fallback = null, children }) => {
  const { can } = useCurrentUser();
  return can(need) ? children : fallback;
};

export default IfAllowed;
