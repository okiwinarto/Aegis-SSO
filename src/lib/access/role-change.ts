export function isRoleDowngrade(
  availableRoles: readonly string[],
  prevRole: string | null,
  nextRole: string | null,
): boolean {
  if (!prevRole) {
    return false;
  }
  if (!nextRole) {
    return true;
  }
  if (prevRole === nextRole) {
    return false;
  }

  const prevIndex = availableRoles.indexOf(prevRole);
  const nextIndex = availableRoles.indexOf(nextRole);

  if (nextIndex === -1) {
    return true;
  }
  if (prevIndex === -1) {
    return false;
  }
  return nextIndex > prevIndex;
}
