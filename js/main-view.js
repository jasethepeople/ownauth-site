export function mainViewState(accountCount) {
  const n = Number(accountCount) || 0;
  return {
    emptyStateHidden: n !== 0,
    addControlsHidden: false,
    addControlsAlwaysVisible: true,
  };
}
