try {
  const mode = localStorage.getItem('recordreport.appearance');
  if (mode === 'light' || mode === 'dark') {
    document.documentElement.dataset.theme = mode;
  } else {
    delete document.documentElement.dataset.theme;
  }
} catch {
  // Ignore storage restrictions.
}
