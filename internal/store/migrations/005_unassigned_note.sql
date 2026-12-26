UPDATE clients
SET notes = ''
WHERE is_system = 1
  AND notes = 'Built-in group for quick checks without a client';
