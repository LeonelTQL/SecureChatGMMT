// E09: demostración deliberada; este archivo no debe fusionarse.
const { test } = require('node:test');
const assert = require('node:assert/strict');

test('E09: fallo deliberado de demostración', () => {
  assert.equal(1, 2, 'E09: fallo intencional para verificar el bloqueo del PR');
});
