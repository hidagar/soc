// Comprueba un aviso del webhook del SOC antes de usarlo (receta de n8n, docs/n8n.md).
// Firma: X-SOC-Signature = "sha256=" + HMAC-SHA256(secreto, X-SOC-Timestamp + "." + cuerpo exacto recibido).
// Devuelve {valid, reason, delivery, event, payload}. No usa nada de n8n: se prueba aparte (core/test_n8n_recipe.py).
function verify(raw, headers, secret, now, tolerance = 300) {
  const crypto = require('crypto');
  const h = {};
  for (const key of Object.keys(headers || {})) h[key.toLowerCase()] = String(headers[key]);
  const stamp = h['x-soc-timestamp'] || '';
  const given = h['x-soc-signature'] || '';
  if (!secret || secret.startsWith('PEGA_AQUI')) return { valid: false, reason: 'Falta el secreto del webhook en n8n.' };
  if (!/^[0-9]{9,12}$/.test(stamp)) return { valid: false, reason: 'Falta X-SOC-Timestamp.' };
  if (Math.abs(now - Number(stamp)) > tolerance) return { valid: false, reason: 'Marca de tiempo fuera de margen (¿reenvío antiguo?).' };
  const expected = 'sha256=' + crypto.createHmac('sha256', secret)
    .update(Buffer.concat([Buffer.from(stamp + '.', 'utf8'), Buffer.from(raw)])).digest('hex');
  const a = Buffer.from(expected, 'utf8');
  const b = Buffer.from(given, 'utf8');
  if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) return { valid: false, reason: 'Firma no válida.' };
  let payload;
  try {
    payload = JSON.parse(Buffer.from(raw).toString('utf8'));
  } catch (error) {
    return { valid: false, reason: 'El cuerpo no es JSON.' };
  }
  return { valid: true, reason: '', delivery: h['x-soc-delivery'] || '', event: h['x-soc-event'] || '', payload };
}

// Texto del aviso para el ticket o el mensaje: el mismo contenido que el correo urgente del cliente.
function summary(payload) {
  const lines = [payload.headline || 'Aviso del SOC'];
  if (payload.client) lines.push('Cliente: ' + payload.client + (payload.site ? ' · ' + payload.site : ''));
  if (payload.priority) lines.push('Prioridad: ' + payload.priority);
  for (const fact of payload.facts || []) lines.push(fact.label + ': ' + fact.value);
  if (payload.meaning) lines.push('', payload.meaning);
  if ((payload.actions || []).length) lines.push('', 'Qué hacer:', ...payload.actions.map((action) => '- ' + action));
  return lines.join('\n');
}
