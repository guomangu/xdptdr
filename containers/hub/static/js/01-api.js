let _correlatedToast = null;

const _GENERIC_SERVER_ERROR = 'Une erreur interne est survenue.';
const _CORRELATION_ID_RE = /^[0-9a-f]{16}$/;

function toast(msg, durationMs = 3600) {
  const el = document.getElementById('toast');
  let text = String(msg ?? '');
  const activeCorrelation = _correlatedToast && Date.now() <= _correlatedToast.expiresAt;
  if (activeCorrelation && !text.includes(_correlatedToast.display) && text.includes(_correlatedToast.generic)) {
    text = text.replace(_correlatedToast.generic, _correlatedToast.display);
  } else if (_correlatedToast && (!activeCorrelation || !text.includes(_correlatedToast.display))) {
    _correlatedToast = null;
  }
  el.textContent = text;
  el.style.display = 'block';
  clearTimeout(window._toastTimer);
  const duration = Number.isFinite(durationMs) ? Math.min(12000, Math.max(3600, durationMs)) : 3600;
  window._toastTimer = setTimeout(() => { el.style.display = 'none'; }, duration);
}

function _presentHttpServerError(correlationId) {
  const display = correlationId
    ? `${_GENERIC_SERVER_ERROR} Référence : ${correlationId}`
    : _GENERIC_SERVER_ERROR;
  _correlatedToast = correlationId
    ? {generic: _GENERIC_SERVER_ERROR, display, expiresAt: Date.now() + 7000}
    : null;
  toast(display, 7000);
  return display;
}

async function api(path, opts) {
  // Timeout adapté : 180 s pour /api/investigate, 60 s pour darkweb/deep/socmint, 30 s par défaut
  const defaultMs = String(path || '').startsWith('/api/investigate') ? 180000
    : (String(path || '').match(/^\/api\/(darkweb|deep|socmint|forensics)/) ? 60000 : 30000);
  const {requireHttpOk = false, timeoutMs: requestedTimeout, ...requestOpts} = opts || {};
  const timeoutMs = requestedTimeout || defaultMs;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), timeoutMs);
  try {
    const r = await fetch(path, Object.assign({}, requestOpts, {signal: ctrl.signal}));
    if (requireHttpOk && !r.ok && r.status < 500) {
      _correlatedToast = null;
      throw new Error('HTTP request failed');
    }
    let data;
    let serverErrorMessage = '';
    try {
      data = await r.json();
    } catch (error) {
      if (r.status < 500) throw error;
      data = {ok: false};
    }

    if (r.status >= 500) {
      // Never forward a server detail through UI callers; retain only the public code and safe correlation ID.
      const source = data && typeof data === 'object' && !Array.isArray(data) ? data : {};
      const correlationId = typeof source.correlation_id === 'string' && _CORRELATION_ID_RE.test(source.correlation_id)
        ? source.correlation_id
        : '';
      const safeError = {ok: false, error: _GENERIC_SERVER_ERROR};
      if (correlationId) safeError.correlation_id = correlationId;
      if (typeof source.error_kind === 'string') safeError.error_kind = source.error_kind;
      data = safeError;
      serverErrorMessage = correlationId ? _presentHttpServerError(correlationId) : _GENERIC_SERVER_ERROR;
    } else {
      _correlatedToast = null;
    }

    if (requireHttpOk && !r.ok) {
      if (r.status >= 500 && !data.correlation_id) _presentHttpServerError('');
      const error = new Error(r.status >= 500 ? serverErrorMessage : 'HTTP request failed');
      error.status = r.status;
      if (data && data.correlation_id) error.correlation_id = data.correlation_id;
      if (data && data.error_kind) error.error_kind = data.error_kind;
      throw error;
    }
    return data;
  } finally {
    clearTimeout(timer);
  }
}
