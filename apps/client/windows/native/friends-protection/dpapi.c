#define NAPI_VERSION 8
#include <stdbool.h>
#include <windows.h>
#include <wincrypt.h>
#include <node_api.h>

enum { MAX_PAYLOAD = 128 * 1024, SCOPE_BYTES = 32 };

static napi_value reject(napi_env env, const char *code, const char *message) {
  napi_throw_error(env, code, message);
  return NULL;
}

static bool blob(napi_env env, napi_value value, DATA_BLOB *out, size_t minimum, size_t maximum) {
  void *data = NULL;
  size_t size = 0;
  if (napi_get_buffer_info(env, value, &data, &size) != napi_ok || !data || size < minimum || size > maximum) return false;
  out->cbData = (DWORD)size;
  out->pbData = data;
  return true;
}

static napi_value transform(napi_env env, napi_callback_info info, bool protect) {
  napi_value args[2];
  size_t count = 2;
  DATA_BLOB input = {0, NULL}, entropy = {0, NULL}, output = {0, NULL};
  if (napi_get_cb_info(env, info, &count, args, NULL, NULL) != napi_ok || count != 2 ||
      !blob(env, args[0], &input, 1, MAX_PAYLOAD) || !blob(env, args[1], &entropy, SCOPE_BYTES, SCOPE_BYTES)) {
    return reject(env, "FRIENDS_DPAPI_INPUT", "Invalid protected buffer or scope");
  }
  BOOL ok = protect ? CryptProtectData(&input, NULL, &entropy, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &output)
                    : CryptUnprotectData(&input, NULL, &entropy, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &output);
  napi_value result = NULL;
  if (ok && output.pbData && output.cbData > 0 && output.cbData <= MAX_PAYLOAD &&
      napi_create_buffer_copy(env, output.cbData, output.pbData, NULL, &result) != napi_ok) result = NULL;
  if (output.pbData) {
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
  }
  if (!result) return reject(env, "FRIENDS_DPAPI_UNAVAILABLE", "Windows user protection refused the buffer");
  return result;
}

static napi_value wrap(napi_env env, napi_callback_info info) { return transform(env, info, true); }
static napi_value unwrap(napi_env env, napi_callback_info info) { return transform(env, info, false); }

NAPI_MODULE_INIT() {
  napi_value protect, unprotect;
  if (napi_create_function(env, "protect", NAPI_AUTO_LENGTH, wrap, NULL, &protect) != napi_ok ||
      napi_create_function(env, "unprotect", NAPI_AUTO_LENGTH, unwrap, NULL, &unprotect) != napi_ok ||
      napi_set_named_property(env, exports, "protect", protect) != napi_ok ||
      napi_set_named_property(env, exports, "unprotect", unprotect) != napi_ok) return NULL;
  return exports;
}
