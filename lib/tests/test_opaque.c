/*
 * Copyright 2026 Yubico AB
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifdef NDEBUG
#undef NDEBUG
#endif

#include <assert.h>
#include <stdint.h>
#include <string.h>

#include "yubihsm.h"
#include "internal.h"

#define DEVICE_STORAGE_FAILED 0x07

static int sent;

// Count the messages that reach the device and answer with a device error, so
// that no response has to be authenticated
static yh_rc fake_send_msg(yh_backend *connection, Msg *msg, Msg *response,
                           const char *identifier) {
  (void) connection;
  (void) msg;
  (void) identifier;

  sent++;
  response->raw[0] = YHC_ERROR;
  response->raw[1] = 0;
  response->raw[2] = 1;
  response->raw[3] = DEVICE_STORAGE_FAILED;
  return YHR_SUCCESS;
}

static yh_rc import(uint8_t fw_minor, const uint8_t *in, size_t in_len,
                    yh_compress_option compress, size_t *import_len) {
  struct backend_functions bf = {0};
  yh_connector connector = {0};
  yh_session session = {0};
  yh_capabilities capabilities = {{0}};
  uint16_t id = 1;

  bf.backend_send_msg = fake_send_msg;
  connector.bf = &bf;
  connector.device_info.major = 2;
  connector.device_info.minor = fw_minor;
  session.s.parent = &connector;

  sent = 0;
  *import_len = 0;
  return yh_util_import_opaque_ex(&session, &id, "cert", 0xffff, &capabilities,
                                  YH_ALGO_OPAQUE_X509_CERTIFICATE, in, in_len,
                                  compress, import_len);
}

static void test_sizes(void) {
  struct {
    uint8_t fw_minor;
    size_t in_len;
    bool fits;
  } tests[] = {
    {3, 1000, true},  {3, 2048, false}, {3, 3084, false}, {3, 6000, false},
    {4, 1000, true},  {4, 3000, true},  {4, 3083, false}, {4, 3084, false},
    {4, 3122, false}, {4, 3123, false}, {4, 6000, false},
  };
  static const uint8_t in[6000] = {0};
  size_t import_len;
  yh_rc yrc;

  for (size_t i = 0; i < sizeof(tests) / sizeof(tests[0]); i++) {
#ifdef ENABLE_CERT_COMPRESS
    yrc = import(tests[i].fw_minor, in, tests[i].in_len, COMPRESS_IF_TOO_BIG,
                 &import_len);
    assert(yrc == YHR_DEVICE_STORAGE_FAILED);
    assert(sent == 1);
    // import_len is only set before sending if the data was compressed
    assert((import_len > 0) == !tests[i].fits);
    assert(import_len < tests[i].in_len);
#endif

    yrc =
      import(tests[i].fw_minor, in, tests[i].in_len, NO_COMPRESS, &import_len);
    assert(yrc ==
           (tests[i].fits ? YHR_DEVICE_STORAGE_FAILED : YHR_BUFFER_TOO_SMALL));
    assert(sent == (tests[i].fits ? 1 : 0));
  }
}

#ifdef ENABLE_CERT_COMPRESS
static void test_incompressible(void) {
  uint8_t in[6000];
  uint32_t x = 1;
  size_t import_len;

  for (size_t i = 0; i < sizeof(in); i++) {
    x = x * 1103515245 + 12345;
    in[i] = x >> 16;
  }

  assert(import(4, in, sizeof(in), COMPRESS_IF_TOO_BIG, &import_len) !=
         YHR_SUCCESS);
  assert(sent == 0);
}
#endif

int main(void) {
  test_sizes();
#ifdef ENABLE_CERT_COMPRESS
  test_incompressible();
#endif
  return 0;
}
