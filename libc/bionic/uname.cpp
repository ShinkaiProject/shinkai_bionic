/*
 * Copyright (C) 2026 Bianca Project
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include <sys/utsname.h>

#include "custom_rom_hide.h"

extern "C" int __uname(struct utsname*);

int uname(struct utsname* buf) {
  int rc = __uname(buf);
  if (rc == 0) {
    custom_rom_hide_spoof_uname(buf);
  }
  return rc;
}
