/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef SOCKET_FUZZER_UTIL_H
#define SOCKET_FUZZER_UTIL_H

#include <cctype>
#include <string>
#include <sys/socket.h>
#include <unistd.h>

#include <fuzzer/FuzzedDataProvider.h>

#include "hilog_common.h"
#include "socket.h"

namespace OHOS {
namespace HiviewDFX {
constexpr size_t MAX_SOCKET_NAME_LEN = 64;
constexpr size_t MAX_SOCKET_DATA_LEN = 256;
constexpr int SOCKET_TYPES[] = { SOCK_STREAM, SOCK_DGRAM, SOCK_SEQPACKET };

/* Socket names start with a fuzzer specific prefix and only contain letters and digits, so the
 * sockets of hilogd under SOCKET_FILE_DIR are never touched and the path always fits in sun_path. */
inline std::string ConsumeSocketName(FuzzedDataProvider &fdp, const std::string &prefix)
{
    std::string raw = fdp.ConsumeRandomLengthString(MAX_SOCKET_NAME_LEN);
    std::string name = prefix;
    for (char ch : raw) {
        if (std::isalnum(static_cast<unsigned char>(ch))) {
            name.push_back(ch);
        }
    }
    return name;
}

/* Socket closes its handler in the destructor, and the handler is 0 before Create. */
inline void ReleaseSocket(Socket &socket)
{
    if (!socket.CloseHandler()) {
        (void)socket.SetHandler(-1);
    }
}

inline void RemoveSocketFile(const std::string &name)
{
    std::string path = std::string(SOCKET_FILE_DIR) + name;
    (void)unlink(path.c_str());
}
} // namespace HiviewDFX
} // namespace OHOS
#endif // SOCKET_FUZZER_UTIL_H
